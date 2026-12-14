using System.Globalization;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.TestFixtures;

// Each invocation receives one role. The host independently verifies effects and signs off cleanup.
internal static class FreePreviewWorkflow
{
    private sealed record Credentials(string Origin, string ClientId, string ClientSecret, string DirectSecret,
        string DeferredSecret, int MaximumTtlSeconds, int TtlSeconds, string ProjectId, string Environment,
        string Folder, string Key)
    {
        public override string ToString() => "[Credentials]";
    }

    private sealed record Change(string Origin, string Token, string ProjectId, string Environment,
        string Folder, string Key, string Value, int PreviousVersion)
    {
        public override string ToString() => "[Change]";
    }

    internal static async Task<int> RunAsync(string report)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var token = timeout.Token;
            var started = DateTimeOffset.UtcNow;
            using var stdin = Console.OpenStandardInput();
            var envelope = NativeRunProtocol.DecodePrivateInput(await NativeRunProtocol.ReadBoundedAsync(stdin, token));
            var request = envelope.Request;
            request.Validate();
            string os = OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsWindows() ? "windows" : "unsupported";
            var installation = new NativeInstallationResult(os,
                RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(), $"net{Environment.Version.Major}.0");
            Require(request.Policy == "infisical-free-preview" && request.Scopes.Length == 1 &&
                request.Prerequisites.Length == 0 && request.Version == typeof(FreePreviewWorkflow).Assembly
                    .GetCustomAttributes<AssemblyMetadataAttribute>().Single(x => x.Key == "SecretKitCandidateVersion").Value &&
                request.Platform == $"{os}-{installation.Architecture}-{installation.Framework}" &&
                envelope.FixtureSettings.EnumerateObject().Count() == 2 && Path.IsPathFullyQualified(report));
            var stage = envelope.FixtureSettings.GetProperty("stage").GetString() ?? throw new InvalidOperationException();
            var input = envelope.FixtureSettings.GetProperty("input");
            var checks = StageChecks(stage);
            Require(Matches(request.Expected, checks));
            NativeLifetimeObservation? lifetime = null;
            string? deniedUse = null;
            string? recreatedUse = null;
            switch (stage)
            {
                case "smoke":
                    await FreeReadSmoke.VerifyAsync(input, token);
                    break;
                case "recreation":
                    recreatedUse = await FreeReadSmoke.VerifyRecreationAsync(input, token);
                    break;
                case "denied":
                    await FreeReadSmoke.VerifyDeniedAsync(input, async (runtime, ct) =>
                        deniedUse = await RenewDeniedActorAsync(runtime, input, ct), token);
                    Require(deniedUse is not null);
                    break;
                case "controlled" or "local-refusal":
                    Require(!input.EnumerateObject().Any());
                    if (stage == "controlled") await FaultsAsync(token);
                    else await RefusalsAsync(token);
                    break;
                case "lifetime" or "auth-denied":
                    lifetime = await LifetimeAsync(input.Deserialize<Credentials>(NativeRunProtocol.JsonOptions)!,
                        stage == "auth-denied", token);
                    break;
                case "write-denied" or "write-create" or "write-update":
                    await WriteAsync(input.Deserialize<Change>(NativeRunProtocol.JsonOptions)!, stage, token);
                    break;
                default:
                    return 1;
            }

            // Only stage-local observations leave the process. Witness and allocation digests are host-owned.
            var result = new NativeRunResult
            {
                Policy = request.Policy, Purpose = request.Purpose, Provider = request.Provider, Kind = request.Kind,
                Platform = request.Platform, Version = request.Version, SourceCommit = request.SourceCommit,
                ScopeSha256 = request.ScopeSha256, RunId = request.RunId, RunAttempt = request.RunAttempt,
                JobId = request.JobId, StartedAt = started, CompletedAt = DateTimeOffset.UtcNow,
                LifetimeObservation = lifetime, DeniedUseSha256 = deniedUse, RecreatedUseSha256 = recreatedUse,
                Installation = installation, Prerequisites = [],
                Cases = request.Expected.Select(d => Complete(d, checks)).ToArray()
            };
            await using var stream = new FileStream(report, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await JsonSerializer.SerializeAsync(stream, result, NativeRunProtocol.JsonOptions, token);
            return 0;
        }
        catch { return 1; }
    }

    private static NativeCaseResult Complete(NativeCaseDefinition observation,
        Dictionary<(string, string, string), string> checks)
    {
        var key = observation.Key;
        if (!checks.Remove((key.Operation, key.Variant, key.Case), out string? kind))
            throw new InvalidOperationException("preview-unobserved");
        return new NativeCaseResult
        {
            Provider = key.Provider, Operation = key.Operation, Variant = key.Variant, Scope = key.Scope,
            Case = key.Case, ObservationKind = kind, Passed = true, EffectObserved = true,
            ReasonCode = "observed", CleanupIncomplete = false
        };
    }

    private static bool Matches(NativeCaseDefinition[] expected, Dictionary<(string, string, string), string> checks) =>
        expected.Length == checks.Count && expected.All(d => checks.TryGetValue(
            (d.Key.Operation, d.Key.Variant, d.Key.Case), out var kind) && kind == d.ObservationKind);

    // The installed child knows only the checks its own stage performs. Never promote arbitrary request rows.
    private static Dictionary<(string, string, string), string> StageChecks(string stage)
    {
        var checks = new Dictionary<(string, string, string), string>();
        string kind = stage switch
        {
            "controlled" => "controlled-fault",
            "local-refusal" => "local-refusal",
            _ => "real-provider"
        };
        void Covers(string operation, string[] variants, bool loss = false)
        {
            string[] cases = stage switch
            {
                "controlled" => ["cancellation-boundary"],
                "local-refusal" => ["selected-contract", "independent-effect", "denied-authority", "cancellation-boundary"],
                "auth-denied" or "denied" or "write-denied" => ["denied-authority"],
                "recreation" => ["resource-recreation"],
                _ => ["selected-contract", "independent-effect"]
            };
            if (loss && stage is "controlled" or "local-refusal") cases = [.. cases, "lost-response-no-replay"];
            if (stage == "controlled" && operation == "InfisicalClient.ReadNativeAsync")
                cases = [.. cases, "missing-provenance"];
            foreach (string variant in variants)
                foreach (string name in cases)
                    checks.Add(("i.runtime." + operation, variant, name), kind);
        }

        if (stage is "smoke" or "denied" or "controlled" or "recreation")
            Covers("InfisicalClient.ReadNativeAsync", ["latest.Raw.direct", "version.Raw.direct"]);
        if (stage is "smoke" or "denied" or "controlled")
        {
            Covers("InfisicalClient.ReadAsync", ["latest.Raw.direct", "version.Raw.direct"]);
            Covers("InfisicalClient.InspectAsync", ["direct-folder.metadata.complete", "direct-folder.metadata.item-budget"]);
            Covers("InfisicalSecretScope.ReadAsync", ["latest.Raw.direct.scoped-key", "latest.Raw.direct.optional-secret",
                "latest.Raw.direct.absent"]);
            Covers("InfisicalSecretScope.GetSecretAsync", ["latest.Raw.direct.required-secret"]);
            Covers("InfisicalSecretScope.InspectAsync", ["direct-folder.metadata.selected-key",
                "direct-folder.metadata.incomplete-missing-unknown"]);
        }
        if (stage is "lifetime" or "auth-denied" or "controlled")
        {
            Covers("InfisicalUniversalAuthentication.LoginAsync", ["organizationSlug.omitted"], loss: true);
            Covers("InfisicalRuntimeSession.OpenUniversalAsync", ["organizationSlug.omitted", "lifetime.finite"], loss: true);
            Covers("InfisicalRuntimeSession.EnsureAuthenticatedAsync",
                ["organizationSlug.omitted", "lifetime.finite", "deferred.single-admission"], loss: true);
        }
        if (stage is "lifetime" or "denied" or "controlled")
        {
            Covers("InfisicalPeriodicTokenSession.GetTokenAsync", ["selector.exact", "lifetime.Finite"]);
            Covers("InfisicalPeriodicTokenSession.RenewAsync", ["lifetime.Finite"], loss: true);
        }
        if (stage is "write-create" or "write-denied" or "controlled")
        {
            Covers("InfisicalClient.CreateAsync", ["shared.raw.unversioned.Applied"], loss: true);
            Covers("InfisicalMutationOperation.ExecuteAsync", ["create.shared.raw.unversioned"], loss: true);
        }
        if (stage is "write-update" or "write-denied" or "controlled")
        {
            Covers("InfisicalClient.UpdateValueAsync", ["shared.raw.unversioned.Applied"], loss: true);
            Covers("InfisicalMutationOperation.ExecuteAsync", ["update.shared.raw.unversioned"], loss: true);
        }
        if (stage == "local-refusal")
        {
            string[] terminal = ["lifetime.Unknown.recovery-required", "session.expired", "session.recovery-required"];
            Covers("InfisicalPeriodicTokenSession.GetTokenAsync", terminal);
            Covers("InfisicalPeriodicTokenSession.RenewAsync", terminal, loss: true);
            Covers("InfisicalMutationOperation.ExecuteAsync", ["pre-dispatch-recovery", "dispatched-no-replay"], loss: true);
        }
        return checks;
    }

    internal sealed class Challenge(Uri origin, string header = "X-SecretKit-Issuance", HttpMessageHandler? wire = null)
        : DelegatingHandler(wire ?? new InfisicalNetworkOptions().CreateSafePrimaryHandler(origin))
    {
        private readonly string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        internal string Digest => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(nonce)));
        internal InfisicalNetworkOptions Network => new() { Transport = InfisicalTransportOptions.HostControlled(this) };

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            request.Headers.Add(header, nonce);
            return base.SendAsync(request, token);
        }
    }

    private static async Task ProtectedUseAsync(Uri origin, InfisicalSecretAddress address, Challenge challenge,
        InfisicalAccessToken access, bool denied, CancellationToken token)
    {
        await using var connection = new InfisicalConnection(origin, new Tokens(access.Material, access.ExpiresAt),
            challenge.Network);
        var result = await new InfisicalSecretClient(connection).ReadAsync(new(connection.Authority, address), token);
        using var read = result.TryGetValue(out var selected) ? selected : null;
        Require(denied ? result.Error?.Category == SecretErrorCategory.Denied : read is not null);
    }

    private static async Task<string> RenewDeniedActorAsync(InfisicalRuntimeSession runtime, JsonElement input,
        CancellationToken token)
    {
        var origin = new Uri(input.GetProperty("origin").GetString()!);
        var address = new InfisicalSecretAddress(input.GetProperty("projectId").GetString()!,
            input.GetProperty("environment").GetString()!, input.GetProperty("folder").GetString()!,
            input.GetProperty("key").GetString()!);
        using var challenge = new Challenge(origin);
        var session = runtime.TokenSession;
        using var before = (await session.GetTokenAsync(token)).Value;
        await ProtectedUseAsync(origin, address, challenge, before, denied: true, token);
        Require(await RejectedRenewalAsync(session, token));
        await ProtectedUseAsync(origin, address, challenge, before, denied: true, token);
        return challenge.Digest;
    }

    private static async Task<bool> RejectedRenewalAsync(InfisicalPeriodicTokenSession session, CancellationToken token)
    {
        var renewal = await session.RenewAsync(token);
        return renewal.Error?.Category == SecretErrorCategory.Denied &&
            session.LastRenewal?.Evidence == InfisicalRenewalEvidence.Rejected &&
            session.State == InfisicalTokenSessionState.RecoveryRequired &&
            (await session.GetTokenAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired;
    }

    private static async Task<NativeLifetimeObservation?> LifetimeAsync(Credentials input, bool denied,
        CancellationToken token)
    {
        Require(input.TtlSeconds is >= 6 and <= 60 && input.MaximumTtlSeconds > input.TtlSeconds &&
            input.MaximumTtlSeconds <= 120 && Credential(input.ClientSecret) && Credential(input.DirectSecret) &&
            Credential(input.DeferredSecret) && input.DirectSecret != input.DeferredSecret &&
            input.ClientSecret != input.DirectSecret && input.ClientSecret != input.DeferredSecret);
        var options = new InfisicalRuntimeOptions
        {
            Origin = new Uri(input.Origin), ClientId = input.ClientId, Lifetime = InfisicalTokenLifetime.Finite,
            RenewBefore = TimeSpan.FromSeconds(1)
        };
        var address = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key);
        using var challenge = new Challenge(options.Origin);
        var attempt = new InfisicalRuntimeOpenAttempt();
        using var directSecret = SecretMaterial.FromText(input.DirectSecret);
        var direct = await InfisicalRuntimeSession.OpenUniversalAsync(options, directSecret, attempt, token);
        await using var opened = direct.TryGetValue(out var selected) ? selected : null;
        Require(denied ? direct.Error?.Category == SecretErrorCategory.Denied &&
            attempt.LoginReceipt?.Evidence == DispatchEvidence.Rejected :
            opened is { IsAuthenticated: true } && attempt.LoginReceipt?.Evidence == DispatchEvidence.Applied);
        using var auth = new InfisicalUniversalAuthentication(options.Origin, challenge.Network);
        using var secret = SecretMaterial.FromText(input.ClientSecret);
        var receipt = auth.CreateReceipt();
        var result = await auth.LoginAsync(input.ClientId, secret, receipt, cancellationToken: token);
        var reply = DateTimeOffset.UtcNow;
        using var login = result.TryGetValue(out var value) ? value : null;
        NativeLifetimeObservation? observed = null;
        if (denied)
            Require(result.Error?.Category == SecretErrorCategory.Denied && receipt.Evidence == DispatchEvidence.Rejected);
        else
        {
            Require(receipt.Evidence == DispatchEvidence.Applied && login is not null &&
                login.ExpiresIn == TimeSpan.FromSeconds(input.TtlSeconds) &&
                login.AccessTokenMaxTtl == TimeSpan.FromSeconds(input.MaximumTtlSeconds) &&
                opened!.TokenSession.ReportedMaximumTtl == login.AccessTokenMaxTtl);
            var first = login!.RequestStartedAt;
            var expires = first + login.ExpiresIn;
            var bound = login.BindLifetimeEvidence(new()
            {
                OriginalIssuedAt = first, Lifetime = InfisicalTokenLifetime.Finite,
                ReportedMaximumTtl = login.AccessTokenMaxTtl, ExpiresAt = expires
            });
            await using var session = InfisicalPeriodicTokenSession.FromLogin(login, bound,
                options.RenewBefore, TimeSpan.FromSeconds(5), challenge.Network);
            using var initial = (await session.GetTokenAsync(token)).Value;
            Require(initial.ExpiresAt == expires);
            await ProtectedUseAsync(options.Origin, address, challenge, initial, denied: false, token);
            await AtAsync(first + login.ExpiresIn / 2, token);
            Require((await session.RenewAsync(token)).Value.Evidence == InfisicalRenewalEvidence.Applied);
            using var renewed = (await session.GetTokenAsync(token)).Value;
            Require(renewed.ExpiresAt > expires && renewed.ExpiresAt <= first + login.AccessTokenMaxTtl);
            await ProtectedUseAsync(options.Origin, address, challenge, renewed, denied: false, token);
            await AtAsync(renewed.ExpiresAt!.Value, token);
            var atExpiry = DateTimeOffset.UtcNow;
            Require(session.State == InfisicalTokenSessionState.Expired &&
                (await session.GetTokenAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired &&
                (await session.RenewAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired &&
                !opened!.IsAuthenticated);
            observed = new()
            {
                IssuanceSha256 = challenge.Digest, RequestStartedAt = first, ReplyAt = reply, ExpiresAt = expires,
                RenewedExpiresAt = renewed.ExpiresAt.Value, ExpiryObservedAt = atExpiry,
                MaximumTtlSeconds = input.MaximumTtlSeconds
            };
        }

        // A fresh credential is required even if the previous session expired without a renewal.
        await using var deferred = InfisicalRuntimeSession.CreateDeferred(options,
            _ => ValueTask.FromResult(SecretMaterial.FromText(input.DeferredSecret)));
        var pending = deferred.EnsureAuthenticatedAsync(token);
        var joined = await deferred.EnsureAuthenticatedAsync(token);
        var completed = await pending;
        Require(denied ? completed.Error?.Category == SecretErrorCategory.Denied &&
            joined.Error?.Category == SecretErrorCategory.Denied &&
            deferred.OpeningAttempt.LoginReceipt?.Evidence == DispatchEvidence.Rejected :
            completed.IsSuccess && joined.IsSuccess && deferred.IsAuthenticated &&
            deferred.TokenSession.ReportedMaximumTtl == TimeSpan.FromSeconds(input.MaximumTtlSeconds) &&
            deferred.OpeningAttempt.LoginReceipt?.Evidence == DispatchEvidence.Applied);
        return observed;
    }

    private static async Task AtAsync(DateTimeOffset target, CancellationToken token)
    {
        var clock = TimeProvider.System;
        var remaining = target - clock.GetUtcNow();
        Require(remaining > TimeSpan.Zero && remaining <= TimeSpan.FromMinutes(2));
        // A single deadline probe. The host separately arms and validates the provider's expiry observation.
        await Task.Delay(TimeSpan.FromMilliseconds(Math.Ceiling(remaining.TotalMilliseconds)), clock, token);
    }

    private static bool Credential(string text) => text.Length is > 0 and <= 16384 &&
        text.All(c => c is > ' ' and < (char)127);

    private sealed class Tokens(SecretMaterial token, DateTimeOffset? expires = null) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(token.Copy(), expires)));
        }
    }

    private static async Task WriteAsync(Change input, string stage, CancellationToken token)
    {
        bool denied = stage == "write-denied";
        bool update = stage == "write-update";
        Require(Credential(input.Token) && input.Value.Length is > 0 and <= 4096 &&
            input.PreviousVersion == (update ? 1 : 0));
        using var access = SecretMaterial.FromText(input.Token);
        using var value = SecretMaterial.FromText(input.Value);
        await using var connection = new InfisicalConnection(new Uri(input.Origin), new Tokens(access));
        var target = new SecretReference(connection.Authority,
            new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key));
        var client = new InfisicalSecretClient(connection);
        var operation = update ? client.PrepareUpdateValue(target, value) : client.PrepareCreate(target, value);
        var result = await operation.ExecuteAsync(token);
        if (denied)
        {
            Require(result.Error?.Category == SecretErrorCategory.Denied &&
                operation.Receipt.Evidence == DispatchEvidence.Rejected);
            var deniedUpdate = client.PrepareUpdateValue(target, value);
            Require((await deniedUpdate.ExecuteAsync(token)).Error?.Category == SecretErrorCategory.Denied &&
                deniedUpdate.Receipt.Evidence == DispatchEvidence.Rejected);
            return;
        }
        Require(operation.Receipt.Evidence == DispatchEvidence.Applied &&
            result.Value.Disposition == InfisicalChangeDisposition.Applied &&
            result.Value.Version == (input.PreviousVersion + 1).ToString(CultureInfo.InvariantCulture));
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("preview-stage-failed");
    }

    internal static async Task RunControlsAsync()
    {
        var stage = StageChecks("write-create");
        var definitions = stage.Select(check => new NativeCaseDefinition(new NativeCaseKey
        {
            Provider = "Infisical", Scope = "offline", Operation = check.Key.Item1,
            Variant = check.Key.Item2, Case = check.Key.Item3
        }, "offline") { ObservationKind = check.Value }).ToArray();
        Require(Matches(definitions, stage) && !Matches(definitions, StageChecks("write-update")) &&
            !Matches(definitions[1..], stage));
        var first = definitions[0];
        foreach (var substitution in new[]
        {
            first with { Key = first.Key with { Operation = "i.runtime.InfisicalClient.UpdateValueAsync" } },
            first with { Key = first.Key with { Variant = "pre-dispatch-recovery" } },
            first with { Key = first.Key with { Case = "lost-response-no-replay" } },
            first with { ObservationKind = "controlled-fault" }
        })
        {
            definitions[0] = substitution;
            Require(!Matches(definitions, stage));
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await FaultsAsync(timeout.Token);
        await RefusalsAsync(timeout.Token);
        foreach (bool deny in new[] { true, false })
        {
            using var wire = new FaultWire { DenyRenewal = deny };
            using var access = SecretMaterial.FromText("controlled");
            var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
            await using var session = new InfisicalPeriodicTokenSession(new("https://controlled.invalid"), access,
                Evidence(DateTimeOffset.UtcNow), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5), network);
            Require(await RejectedRenewalAsync(session, timeout.Token) == deny &&
                session.LastRenewal?.Evidence == (deny ? InfisicalRenewalEvidence.Rejected : InfisicalRenewalEvidence.Applied));
        }
    }

    private static InfisicalTokenLifetimeEvidence Evidence(DateTimeOffset now) => new()
    {
        OriginalIssuedAt = now, ExpiresAt = now.AddMinutes(2),
        ReportedMaximumTtl = TimeSpan.FromMinutes(3), Lifetime = InfisicalTokenLifetime.Finite
    };

    private static async Task RefusalsAsync(CancellationToken token)
    {
        using var wire = new FaultWire();
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
        var clock = new Clock();
        using var material = SecretMaterial.FromText("controlled");
        var origin = new Uri("https://controlled.invalid");
        foreach (string state in new[] { "expired", "unknown", "lost" })
        {
            var evidence = state == "unknown" ? new InfisicalTokenLifetimeEvidence
            {
                OriginalIssuedAt = clock.Now, ExpiresAt = clock.Now.AddMinutes(2),
                ReportedMaximumTtl = TimeSpan.Zero, Lifetime = InfisicalTokenLifetime.Unknown
            } : Evidence(clock.Now);
            await using var session = new InfisicalPeriodicTokenSession(origin, state == "lost" ? null : material,
                evidence, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5), network, clock);
            if (state == "expired")
            {
                using var copy = (await session.GetTokenAsync(token)).Value;
                clock.Now = evidence.ExpiresAt;
                Require(session.State == InfisicalTokenSessionState.Expired);
            }
            else Require(session.State == InfisicalTokenSessionState.RecoveryRequired);
            await CancelledAsync(async ct => (await session.GetTokenAsync(ct)).Value.Dispose());
            await CancelledAsync(async ct => await session.RenewAsync(ct));
            Require((await session.GetTokenAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired &&
                (await session.RenewAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired &&
                session.LastRenewal is null && wire.Requests == 0);
        }

        await using var connection = new InfisicalConnection(origin, new Tokens(material), network, clock);
        var target = new SecretReference(connection.Authority, new InfisicalSecretAddress("p", "e", "/", "k"));
        var operation = new InfisicalSecretClient(connection).PrepareCreate(target, material);
        var receipt = operation.Receipt;
        await CancelledAsync(async ct => await operation.ExecuteAsync(ct));
        Require(receipt.Evidence == DispatchEvidence.NotDispatched && wire.Requests == 0);
        wire.Apply = true;
        Require((await operation.ExecuteAsync(token)).Value.Disposition == InfisicalChangeDisposition.Applied &&
            receipt.Evidence == DispatchEvidence.Applied && ReferenceEquals(receipt, operation.Receipt));
        await RejectReplayAsync(operation, token);
        Require(wire.Requests == 1 && receipt.Evidence == DispatchEvidence.Applied);
    }

    private static async Task FaultsAsync(CancellationToken token)
    {
        using var wire = new FaultWire();
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
        var options = new InfisicalRuntimeOptions
        {
            Origin = new Uri("https://controlled.invalid"), ClientId = "controlled",
            Network = network, Lifetime = InfisicalTokenLifetime.Finite
        };
        using var material = SecretMaterial.FromText("controlled");
        await using var connection = new InfisicalConnection(options.Origin, new Tokens(material), network);
        var client = new InfisicalSecretClient(connection);
        var scoped = connection.CreateScope("p", "e");
        await CancelledAsync(async ct => (await scoped.ReadAsync("k", ct)).Value.Dispose());
        await CancelledAsync(async ct => (await scoped.GetSecretAsync("k", ct)).Dispose());
        foreach (int limit in new[] { 1, 1000 })
            await CancelledAsync(async ct => await scoped.InspectAsync("k", limit, ct));
        foreach (int? version in new int?[] { null, 1 })
        {
            var reference = new SecretReference(client.Authority, new InfisicalSecretAddress("p", "e", "/", "k", version));
            await CancelledAsync(async ct => (await client.ReadAsync(reference, ct)).Value.Dispose());
            await CancelledAsync(async ct => (await client.ReadNativeAsync(reference, ct)).Value.Dispose());
            int count = wire.Requests;
            var missing = await client.ReadNativeAsync(reference, token);
            Require(!missing.IsSuccess && missing.Error?.Code == SecretErrorCode.UncertainResponse &&
                wire.Requests == count + 1);
            using var portable = (await client.ReadAsync(reference, token)).Value;
            Require(portable.Observation.Version == "1" &&
                portable.Material.UseUtf8(static bytes => bytes.SequenceEqual("controlled"u8)));
        }

        int reads = wire.Requests;
        using var login = new InfisicalUniversalAuthentication(options.Origin, network);
        var receipt = login.CreateReceipt();
        await CancelledAsync(async ct => (await login.LoginAsync(options.ClientId, material, receipt, cancellationToken: ct)).Value.Dispose());
        var attempt = new InfisicalRuntimeOpenAttempt();
        await CancelledAsync(async ct => await InfisicalRuntimeSession.OpenUniversalAsync(options, material, attempt, ct));
        await using var deferred = InfisicalRuntimeSession.CreateDeferred(options, _ => ValueTask.FromResult(material.Copy()));
        await CancelledAsync(async ct => await deferred.EnsureAuthenticatedAsync(ct));
        Require(receipt.Evidence == DispatchEvidence.NotDispatched && attempt.LoginReceipt is null &&
            deferred.OpeningAttempt.LoginReceipt is null && wire.Requests == reads);
        var lost = await login.LoginAsync(options.ClientId, material, receipt, cancellationToken: token);
        Require(!lost.IsSuccess && receipt.Evidence == DispatchEvidence.PossiblyDispatched);
        attempt = new InfisicalRuntimeOpenAttempt();
        Require(!(await InfisicalRuntimeSession.OpenUniversalAsync(options, material, attempt, token)).IsSuccess &&
            attempt.LoginReceipt?.Evidence == DispatchEvidence.PossiblyDispatched &&
            !(await InfisicalRuntimeSession.OpenUniversalAsync(options, material, attempt, token)).IsSuccess);
        Require(!(await deferred.EnsureAuthenticatedAsync(token)).IsSuccess &&
            deferred.OpeningAttempt.LoginReceipt?.Evidence == DispatchEvidence.PossiblyDispatched &&
            !(await deferred.EnsureAuthenticatedAsync(token)).IsSuccess && wire.Requests == reads + 3);
        await using var session = new InfisicalPeriodicTokenSession(options.Origin, material, Evidence(DateTimeOffset.UtcNow),
            TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5), network);
        await CancelledAsync(async ct => (await session.GetTokenAsync(ct)).Value.Dispose());
        await CancelledAsync(async ct => await session.RenewAsync(ct));
        Require(session.LastRenewal is null && wire.Requests == reads + 3);
        Require(!(await session.RenewAsync(token)).IsSuccess &&
            session.LastRenewal?.Evidence == InfisicalRenewalEvidence.PossiblyDispatched &&
            session.State == InfisicalTokenSessionState.RecoveryRequired &&
            (await session.RenewAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired && wire.Requests == reads + 4);

        var target = new SecretReference(client.Authority, new InfisicalSecretAddress("p", "e", "/", "k"));
        foreach (var operation in new[] { client.PrepareCreate(target, material), client.PrepareUpdateValue(target, material) })
        {
            int before = wire.Requests;
            await CancelledAsync(async ct => await operation.ExecuteAsync(ct));
            Require(operation.Receipt.Evidence == DispatchEvidence.NotDispatched && wire.Requests == before);
            Require((await operation.ExecuteAsync(token)).Error?.Category == SecretErrorCategory.Unknown &&
                operation.Receipt.Evidence == DispatchEvidence.PossiblyDispatched);
            await RejectReplayAsync(operation, token);
            Require(wire.Requests == before + 1 && operation.Receipt.Evidence == DispatchEvidence.PossiblyDispatched);
        }
    }

    private static async Task CancelledAsync(Func<CancellationToken, Task> action)
    {
        try { await action(new CancellationToken(canceled: true)); }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("preview-cancellation");
    }

    private static async Task RejectReplayAsync(InfisicalMutationOperation operation, CancellationToken token)
    {
        try { await operation.ExecuteAsync(token); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException("preview-replay");
    }

    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FaultWire : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal bool Apply { get; set; }
        internal bool? DenyRenewal { get; init; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Requests++;
            if (DenyRenewal is { } deny)
                return Task.FromResult(new HttpResponseMessage(deny ? HttpStatusCode.Forbidden : HttpStatusCode.OK)
                {
                    Content = new StringContent(deny ? "{}" :
                        """{"accessToken":"controlled-renewed","tokenType":"Bearer","expiresIn":120,"accessTokenMaxTTL":180}""")
                });
            if (request.Method != HttpMethod.Get && !Apply) throw new HttpRequestException();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(Apply
                    ? """{"secret":{"secretKey":"k","workspace":"p","environment":"e","version":1}}"""
                    : """{"secret":{"id":"","_id":"r","workspace":"p","environment":"e","secretPath":"/","type":"shared","version":1,"secretKey":"k","secretValueHidden":false,"secretValue":"controlled","secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}}""")
            });
        }
    }
}
