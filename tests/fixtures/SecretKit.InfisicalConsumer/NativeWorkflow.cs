using System.Globalization;
#if INSTALLED_LOCAL_CONSUMER
using System.Reflection;
#endif
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecretKit.Core;
using SecretKit.Infisical;

// Shared with the nonpackable conformance host. No management or database dependency.
internal static class NativeWorkflow
{
    internal const int MaximumEnvelopeBytes = 131072;
    private static readonly Regex PackageVersion = new(
        @"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-z][a-z0-9-]*(\.(0|[1-9][0-9]*|[a-z][a-z0-9-]*))*)?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static readonly string[] CaseIds =
    [
        "read", "read-native", "inspect", "repeat-revision", "selected-revision",
        "denied-read", "runtime-write-denied", "create", "update-value",
        "pending-approval", "recreation", "universal-login", "get-token",
        "renew-token", "expired-token", "explicit-recovery", "network", "cleanup",
        "deployment-binding", "actor-binding", "policy-binding"
    ];
    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        MaxDepth = 16
    };

    internal static LocalNativeInput Parse(byte[] bytes)
    {
        try
        {
            Require(bytes.Length is > 0 and <= MaximumEnvelopeBytes);
            using JsonDocument document = JsonDocument.Parse(bytes, new() { MaxDepth = 16 });
            Unique(document.RootElement);
            LocalNativeWire wire = JsonSerializer.Deserialize<LocalNativeWire>(bytes, JsonOptions)!;
            Require(wire.SchemaVersion == 1 && wire.Kind == "local-native-run" &&
                wire.ProfileId == "infisical-runtime" && wire.Authority == "owned-local-native-execution");
            LocalNativeSettings settings = wire.Settings.Deserialize<LocalNativeSettings>(JsonOptions)!;
            Validate(settings);
            ValidateBinding(wire.Binding);
            if (settings.Issuance is { } proof)
            {
                Require(proof.Kind == "owned-causal-issuance-v1" && Guid.TryParseExact(proof.RunId, "N", out _) &&
                    proof.Owner == settings.Owner && proof.ProjectId == settings.ProjectId &&
                    proof.RecordSha256 == wire.Binding.RecordSha256 &&
                    proof.Environment == settings.Environment && proof.Folder == settings.Folder &&
                    proof.ForeignProjectId != settings.ProjectId &&
                    Guid.TryParseExact(proof.ForeignProjectId, "D", out _) &&
                    proof.ForeignEnvironment == "dev" && proof.ForeignFolder == "/" &&
                    proof.ForeignKey.StartsWith("SDK_", StringComparison.Ordinal) &&
                    proof.ExpectedReadValue.Length == 64 && proof.ForeignValue.Length == 64 &&
                    proof.TrialIds.SequenceEqual(NativeLifetimeTrials.Ids));
            }
            return new(wire.Binding, settings);
        }
        catch (Exception error) when (error is JsonException or ArgumentException or
            InvalidOperationException or NullReferenceException)
        {
            throw new InvalidOperationException("local-native-admission");
        }
    }

    internal static void ValidateBinding(LocalNativeBinding binding)
    {
        string[] packages = ["SecretKit.Core", "SecretKit.Infisical",
            "SecretKit.Extensions.Configuration", "SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical"];
        // The source-built host compares against its frozen profile. The installed
        // child independently checks the exact version used to restore its packages.
#if INSTALLED_LOCAL_CONSUMER
        string? installedVersion = typeof(NativeWorkflow).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(attribute => attribute.Key == "SecretKitCandidateVersion").Value;
        Require(binding.Version == installedVersion);
#endif
        Require(binding.Version is { Length: > 0 and <= 128 } && PackageVersion.IsMatch(binding.Version) &&
            Hash(binding.ProfileSha256) &&
            Hash(binding.SourceSha256) && Hash(binding.RecordSha256) &&
            binding.Packages.Length == packages.Length && binding.Packages.All(p => Hash(p.Sha256)) &&
            binding.Packages.Select(p => p.Id).Order(StringComparer.Ordinal)
                .SequenceEqual(packages.Order(StringComparer.Ordinal)));
    }

    private static void Validate(LocalNativeSettings s)
    {
        var origin = new Uri(s.Origin, UriKind.Absolute);
        Require(origin.UserInfo.Length == 0 && origin.AbsolutePath == "/" &&
            origin.Query.Length == 0 && origin.Fragment.Length == 0 &&
            (origin.Scheme == "https" && !s.AllowLoopbackDevelopmentHttp ||
                origin.Scheme == "http" && origin.Host == "127.0.0.1" &&
                !origin.IsDefaultPort && s.AllowLoopbackDevelopmentHttp));
        Require(s.Owner.Length == 22 && s.Owner.StartsWith("secretkit-sdk-", StringComparison.Ordinal) &&
            s.Owner[14..].All(char.IsAsciiHexDigit) && Guid.TryParseExact(s.OrganizationId, "D", out _) &&
            Guid.TryParseExact(s.ProjectId, "D", out _) && Text(s.Environment, 128) &&
            s.Folder == "/" + s.Owner && s.Edition is "oss" or "enterprise" or "cloud" &&
            Version.TryParse(s.ServerVersion, out _) && s.SelectedVersion is null or > 0);
        string prefix = "SDK_" + s.Owner[14..].ToUpperInvariant() + "_";
        string[] keys = s.ApprovalKey is null ? [s.ReadKey, s.WriteKey] : [s.ReadKey, s.WriteKey, s.ApprovalKey];
        Require(keys.Distinct(StringComparer.Ordinal).Count() == keys.Length &&
            keys.All(k => Text(k, 128) && k.StartsWith(prefix, StringComparison.Ordinal) &&
                k.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')));
        LocalNativeActor[] actors = [s.Setup, s.Runtime, s.Denied, s.Writer, s.Observer];
        Require(actors.All(a => Guid.TryParseExact(a.Id, "D", out _) && Text(a.Token, 16384) &&
                a.Token.All(c => c > ' ' && c < 127)) &&
            actors.Select(a => a.Id).Distinct(StringComparer.Ordinal).Count() == 5 &&
            actors.Select(a => a.Token).Distinct(StringComparer.Ordinal).Count() == 5);
        if (s.Authentication is { } auth)
        {
            Require(auth.ActorId == s.Runtime.Id && Text(auth.ClientId, 1024) &&
                Text(auth.ClientSecret, 16384) && Hash(auth.PolicyEvidenceSha256) &&
                (auth.Lifetime == "finite" && auth.PeriodSeconds is null ||
                    auth.Lifetime == "periodic" && auth.PeriodSeconds is > 0 and <= 86400) &&
                (auth.RecoveryClientSecret is null || Text(auth.RecoveryClientSecret, 16384) &&
                    auth.RecoveryClientSecret != auth.ClientSecret));
        }
    }

    internal static LocalNativeReport EmptyReport(LocalNativeInput input) =>
        new(1, "local-native-observation-not-public-approval", input.Binding, input.Settings.ServerVersion,
            "v4", input.Settings.Edition, System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier,
            CaseIds.Select(id => new LocalNativeCase(id, "unavailable",
                id is "deployment-binding" or "actor-binding" or "policy-binding" ?
                    "authoritative-proof-unavailable" : "not-observed")).ToArray())
        { ProofRun = input.Settings.Issuance?.RunId };

    internal static bool IsSuppliedRun(string? run) =>
        run is { Length: 32 } && Guid.TryParseExact(run, "N", out var id) && id != Guid.Empty;

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args.Length != 1 || !Path.IsPathFullyQualified(args[0]) || File.Exists(args[0]))
            return 2;
        LocalNativeReport? report = null;
        bool published = false;
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(4));
            byte[] bytes = await ReadEnvelopeAsync(Console.In, deadline.Token);
            LocalNativeInput input;
            try { input = Parse(bytes); }
            finally { Array.Clear(bytes); }
            report = EmptyReport(input);
            if (input.Settings.Issuance is null)
            {
                byte[] frame = await ReadEnvelopeAsync(Console.In, deadline.Token);
                try
                {
                    string? run = JsonSerializer.Deserialize<string>(frame, JsonOptions);
                    Require(IsSuppliedRun(run));
                    report = report with { SuppliedRun = run };
                }
                finally { Array.Clear(frame); }
            }
            // Persist the complete denominator before credentials can leave the process.
            await WriteReportAsync(args[0], report, create: true);
            published = true;
            await ExecuteAsync(input, report, deadline.Token,
                () => WriteReportAsync(args[0], report, create: false));
            await WriteReportAsync(args[0], report, create: false);
            // Host teardown is deliberately a separate final observation.
            return report.Cases.Where(c => c.Id != "cleanup").All(c => c.Status == "passed") &&
                report.SupplementalCases.All(c => c.Status == "passed") ? 0 : 1;
        }
        catch
        {
            if (published && report is not null)
            {
                MarkExecutionIncomplete(report);
                try { await WriteReportAsync(args[0], report, create: false); }
                catch { /* Leave the last published checkpoint for the host. */ }
            }
            // Never render exception text, response bodies, credentials or coordinates.
            return 1;
        }
    }

    internal static void MarkExecutionIncomplete(LocalNativeReport report)
    {
        report.ExecutionCompleted = false;
        for (int i = 0; i < report.Cases.Length; i++)
            if (report.Cases[i].Reason == "not-observed")
                report.Cases[i] = report.Cases[i] with { Status = "unavailable", Reason = "execution-incomplete" };
    }

    internal static async Task ExecuteAsync(LocalNativeInput input, LocalNativeReport report, CancellationToken token,
        Func<Task> persist,
        Func<string, string, CancellationToken, Task<LocalTrialExchange>>? exchange = null,
        Func<string, string?, DispatchEvidence, CancellationToken, Task>? acknowledgeRenewal = null,
        TimeProvider? timeProvider = null, Func<DateTimeOffset, CancellationToken, Task>? probeArmed = null)
    {
        LocalNativeSettings s = input.Settings;
        Stream? controlOutput = null;
        using var runtime = new LocalNativeTokens(s.Runtime.Token);
        using var denied = new LocalNativeTokens(s.Denied.Token);
        using var writer = new LocalNativeTokens(s.Writer.Token);
        using var observer = new LocalNativeTokens(s.Observer.Token);
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ActivityHeadersPropagator = null
        };
        var network = new InfisicalNetworkOptions
        {
            AllowLoopbackDevelopmentHttp = s.AllowLoopbackDevelopmentHttp,
            Transport = InfisicalTransportOptions.HostControlled(handler)
        };
        Uri origin = new(s.Origin);
        await using var reader = new InfisicalConnection(origin, runtime, network);
        var readerSecrets = new InfisicalSecretClient(reader);
        await using var deniedReader = new InfisicalConnection(origin, denied, network);
        await using var writeClient = new InfisicalConnection(origin, writer, network);
        var writeClientSecrets = new InfisicalSecretClient(writeClient);
        await using var witness = new InfisicalConnection(origin, observer, network);
        var witnessSecrets = new InfisicalSecretClient(witness);
        SecretReference Select(InfisicalConnection client, string key, int? version = null) =>
            new(client.Authority, new InfisicalSecretAddress(s.ProjectId, s.Environment, s.Folder, key, version));
        async Task Observe(string id, Func<Task<bool>> action, bool independentlyObserved = true)
        {
            try
            {
                if (await action())
                    Set(id, independentlyObserved ? "passed" : "unavailable",
                        independentlyObserved ? "observed" : "observation-unavailable");
                else Set(id, "failed", "observed");
            }
            catch (ReceiptPersistenceFailure failure)
            {
                Set(id, "unavailable", failure.InnerExceptions[0] is OperationCanceledException
                    ? "deadline-or-cancellation" : "observation-unavailable");
                throw;
            }
            catch (OperationCanceledException) { Set(id, "unavailable", "deadline-or-cancellation"); }
            catch { Set(id, "unavailable", "observation-unavailable"); }
        }
        void Set(string id, string status, string reason) =>
            report.Cases[Array.IndexOf(CaseIds, id)] = new(id, status, reason);

        InfisicalSecretRevision? initial = null;
        await Observe("read-native", async () =>
        {
            var result = await readerSecrets.ReadNativeAsync(Select(reader, s.ReadKey), token);
            if (!result.IsSuccess) return false;
            using var read = result.Value;
            initial = read.Revision;
            return read.Revision.Version > 0 && (s.Issuance is null ||
                read.Material.Reveal() == s.Issuance.ExpectedReadValue);
        });
        await Observe("read", async () =>
        {
            var result = await readerSecrets.ReadAsync(Select(reader, s.ReadKey), token);
            if (!result.IsSuccess) return false;
            using var read = result.Value;
            return true;
        });
        await Observe("inspect", async () =>
        {
            var result = await new InfisicalInventoryClient(reader).InspectAsync(new InfisicalInventoryScope(reader.Authority,
                s.ProjectId, s.Environment, s.Folder), token);
            return result.IsSuccess && result.Value.IsComplete;
        });
        await Observe("repeat-revision", async () =>
        {
            var result = await witnessSecrets.ReadNativeAsync(Select(witness, s.ReadKey), token);
            if (!result.IsSuccess) return false;
            using var read = result.Value;
            return initial is not null && initial == read.Revision;
        });
        if (s.SelectedVersion is int version)
            await Observe("selected-revision", async () =>
            {
                var result = await readerSecrets.ReadNativeAsync(Select(reader, s.ReadKey, version), token);
                if (!result.IsSuccess) return false;
                using var read = result.Value;
                return read.Revision.Version == version;
            });
        await Observe("denied-read", async () =>
        {
            var result = await new InfisicalSecretClient(deniedReader).ReadNativeAsync(Select(deniedReader, s.ReadKey), token);
            if (result.IsSuccess) result.Value.Dispose();
            return result.Error?.Category == SecretErrorCategory.Denied;
        });
        using var material = SecretMaterial.FromText(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        using var replacementMaterial = SecretMaterial.FromText(Convert.ToHexString(
            System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        Require(material.Reveal() != replacementMaterial.Reveal());
        await Observe("runtime-write-denied", async () =>
        {
            SecretReference reference = Select(reader, s.ReadKey);
            var receipt = reader.CreateReceipt(reference);
            var result = await readerSecrets.UpdateValueAsync(reference, material, receipt, token);
            return result.Error?.Category == SecretErrorCategory.Denied && receipt.Evidence == DispatchEvidence.Rejected;
        });
        InfisicalSecretRevision? writtenRevision = null;
        await Observe("create", () => Change(s.WriteKey, create: true, pending: false));
        if (report.Cases[Array.IndexOf(CaseIds, "create")].Status == "passed")
            await Observe("update-value", () => Change(s.WriteKey, create: false, pending: false));
        if (s.ApprovalKey is not null)
            // Preserve the submission receipt, but no supported independent
            // approval-state observation contract is established on this surface.
            await Observe("pending-approval", () => Change(s.ApprovalKey, create: false, pending: true),
                independentlyObserved: false);
        if (s.Recreate && initial is { Version: 1 })
            await Observe("recreation", async () =>
            {
                await WriteControlAsync("LOCAL_RECREATE\n"u8.ToArray(), token);
                await RequireAcknowledgementAsync(Console.In, "continue", token);
                var result = await readerSecrets.ReadNativeAsync(Select(reader, s.ReadKey), token);
                if (!result.IsSuccess) return false;
                using var read = result.Value;
                return read.Revision.Version == initial.Version && read.Revision != initial;
            });
        Set("network", report.Cases[1].Status, "selected-origin-system-trust-and-proxy");
        if (s.Authentication is { } auth)
            await Authentication(auth);
        if (s.Issuance is { } issuance)
        {
            bool foreignDenied = false;
            try
            {
                SecretReference Foreign(InfisicalConnection client) => new(client.Authority,
                    new InfisicalSecretAddress(issuance.ForeignProjectId, issuance.ForeignEnvironment,
                        issuance.ForeignFolder, issuance.ForeignKey));
                var populated = await witnessSecrets.ReadNativeAsync(Foreign(witness), token);
                if (populated.IsSuccess)
                {
                    using var value = populated.Value;
                    var challenged = await readerSecrets.ReadNativeAsync(Foreign(reader), token);
                    if (challenged.IsSuccess) challenged.Value.Dispose();
                    foreignDenied = value.Material.Reveal() == issuance.ForeignValue &&
                        challenged.Error?.Code == SecretErrorCode.Denied;
                }
            }
            catch (OperationCanceledException) { }
            bool allowed = report.Cases.Single(c => c.Id == "read-native").Status == "passed";
            bool policy = allowed && foreignDenied &&
                report.Cases.Single(c => c.Id == "runtime-write-denied").Status == "passed" &&
                report.Cases.Single(c => c.Id == "denied-read").Status == "passed";
            Set("actor-binding", allowed && foreignDenied ? "passed" : "failed", "owned-causal-observation");
            Set("policy-binding", policy ? "passed" : "failed", "owned-causal-observation");
            Set("universal-login", allowed ? "passed" : "failed", "owned-causal-observation");
            Set("get-token", allowed ? "passed" : "failed", "observed");
            foreach (string id in NativeLifetimeTrials.Ids)
            {
                int index = Array.IndexOf(NativeLifetimeTrials.Ids, id);
                try
                {
                    LocalTrialExchange started = await Exchange(id, "start", token);
                    Require(started.Issued is null || started.Issued.Id == id);
                    report.SupplementalCases[index] = started.IsSuccess &&
                        started.Effect == DispatchEvidence.Applied && started.Issued is { } trial ?
                        await NativeLifetimeTrials.RunAsync(trial, s, handler, timeProvider ?? TimeProvider.System,
                            (operation, ct) => Exchange(id, operation, ct),
                            (value, effect, ct) => Acknowledge(id, value, effect, ct), token, probeArmed) :
                        new(id, "unavailable", "trial-unavailable");
                }
                catch (OperationCanceledException)
                { report.SupplementalCases[index] = new(id, "unavailable", "deadline-or-cancellation"); }
                catch { report.SupplementalCases[index] = new(id, "unavailable", "trial-unavailable"); }
                await persist();
            }
            foreach (var mapping in new[] { ("renew-token", "Q01"), ("expired-token", "Q03"), ("explicit-recovery", "Q06") })
            {
                var observed = report.SupplementalCases.Single(c => c.Id == mapping.Item2);
                Set(mapping.Item1, observed.Status, observed.Reason);
            }
        }
        report.ExecutionCompleted = true;
        // Setup and cleanup belong to the independently selected host, never this consumer.

        async Task<bool> Change(string key, bool create, bool pending)
        {
            SecretMaterial selectedMaterial = create ? material : replacementMaterial;
            SecretReference reference = Select(writeClient, key);
            var receipt = writeClient.CreateReceipt(reference);
            var result = create ? await CaptureCreateAsync(report, receipt,
                () => writeClientSecrets.CreateAsync(reference, selectedMaterial, receipt, token).AsTask(), persist) :
                await CaptureChangeAsync(report, receipt, pending,
                    () => writeClientSecrets.UpdateValueAsync(reference, selectedMaterial, receipt, token).AsTask(), persist);
            if (!result.IsSuccess) return false;
            if (pending) return result.Value.Disposition == InfisicalChangeDisposition.SubmittedForApproval &&
                receipt.Evidence == DispatchEvidence.Pending;
            if (result.Value.Disposition != InfisicalChangeDisposition.Applied || receipt.Evidence != DispatchEvidence.Applied)
                return false;
            var observed = await witnessSecrets.ReadNativeAsync(Select(witness, key), token);
            if (!observed.IsSuccess) return false;
            using var value = observed.Value;
            bool matched = result.Value.Version == value.Revision.Version.ToString(CultureInfo.InvariantCulture) &&
                value.Material.Reveal() == selectedMaterial.Reveal();
            if (create) writtenRevision = value.Revision;
            else matched &= writtenRevision is not null && value.Revision != writtenRevision;
            return matched;
        }

        async Task<LocalTrialExchange> Exchange(string id, string operation, CancellationToken ct)
        {
            if (exchange is not null) return await exchange(id, operation, ct);
            await WriteControlAsync(Encoding.UTF8.GetBytes($"LOCAL_TRIAL {id} {operation}\n"), ct);
            byte[] response = await ReadEnvelopeAsync(Console.In, ct);
            try
            {
                using var doc = JsonDocument.Parse(response);
                Unique(doc.RootElement);
                return JsonSerializer.Deserialize<LocalTrialExchange>(response, JsonOptions)!;
            }
            finally { Array.Clear(response); }
        }
        async Task Acknowledge(string id, string? value, DispatchEvidence effect, CancellationToken ct)
        {
            if (acknowledgeRenewal is not null) { await acknowledgeRenewal(id, value, effect, ct); return; }
            // This is protected parent/child IPC, not a report or diagnostic sink.
            await WriteRenewalFrameAsync(controlOutput ??= Console.OpenStandardOutput(), id, effect, value, ct);
            await RequireAcknowledgementAsync(Console.In, "acknowledged", ct);
        }

        async Task WriteControlAsync(byte[] frame, CancellationToken ct)
        {
            Stream output = controlOutput ??= Console.OpenStandardOutput();
            await output.WriteAsync(frame, ct);
            await output.FlushAsync(ct);
        }

        async Task Authentication(LocalNativeAuthentication auth)
        {
            using var authentication = new InfisicalUniversalAuthentication(origin, network);
            InfisicalUniversalLogin? login = null;
            try
            {
                await Observe("universal-login", async () =>
                {
                    using var secret = SecretMaterial.FromText(auth.ClientSecret);
                    var receipt = authentication.CreateReceipt();
                    var result = await authentication.LoginAsync(auth.ClientId, secret, receipt, cancellationToken: token);
                    if (!result.IsSuccess) return false;
                    login = result.Value;
                    return receipt.Evidence == DispatchEvidence.Applied;
                });
                if (login is not null && (auth.Lifetime == "periodic" || login.AccessTokenMaxTtl > TimeSpan.Zero))
                {
                    var evidence = login.BindLifetimeEvidence(new()
                    {
                        OriginalIssuedAt = login.RequestStartedAt,
                        ExpiresAt = login.Token.ExpiresAt!.Value,
                        Lifetime = auth.Lifetime == "periodic" ? InfisicalTokenLifetime.Periodic : InfisicalTokenLifetime.Finite,
                        Period = auth.PeriodSeconds is int period ? TimeSpan.FromSeconds(period) : null,
                        ReportedMaximumTtl = login.AccessTokenMaxTtl
                    });
                    await using var session = InfisicalPeriodicTokenSession.FromLogin(login, evidence,
                        TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(10), network);
                    await using var authenticated = new InfisicalConnection(origin, session, network);
                    await Observe("get-token", async () =>
                    {
                        var result = await new InfisicalSecretClient(authenticated).ReadNativeAsync(Select(authenticated, s.ReadKey), token);
                        if (!result.IsSuccess) return false;
                        using var read = result.Value;
                        return true;
                    });
                    if (!auth.ObserveExpiry)
                        await Observe("renew-token", async () =>
                            (await session.RenewAsync(token)).IsSuccess &&
                            session.LastRenewal?.Evidence == InfisicalRenewalEvidence.Applied);
                    else if (login.ExpiresIn <= TimeSpan.FromSeconds(45))
                        await Observe("expired-token", async () =>
                        {
                            // Time itself is the native behavior under observation. The response
                            // completion plus TTL is a conservative upper bound, not a reset
                            // of the session's original issue/expiry evidence.
                            DateTimeOffset upperExpiry = DateTimeOffset.UtcNow.Add(login.ExpiresIn);
                            await Task.Delay(upperExpiry - DateTimeOffset.UtcNow, token);
                            using var expired = new LocalNativeTokens(login.Token.Material.Reveal());
                            await using var expiredReader = new InfisicalConnection(origin, expired, network);
                            var rejected = await new InfisicalSecretClient(expiredReader).ReadNativeAsync(Select(expiredReader, s.ReadKey), token);
                            if (rejected.IsSuccess) rejected.Value.Dispose();
                            var local = await session.GetTokenAsync(token);
                            if (local.IsSuccess) local.Value.Dispose();
                            return rejected.Error?.Code == SecretErrorCode.Denied && local.Error?.Code == SecretErrorCode.RecoveryRequired;
                        });
                }
                if (auth.RecoveryClientSecret is not null &&
                    report.Cases[Array.IndexOf(CaseIds, "expired-token")].Status == "passed")
                    await Observe("explicit-recovery", async () =>
                    {
                        using var replacement = SecretMaterial.FromText(auth.RecoveryClientSecret);
                        var result = await authentication.LoginAsync(auth.ClientId, replacement,
                            authentication.CreateReceipt(), cancellationToken: token);
                        if (!result.IsSuccess) return false;
                        using var recovered = result.Value;
                        using var selected = new LocalNativeTokens(recovered.Token.Material.Reveal());
                        await using var recoveredReader = new InfisicalConnection(origin, selected, network);
                        var read = await new InfisicalSecretClient(recoveredReader).ReadNativeAsync(Select(recoveredReader, s.ReadKey), token);
                        if (!read.IsSuccess) return false;
                        read.Value.Dispose();
                        if (recovered.AccessTokenMaxTtl > TimeSpan.Zero || auth.Lifetime == "periodic")
                        {
                            var evidence = recovered.BindLifetimeEvidence(new()
                            {
                                OriginalIssuedAt = recovered.RequestStartedAt,
                                ExpiresAt = recovered.Token.ExpiresAt!.Value,
                                Lifetime = auth.Lifetime == "periodic" ? InfisicalTokenLifetime.Periodic : InfisicalTokenLifetime.Finite,
                                Period = auth.PeriodSeconds is int period ? TimeSpan.FromSeconds(period) : null,
                                ReportedMaximumTtl = recovered.AccessTokenMaxTtl
                            });
                            await using var recoveredSession = InfisicalPeriodicTokenSession.FromLogin(recovered, evidence,
                                TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(10), network);
                            await Observe("renew-token", async () =>
                                (await recoveredSession.RenewAsync(token)).IsSuccess &&
                                recoveredSession.LastRenewal?.Evidence == InfisicalRenewalEvidence.Applied);
                        }
                        return true;
                    });
            }
            finally { login?.Dispose(); }
        }
    }

    internal static async Task<byte[]> ReadBoundedAsync(Stream stream, CancellationToken token)
    {
        using var buffer = new MemoryStream();
        byte[] block = new byte[4096];
        try
        {
            int count;
            while ((count = await stream.ReadAsync(block, token)) != 0)
            {
                Require(buffer.Length + count <= 131072);
                buffer.Write(block, 0, count);
            }
            return buffer.ToArray();
        }
        finally { Array.Clear(block); }
    }

    internal static Task WriteRenewalFrameAsync(Stream stream, string id, DispatchEvidence effect, string? value,
        CancellationToken token) =>
        WritePrivateFrameAsync(stream, value, token, Encoding.UTF8.GetBytes($"LOCAL_RENEWED {id} {effect} "));

    internal static async Task WritePrivateFrameAsync<T>(Stream stream, T value, CancellationToken token,
        ReadOnlyMemory<byte> header = default)
    {
        byte[] frame = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        try
        {
            Require(frame.Length <= MaximumEnvelopeBytes - header.Length);
            if (!header.IsEmpty) await stream.WriteAsync(header, token);
            await stream.WriteAsync(frame, token);
            await stream.WriteAsync("\n"u8.ToArray(), token);
            await stream.FlushAsync(token);
        }
        finally { Array.Clear(frame); }
    }

    internal static async Task RequireAcknowledgementAsync(TextReader reader, string expected, CancellationToken token)
    {
        byte[] frame = await ReadEnvelopeAsync(reader, token);
        try
        {
            ReadOnlySpan<byte> line = frame;
            if (line.EndsWith("\r"u8)) line = line[..^1];
            Require(line.SequenceEqual(Encoding.UTF8.GetBytes(expected)));
        }
        finally { Array.Clear(frame); }
    }

    internal static async Task<byte[]> ReadEnvelopeAsync(TextReader reader, CancellationToken token) =>
        await ReadControlFrameAsync(reader, token) ??
        throw new InvalidOperationException("local-native-envelope-incomplete");

    internal static async Task<byte[]?> ReadControlFrameAsync(TextReader reader, CancellationToken token)
    {
        char[] characters = new char[256];
        char[] next = new char[1];
        int length = 0;
        try
        {
            while (await reader.ReadAsync(next.AsMemory(), token) != 0)
            {
                if (next[0] == '\n')
                {
                    ReadOnlySpan<char> frame = characters.AsSpan(0, length);
                    int byteCount = Encoding.UTF8.GetByteCount(frame);
                    Require(byteCount <= MaximumEnvelopeBytes);
                    byte[] bytes = new byte[byteCount];
                    Encoding.UTF8.GetBytes(frame, bytes);
                    return bytes;
                }
                Require(length < MaximumEnvelopeBytes);
                if (length == characters.Length)
                {
                    char[] larger = new char[Math.Min(characters.Length * 2, MaximumEnvelopeBytes)];
                    characters.AsSpan(0, length).CopyTo(larger);
                    Array.Clear(characters);
                    characters = larger;
                }
                characters[length++] = next[0];
            }
            if (length == 0) return null;
            throw new InvalidOperationException("local-native-envelope-incomplete");
        }
        finally { Array.Clear(next); Array.Clear(characters); }
    }

    internal static async Task<T> CaptureCreateAsync<T>(LocalNativeReport report, MutationReceipt receipt,
        Func<Task<T>> dispatch, Func<Task> persist) =>
        await CaptureReceiptAsync(dispatch, () => report.CreateEffect = receipt.Evidence, persist);

    private static async Task<T> CaptureChangeAsync<T>(LocalNativeReport report, MutationReceipt receipt, bool approval,
        Func<Task<T>> dispatch, Func<Task> persist) =>
        await CaptureReceiptAsync(dispatch, () =>
        {
            if (approval) report.ApprovalEffect = receipt.Evidence;
            else report.UpdateEffect = receipt.Evidence;
        }, persist);

    private static async Task<T> CaptureReceiptAsync<T>(Func<Task<T>> dispatch, Action record, Func<Task> persist)
    {
        Exception? dispatchFailure = null;
        try { return await dispatch(); }
        catch (Exception failure)
        {
            dispatchFailure = failure;
            throw;
        }
        finally
        {
            record();
            try { await persist(); }
            catch (Exception failure)
            {
                throw new ReceiptPersistenceFailure(dispatchFailure is null ? [failure] : [dispatchFailure, failure]);
            }
        }
    }

    private sealed class ReceiptPersistenceFailure(Exception[] failures)
        : AggregateException("local-native-receipt-persistence-failed", failures);

    internal static async Task WriteReportAsync<TReport>(string path, TReport report, bool create)
    {
        string staged = Path.Combine(Path.GetDirectoryName(path)!, $".native-report-{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        var stream = new FileStream(staged, options);
        try
        {
            await using (stream)
                await JsonSerializer.SerializeAsync(stream, report, JsonOptions);
            if (create) File.Move(staged, path);
            else File.Replace(staged, path, destinationBackupFileName: null);
        }
        catch
        {
            try { File.Delete(staged); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }
    internal static void Require([System.Diagnostics.CodeAnalysis.DoesNotReturnIf(false)] bool condition)
    {
        if (!condition) throw new InvalidOperationException("local-native-contract");
    }
    private static bool Text(string text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= limit && !text.Any(char.IsControl);
    private static bool Hash(string text) => text.Length == 64 &&
        text.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
    private static void Unique(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty p in element.EnumerateObject()) { Require(names.Add(p.Name)); Unique(p.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (JsonElement item in element.EnumerateArray()) Unique(item);
    }
}

internal sealed record LocalNativePackage(string Id, string Sha256);
internal sealed record LocalNativeBinding(string Version, string ProfileSha256, string SourceSha256,
    string RecordSha256, LocalNativePackage[] Packages);
internal sealed record LocalNativeWire(int SchemaVersion, string Kind, string ProfileId, string Authority,
    LocalNativeBinding Binding, JsonElement Settings)
{
    public override string ToString() => "[LocalNativeWire]";
}
internal sealed class LocalNativeInput(LocalNativeBinding binding, LocalNativeSettings settings)
{
    [JsonIgnore] public LocalNativeBinding Binding { get; } = binding;
    [JsonIgnore] public LocalNativeSettings Settings { get; } = settings;
    public override string ToString() => "[LocalNativeInput]";
}
internal sealed record LocalNativeSettings(string Origin, bool AllowLoopbackDevelopmentHttp, string Owner,
    string OrganizationId, string ProjectId, string Environment, string Folder, string ReadKey, string WriteKey,
    string? ApprovalKey, int? SelectedVersion, string ServerVersion, string Edition, bool Recreate,
    LocalNativeActor Setup, LocalNativeActor Runtime, LocalNativeActor Denied, LocalNativeActor Writer,
    LocalNativeActor Observer, LocalNativeAuthentication? Authentication)
{
    public LocalNativeIssuance? Issuance { get; init; }
    public override string ToString() => "[LocalNativeSettings]";
}
internal sealed record LocalNativeIssuance(string Kind, string RunId, string RecordSha256, string Owner, string ProjectId,
    string Environment, string Folder, string ForeignProjectId, string ForeignEnvironment, string ForeignFolder,
    string ForeignKey, string ExpectedReadValue, string ForeignValue, string[] TrialIds)
{
    public override string ToString() => "[LocalNativeIssuance]";
}
internal sealed record LocalNativeActor(string Id, string Token)
{
    public override string ToString() => "[LocalNativeActor]";
}
internal sealed record LocalProducerCleanup(string Status, int OutstandingKnown, int Uncertain);
internal sealed record LocalNativeAuthentication(string ActorId, string ClientId, string ClientSecret,
    string PolicyEvidenceSha256, string Lifetime, int? PeriodSeconds, string? RecoveryClientSecret, bool ObserveExpiry)
{
    public override string ToString() => "[LocalNativeAuthentication]";
}
internal sealed record LocalNativeCase(string Id, string Status, string Reason);
internal sealed record LocalNativeReport(int SchemaVersion, string Kind, LocalNativeBinding Binding,
    string DeclaredServerVersion, string ApiVersion, string DeclaredEdition, string Platform, LocalNativeCase[] Cases)
{
    [JsonRequired] public string? ProofRun { get; init; }
    [JsonRequired] public string? SuppliedRun { get; init; }
    [JsonRequired]
    public LocalNativeCase[] SupplementalCases { get; init; } = NativeLifetimeTrials.Ids
        .Select(id => new LocalNativeCase(id, "unavailable", "not-observed")).ToArray();
    [JsonRequired] public LocalProducerCleanup ProducerCleanup { get; set; } = new("unavailable", 0, 0);
    [JsonRequired, JsonConverter(typeof(JsonStringEnumConverter<DispatchEvidence>))]
    public DispatchEvidence CreateEffect { get; set; } = DispatchEvidence.NotDispatched;
    [JsonRequired, JsonConverter(typeof(JsonStringEnumConverter<DispatchEvidence>))]
    public DispatchEvidence UpdateEffect { get; set; } = DispatchEvidence.NotDispatched;
    [JsonRequired, JsonConverter(typeof(JsonStringEnumConverter<DispatchEvidence>))]
    public DispatchEvidence ApprovalEffect { get; set; } = DispatchEvidence.NotDispatched;
    [JsonRequired] public bool ExecutionCompleted { get; set; }
}

internal sealed class LocalNativeTokens : IInfisicalTokenSource, IDisposable
{
    private readonly SecretMaterial material;
    internal LocalNativeTokens(string token) => material = SecretMaterial.FromText(token);
    public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(material.Copy())));
    }
    public void Dispose() => material.Dispose();
    public override string ToString() => "[LocalNativeTokens]";
}
