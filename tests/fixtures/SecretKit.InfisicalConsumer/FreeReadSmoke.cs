using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Extensions.Configuration;
using SecretKit.Infisical;
using SecretKit.TestFixtures;

internal static class FreeReadSmoke
{
    private sealed record Input(string Origin, string ClientId, string ClientSecret, string ProjectId,
        string Environment, string Folder, string Key, int Version, string ExpectedSha256, string MissingKey,
        int MaximumTtlSeconds, int AvailableUses, bool Denied)
    {
        public override string ToString() => "[SmokeInput]";
    }

    internal static async Task RunAsync(CancellationToken token)
    {
        byte[] frame = new byte[65537];
        try
        {
            using var stream = Console.OpenStandardInput();
            int length = await stream.ReadAtLeastAsync(frame, frame.Length, throwOnEndOfStream: false, token);
            Require(length is > 0 and <= 65536);
            using var document = JsonDocument.Parse(frame.AsMemory(0, length), new() { MaxDepth = 2 });
            await VerifyAsync(document.RootElement, null, token);
        }
        finally { CryptographicOperations.ZeroMemory(frame); }
    }

    internal static Task VerifyAsync(JsonElement settings, CancellationToken token)
    {
        Require(!settings.GetProperty("denied").GetBoolean());
        return VerifyAsync(settings, null, token);
    }

    internal static Task VerifyDeniedAsync(JsonElement settings,
        Func<InfisicalRuntimeSession, CancellationToken, Task> verifySession, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(verifySession);
        return VerifyAsync(settings, null, token, verifySession);
    }

    private static void Register(ServiceCollection services, string actor, Input input, HttpMessageHandler? wire,
        TimeProvider? clock = null)
    {
        services.AddKeyedSecretKitInfisical(actor, options =>
        {
            options.Runtime = new()
            {
                Origin = new Uri(input.Origin, UriKind.Absolute),
                ClientId = input.ClientId,
                Lifetime = InfisicalTokenLifetime.Finite,
                TimeProvider = clock ?? TimeProvider.System,
                Network = wire is null ? new() : new() { Transport = InfisicalTransportOptions.HostControlled(wire) }
            };
            options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText(input.ClientSecret));
        }).WithDefaultScope(input.ProjectId, input.Environment, input.Folder);
    }

    private static async Task VerifyAsync(JsonElement settings, HttpMessageHandler? wire, CancellationToken token,
        Func<InfisicalRuntimeSession, CancellationToken, Task>? verifyDeniedSession = null)
    {
        NativeRunProtocol.RejectDuplicates(settings);
        Input input = settings.Deserialize<Input>(NativeRunProtocol.JsonOptions) ?? throw new InvalidOperationException();
        Require(verifyDeniedSession is null || input.Denied);
        int requiredUses = input.Denied ? (verifyDeniedSession is null ? 1 : 11) : 10;
        Require(input.MaximumTtlSeconds > 0 && input.AvailableUses >= requiredUses &&
            input.ExpectedSha256.Length == 64 && input.ExpectedSha256.All(char.IsAsciiHexDigitLower) &&
            input.ClientSecret.Length is > 0 and <= 16384 && !input.ClientSecret.Any(char.IsControl) &&
            !string.IsNullOrWhiteSpace(input.ClientSecret) && input.Key != input.MissingKey &&
            input.Folder.Count(c => c == '/') >= 2);
        var latest = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key);
        var pinned = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key, input.Version);
        var missing = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.MissingKey);
        var services = new ServiceCollection();
        const string actor = "preview";
        Register(services, actor, input, wire);
        await using var provider = services.BuildServiceProvider();
        var runtime = provider.GetRequiredKeyedService<InfisicalRuntimeSession>(actor);
        var reader = provider.GetRequiredKeyedService<InfisicalSecretClient>(actor);
        var scope = provider.GetRequiredKeyedService<InfisicalSecretScope>(actor);
        Require((await runtime.EnsureAuthenticatedAsync(token)).IsSuccess &&
            runtime.OpeningAttempt.LoginReceipt?.Evidence == DispatchEvidence.Applied &&
            runtime.TokenSession.ReportedMaximumTtl == TimeSpan.FromSeconds(input.MaximumTtlSeconds));

        var reference = new SecretReference(reader.Authority, latest);
        var version = new SecretReference(reader.Authority, pinned);
        var result = await scope.ReadAsync(input.Key, token);
        using (var read = result.TryGetValue(out var selected) ? selected : null)
        {
            if (input.Denied)
            {
                Require(read is null && result.Error?.Code == SecretErrorCode.Denied);
                if (verifyDeniedSession is not null)
                {
                    await VerifyDeniedReads();
                    await verifyDeniedSession(runtime, token);
                }
                return;
            }
            Require(read is not null && read.Observation.Reference.BelongsTo(reader.Authority));
            Match(read!.Material);
        }
        using (var required = await scope.GetSecretAsync(input.Key, token)) Match(required.Material);
        using (var raw = (await reader.ReadNativeAsync(reference, token)).Value)
        using (var previous = (await reader.ReadNativeAsync(version, token)).Value)
        {
            Require(raw.Revision.Version == input.Version && previous.Revision == raw.Revision);
            Match(raw.Material);
            Match(previous.Material);
        }
        using (var read = (await reader.ReadAsync(version, token)).Value) Match(read.Material);
        var metadata = (await scope.InspectAsync(input.Key, 1000, token)).Value;
        Require(metadata.IsComplete && metadata.Selection.Value.Version ==
            input.Version.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var partial = (await scope.InspectAsync(input.MissingKey, 1, token)).Value;
        Require(!partial.IsComplete && partial.Selection.Error?.Code == SecretErrorCode.NotFoundOrInaccessible);

        using var requiredLoader = new SecretSnapshotLoader([new("required", reader, reference)]);
        long generation = (await requiredLoader.RefreshAsync(token)).Value;
        using var optional = new SecretSnapshotLoader(
            [new("optional", reader, new(reader.Authority, missing), SecretPresencePolicy.Optional)]);
        Require((await optional.RefreshAsync(token)).Error?.Code == SecretErrorCode.NotFoundOrInaccessible);
        var absent = await scope.ReadAsync(input.MissingKey, token);
        using var unexpectedRead = absent.TryGetValue(out var returned) ? returned : null;
        Require(absent.Error?.Code == SecretErrorCode.NotFoundOrInaccessible);
        using var retained = requiredLoader.Acquire();
        Require(retained.Generation == generation && runtime.IsAuthenticated && runtime.TokenSession.LastRenewal is null);
        using var retainedRead = retained.Read("required");
        Match(retainedRead.Material);

        async Task VerifyDeniedReads()
        {
            try
            {
                using var unexpected = await scope.GetSecretAsync(input.Key, token);
                throw new InvalidOperationException();
            }
            catch (SecretUnavailableException error) when (error.Error?.Code == SecretErrorCode.Denied) { }
            Denied(await reader.ReadNativeAsync(reference, token));
            Denied(await reader.ReadNativeAsync(version, token));
            Denied(await reader.ReadAsync(version, token));
            Require((await scope.InspectAsync(input.Key, 1000, token)).Error?.Code == SecretErrorCode.Denied);
            Require((await scope.InspectAsync(input.MissingKey, 1, token)).Error?.Code == SecretErrorCode.Denied);
            Denied(await scope.ReadAsync(input.MissingKey, token));
        }

        static void Denied<T>(SecretOutcome<T> outcome) where T : class, IDisposable
        {
            if (outcome.TryGetValue(out var unexpected)) unexpected.Dispose();
            Require(outcome.Error?.Code == SecretErrorCode.Denied);
        }

        void Match(SecretMaterial material) => MatchMaterial(material, input.ExpectedSha256);
    }

    private static void MatchMaterial(SecretMaterial material, string expected) =>
        material.UseUtf8(expected, static (value, hash) =>
        {
            Span<byte> actual = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(value, actual);
            Require(value.Contains((byte)'\n') && value.ContainsAnyInRange((byte)128, byte.MaxValue) &&
                CryptographicOperations.FixedTimeEquals(actual, Convert.FromHexString(hash)));
        });

    internal static async Task<string> VerifyRecreationAsync(JsonElement settings, CancellationToken token,
        HttpMessageHandler? wire = null)
    {
        var input = settings.Deserialize<Input>(NativeRunProtocol.JsonOptions) ?? throw new InvalidOperationException();
        Require(!input.Denied && input.Version == 1 && input.AvailableUses >= 4 &&
            input.ExpectedSha256.Length == 64 && input.ExpectedSha256.All(char.IsAsciiHexDigitLower) &&
            input.ClientSecret.Length is > 0 and <= 16384 && !input.ClientSecret.Any(char.IsControl) &&
            input.MaximumTtlSeconds > 0 && !string.IsNullOrWhiteSpace(input.ClientSecret));
        var origin = new Uri(input.Origin);
        var latest = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key);
        var pinned = new InfisicalSecretAddress(input.ProjectId, input.Environment, input.Folder, input.Key, input.Version);
        using var challenge = new FreePreviewWorkflow.Challenge(origin, "X-SecretKit-Recreation", wire);
        using var material = SecretMaterial.FromText(input.ClientSecret);
        await using var runtime = (await InfisicalRuntimeSession.OpenUniversalAsync(new()
        {
            Origin = origin, ClientId = input.ClientId, Lifetime = InfisicalTokenLifetime.Finite, Network = challenge.Network
        }, material, new InfisicalRuntimeOpenAttempt(), token)).Value;
        Require(runtime.TokenSession.ReportedMaximumTtl == TimeSpan.FromSeconds(input.MaximumTtlSeconds));
        var reader = new InfisicalSecretClient(runtime.Connection);
        var original = await SnapshotAsync();
        // The authorized fixture owner fences the next pair until recreation has been independently observed.
        var replacement = await SnapshotAsync();
        Require(replacement != original);
        return challenge.Digest;

        async Task<InfisicalSecretRevision> SnapshotAsync()
        {
            using var current = (await reader.ReadNativeAsync(new(reader.Authority, latest), token)).Value;
            using var previous = (await reader.ReadNativeAsync(new(reader.Authority, pinned), token)).Value;
            Require(current.Revision.Version == input.Version && current.Revision == previous.Revision);
            MatchMaterial(current.Material, input.ExpectedSha256);
            MatchMaterial(previous.Material, input.ExpectedSha256);
            return current.Revision;
        }
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Read smoke failed.");
    }

    internal static async Task RunControlsAsync(CancellationToken token)
    {
        const string material = "α\nβ-smoke";
        string digest = Convert.ToHexStringLower(SHA256.HashData("α\nβ-smoke"u8));
        var input = new Input("https://smoke.invalid", "synthetic-client", "synthetic-bootstrap",
            "synthetic-project", "dev", "/one/two", "synthetic-key", 3, digest, "missing", 2592000, 10, false);
        var spans = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name.StartsWith("SecretKit.", StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => spans.Enqueue(activity.DisplayName + string.Join(";", activity.TagObjects))
        };
        ActivitySource.AddActivityListener(listener);
        using var wire = new Wire(input, material);
        await VerifyAsync(Serialize(input), wire, token);
        Require(wire.Requests == 11);
        var denied = input with
        {
            ClientId = "synthetic-denied", ClientSecret = "synthetic-denied-bootstrap",
            Denied = true, AvailableUses = 1, ProjectId = "synthetic-foreign"
        };
        using var foreign = new Wire(denied, material);
        await VerifyAsync(Serialize(denied), foreign, token);
        Require(foreign.Requests == 2);
        await VerifyIsolationAsync(denied, input, material, token);
        var nativeDenied = denied with { AvailableUses = 11 };
        using var native = new Wire(nativeDenied, material);
        bool authenticated = false;
        await VerifyAsync(Serialize(nativeDenied), native, token, (runtime, _) =>
        {
            authenticated = runtime.IsAuthenticated && native.Requests == 9;
            return Task.CompletedTask;
        });
        Require(authenticated && native.Requests == 9);
        var recreation = input with { Version = 1 };
        await VerifyRecreationAsync(Serialize(recreation), token, new Wire(recreation, material) { Recreate = true });
        bool unchanged = false;
        try { await VerifyRecreationAsync(Serialize(recreation), token, new Wire(recreation, material)); }
        catch (InvalidOperationException) { unchanged = true; }
        Require(unchanged);
        using var substituted = new Wire(input, "γ\nδ-smoke");
        await Reject(Serialize(input), substituted);
        Require(substituted.Requests == 2);
        using var allowed = new Wire(denied with { Denied = false }, material);
        await Reject(Serialize(denied), allowed);
        Require(allowed.Requests == 2);
        using var wrongPolicy = new Wire(input with { MaximumTtlSeconds = 120 }, material);
        await Reject(Serialize(input), wrongPolicy);
        Require(wrongPolicy.Requests == 1);
        foreach (var invalid in new[] { input with { AvailableUses = 9 }, input with { ExpectedSha256 = "" },
            input with { MaximumTtlSeconds = 0 }, input with { Key = input.MissingKey } })
            await Reject(Serialize(invalid), wire);
        foreach (string field in new[] { "setup", "mutation", "observer", "publisher", "administrative" })
        {
            var json = JsonSerializer.SerializeToNode(input, NativeRunProtocol.JsonOptions)!;
            json[field] = "forbidden";
            await Reject(JsonSerializer.SerializeToElement(json), wire);
        }
        Require(wire.Requests == 11 && spans.Count != 0 &&
            !spans.Any(span => span.Contains("synthetic-", StringComparison.Ordinal) ||
                span.Contains("smoke.invalid", StringComparison.Ordinal) || span.Contains(material, StringComparison.Ordinal)));

        static JsonElement Serialize(Input value) => JsonSerializer.SerializeToElement(value, NativeRunProtocol.JsonOptions);
        async Task Reject(JsonElement settings, Wire transport)
        {
            try { await VerifyAsync(settings, transport, token); }
            catch (Exception error) when (error is JsonException or InvalidOperationException) { return; }
            throw new InvalidOperationException();
        }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static async Task VerifyIsolationAsync(Input denied, Input allowed, string material, CancellationToken token)
    {
        var clock = new Clock();
        var otherClock = new Clock();
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var first = new Wire(denied, "unreachable", resume.Task);
        using var second = new Wire(allowed, material);
        var services = new ServiceCollection();
        Register(services, "first", denied, first, clock);
        Register(services, "second", allowed, second, otherClock);
        await using var provider = services.BuildServiceProvider();
        var reader = provider.GetRequiredKeyedService<InfisicalSecretClient>("first");
        var foreign = provider.GetRequiredKeyedService<InfisicalSecretClient>("second");
        var reference = new SecretReference(foreign.Authority,
            new InfisicalSecretAddress(allowed.ProjectId, allowed.Environment, allowed.Folder, allowed.Key));
        var mismatch = await reader.ReadAsync(reference, token);
        using var unexpected = mismatch.TryGetValue(out var value) ? value : null;
        Require(mismatch.Error?.Code == SecretErrorCode.AuthorityMismatch && first.Requests == 0);
        var scope = provider.GetRequiredKeyedService<InfisicalSecretScope>("first");
        var other = provider.GetRequiredKeyedService<InfisicalSecretScope>("second");
        var pending = scope.ReadAsync(denied.Key, token).AsTask();
        try
        {
            await first.Login.Task.WaitAsync(token);
            using var delivered = await other.GetSecretAsync(allowed.Key, token);
            Require(delivered.Material.UseUtf8(static bytes => bytes.SequenceEqual("α\nβ-smoke"u8)));
        }
        finally { resume.TrySetResult(); }
        var rejected = await pending;
        using var leaked = rejected.TryGetValue(out var returned) ? returned : null;
        Require(rejected.Error?.Code == SecretErrorCode.Denied);
        clock.Now = clock.Now.AddSeconds(denied.MaximumTtlSeconds);
        var expired = await scope.ReadAsync(denied.Key, token);
        using var stale = expired.TryGetValue(out var copy) ? copy : null;
        Require(expired.Error?.Code == SecretErrorCode.RecoveryRequired);
        using var loader = new SecretSnapshotLoader([new("required", foreign, reference)]);
        long generation = (await loader.RefreshAsync(token)).Value;
        otherClock.Now = otherClock.Now.AddSeconds(allowed.MaximumTtlSeconds);
        Require((await loader.RefreshAsync(token)).Error?.Code == SecretErrorCode.RecoveryRequired);
        using var snapshot = loader.Acquire();
        using var retained = snapshot.Read("required");
        Require(snapshot.Generation == generation && retained.Observation.Reference.BelongsTo(foreign.Authority) &&
            retained.Material.UseUtf8(static bytes => bytes.SequenceEqual("α\nβ-smoke"u8)));
        Require(first.Requests == 2 && second.Requests == 3);
    }

    private sealed class Wire(Input input, string material, Task? resume = null) : HttpMessageHandler
    {
        internal bool Recreate { get; init; }
        internal int Requests { get; private set; }
        internal TaskCompletionSource Login { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var uri = request.RequestUri!;
            int step = ++Requests;
            Require(uri.GetLeftPart(UriPartial.Authority) == input.Origin);
            if (step == 1)
            {
                Require(request.Method == HttpMethod.Post && uri.AbsolutePath == "/api/v1/auth/universal-auth/login" &&
                    request.Headers.Authorization is null);
                using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
                Require(body.RootElement.GetProperty("clientId").GetString() == input.ClientId &&
                    body.RootElement.GetProperty("clientSecret").GetString() == input.ClientSecret);
                Login.SetResult();
                if (resume is not null) await resume.WaitAsync(token);
                return Response(new { accessToken = "synthetic-token", tokenType = "Bearer",
                    expiresIn = input.MaximumTtlSeconds, accessTokenMaxTTL = input.MaximumTtlSeconds });
            }
            var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
            Require(request.Method == HttpMethod.Get && request.Headers.Authorization?.Parameter == "synthetic-token" &&
                query["projectId"] == input.ProjectId && query["environment"] == input.Environment &&
                query["secretPath"] == input.Folder && query["includeImports"] == "false" &&
                query["expandSecretReferences"] == "false" && step <= input.AvailableUses + 1);
            if (step is 7 or 8)
            {
                Require(uri.AbsolutePath == "/api/v4/secrets" && query["viewSecretValue"] == "false" &&
                    query["recursive"] == "false");
                if (input.Denied) return new(HttpStatusCode.Forbidden);
                return Response(new { secrets = new[] { input.Key, "another" }.Select(key => new
                {
                    secretKey = key, workspace = input.ProjectId, environment = input.Environment,
                    secretPath = input.Folder, type = "shared", version = input.Version
                }) });
            }
            bool missing = step >= (input.Denied ? 9 : 10);
            bool recreation = request.Headers.Contains("X-SecretKit-Recreation");
            string? version = recreation ? step is 3 or 5 ? "1" : null : step is 5 or 6 ? "3" : null;
            Require(uri.AbsolutePath == "/api/v4/secrets/" + (missing ? input.MissingKey : input.Key) &&
                query["viewSecretValue"] == "true" && query["version"] == version);
            if (input.Denied) return new(HttpStatusCode.Forbidden);
            if (missing) return new(HttpStatusCode.NotFound);
            return Response(new { secret = new
            {
                id = Recreate && step >= 4 ? "recreated" : "synthetic-id", _id = "synthetic-id",
                secretComment = "", secretValueHidden = false,
                createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z",
                workspace = input.ProjectId, environment = input.Environment, secretPath = input.Folder,
                type = "shared", secretKey = input.Key, version = input.Version, secretValue = material
            } });
        }

        private static HttpResponseMessage Response(object body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(body)) };
    }
}
