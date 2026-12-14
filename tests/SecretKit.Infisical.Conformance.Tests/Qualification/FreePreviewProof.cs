using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Only the protected host sees the ledger and role pins. A child's success is never its own witness.
internal sealed class FreePreviewProof : IAsyncDisposable
{
    private sealed record Settings(string LedgerDirectory, string FixtureSha256, string OwnerPublicKey, string ObserverPublicKey);
    private sealed record Signed(byte[] Data, byte[] Signature);
    private sealed record Claim(string Grant, Guid Nonce);
    private sealed record Intent(string Stage, string Head, Guid Nonce);
    private sealed record Commitment(string Stage, Dictionary<string, JsonElement> Coordinates);
    private sealed record Completion(string Cleanup);
    private sealed record Armed(string IntentSha256, string Observer, string Purpose, string? PriorResourceSha256);
    internal sealed record Allocation
    {
        public required string RequestSha256 { get; init; }
        public required NativeProviderScope Scope { get; init; }
        public required string FixtureSha256 { get; init; }
        public required string Edition { get; init; }
        public required string ObserverPublicKey { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public required bool AllowWrites { get; init; }
        public required bool AllowRecreation { get; init; }
        public required string[] Targets { get; init; }
    }

    internal sealed record Observation(string DefinitionSha256, string Kind, string ReadingSha256);
    internal sealed record Witness
    {
        public required string IntentSha256 { get; init; }
        public required string Observer { get; init; }
        public required string Actor { get; init; }
        public required Observation[] Cases { get; init; }
        public required Lifetime? Lifetime { get; init; }
        public required Revision? Revision { get; init; }
        public required DeniedLifetime? Denied { get; init; }
    }

    internal sealed record DeniedLifetime
    {
        public required string DeniedUseSha256 { get; init; }
        public required DateTimeOffset ExpiresBefore { get; init; }
        public required DateTimeOffset ExpiresAfter { get; init; }
        public required bool SameIssuance { get; init; }
        public required bool RenewalRejected { get; init; }
    }

    internal sealed record Lifetime
    {
        public required string IssuanceSha256 { get; init; }
        public required DateTimeOffset ArmedAt { get; init; }
        public required DateTimeOffset IssuedAt { get; init; }
        public required DateTimeOffset RenewedAt { get; init; }
        public required DateTimeOffset ExpiredAt { get; init; }
        public required int TtlSeconds { get; init; }
        public required int MaximumTtlSeconds { get; init; }
        public required int PrecisionMilliseconds { get; init; }
        public required int SkewMilliseconds { get; init; }
    }

    internal sealed record Revision
    {
        public string? RecreatedUseSha256 { get; init; }
        public required string ResourceSha256 { get; init; }
        public required string PreviousResourceSha256 { get; init; }
        public required int Version { get; init; }
        public required int PreviousVersion { get; init; }
        public required string Receipt { get; init; }
        public required bool ChangedMaterial { get; init; }
        public required bool PriorVersionRead { get; init; }
        public required bool MetadataOnly { get; init; }
    }

    internal sealed record Cleanup
    {
        public required string IntentSha256 { get; init; }
        public required string Observer { get; init; }
        public required string Setup { get; init; }
        public required string ResourceSha256 { get; init; }
        public required string ReplacementSha256 { get; init; }
        public required bool Fenced { get; init; }
        public required bool Removed { get; init; }
        public required NativePrerequisiteResult[] Prerequisites { get; init; }
    }

    private readonly NativeRunRequest request;
    private readonly Allocation grant;
    private readonly TimeProvider time;
    private static readonly TimeSpan WitnessWindow = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StageBudget = TimeSpan.FromMinutes(3) + WitnessWindow;
    private readonly string prefix;
    private readonly HashSet<string> readings = new(StringComparer.Ordinal);
    private Revision? created;
    private Revision? smoke;
    private Revision? replacement;
    private bool validated;
    private string head;
    private int next;
    private bool closed;

    private FreePreviewProof(NativeRunRequest request, Allocation grant, string prefix, string head, TimeProvider time)
    {
        this.request = request;
        this.grant = grant;
        this.prefix = prefix;
        this.head = head;
        this.time = time;
    }

    internal static async Task<FreePreviewProof> ReserveAsync(NativeRunRequest request, NativeProviderScope scope,
        JsonElement settings, CancellationToken token, TimeProvider? time = null)
    {
        time ??= TimeProvider.System;
        token.ThrowIfCancellationRequested();
        request.Validate();
        Settings input = settings.Deserialize<Settings>(NativeRunProtocol.JsonOptions) ?? throw Invalid();
        Require(request.Policy == ReleaseProfile.Preview && request.Scopes.Contains(scope) &&
            Path.IsPathFullyQualified(input.LedgerDirectory) && Manifest.IsHash(input.FixtureSha256) &&
            input.ObserverPublicKey != input.OwnerPublicKey);
        string prefix = Path.Combine(input.LedgerDirectory, input.FixtureSha256 + ".");
        Allocation grant = await ReadSignedAsync<Allocation>(path: prefix + "grant", publicKey: input.OwnerPublicKey, token);
        Require(grant.RequestSha256 == Hash(request) && grant.FixtureSha256 == input.FixtureSha256 &&
            grant.Scope == scope && grant.Edition == "self-hosted-free" && grant.ObserverPublicKey == input.ObserverPublicKey &&
            grant.ExpiresAt > time.GetUtcNow() && grant.AllowWrites && grant.AllowRecreation &&
            grant.Targets.Length == NativeInfrastructureTests.Order.Length && grant.Targets.All(Manifest.IsHash));
        using var observer = Import(input.ObserverPublicKey);
        // Never reopen an allocation, even after a crash between a remote effect and its witness.
        string claim = await WriteOnceAsync(prefix + "claim", new Claim(Hash(grant), Guid.NewGuid()), token);
        return new(request, grant, prefix, head: claim, time);
    }

    internal void ValidateTargets(JsonElement selections)
    {
        Require(!validated && !closed);
        closed = true;
        var original = selections.GetProperty("smoke");
        string? origin = original.GetProperty("origin").GetString();
        Require(Uri.TryCreate(origin, UriKind.Absolute, out var selected) && selected.Scheme == Uri.UriSchemeHttps &&
            selected.UserInfo.Length == 0 && selected.PathAndQuery == "/" && selected.Fragment.Length == 0);
        for (int i = 0; i < NativeInfrastructureTests.Order.Length; i++)
        {
            string stage = NativeInfrastructureTests.Order[i];
            var input = stage is "controlled" or "local-refusal"
                ? JsonSerializer.SerializeToElement(new { }) : selections.GetProperty(stage);
            Require(Target(stage, input) == grant.Targets[i] &&
                (stage is "controlled" or "local-refusal" || input.GetProperty("origin").GetString() == origin));
        }
        var create = selections.GetProperty("write-create");
        var update = selections.GetProperty("write-update");
        var recreated = selections.GetProperty("recreation");
        Require(SameTarget(left: create, right: update) && SameTarget(left: original, right: recreated) && !SameTarget(left: original, right: create) &&
            original.GetProperty("version").GetInt32() == 1 && recreated.GetProperty("version").GetInt32() == 1 &&
            original.GetProperty("expectedSha256").GetString() == recreated.GetProperty("expectedSha256").GetString() &&
            original.GetProperty("projectId").GetString() != selections.GetProperty("denied").GetProperty("projectId").GetString() &&
            create.GetProperty("previousVersion").GetInt32() == 0 && update.GetProperty("previousVersion").GetInt32() == 1 &&
            create.GetProperty("value").GetString() != update.GetProperty("value").GetString());
        validated = true;
        closed = false;

        static bool SameTarget(JsonElement left, JsonElement right) =>
            new[] { "origin", "projectId", "environment", "folder", "key" }.All(name =>
                left.GetProperty(name).GetString() == right.GetProperty(name).GetString());
    }

    internal async Task<NativeRunResult> ObserveAsync(string stage, NativeRunRequest child, JsonElement settings,
        Func<NativeRunRequest, JsonElement, CancellationToken, Task<NativeRunResult>> runChild, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        Require(validated && !closed && next < NativeInfrastructureTests.Order.Length && NativeInfrastructureTests.Order[next] == stage);
        closed = true;
        var scope = grant.Scope;
        var input = settings.GetProperty("input");
        NativeCaseDefinition[] expected = request.Expected.Where(d => d.Key.Scope == scope.Label &&
            NativeInfrastructureTests.StageFor(d) == stage).ToArray();
        Require(grant.RequestSha256 == Hash(request) &&
            settings.GetProperty("stage").GetString() == stage && grant.Targets[next] == Target(stage, input) &&
            expected.Length > 0 && Hash(child) == Hash(request with { Scopes = [scope], Expected = expected, Prerequisites = [] }));
        if (stage is "controlled" or "local-refusal") Require(!input.EnumerateObject().Any());
        if (stage == "write-update") Require(created is not null && input.GetProperty("previousVersion").GetInt32() == created.Version);
        using var expiry = Expiry(StageBudget);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token1: token, token2: expiry.Token);
        token = deadline.Token;
        string intent = await BeginAsync(stage, token);
        if (stage is "lifetime" or "recreation" or "denied")
        {
            var armed = await ReceiveAsync<Armed>(stage + ".armed", token);
            Require(armed.IntentSha256 == intent && armed.Observer == scope.ObserverIdentity && armed.Purpose == stage &&
                armed.PriorResourceSha256 == (stage == "recreation" ? smoke!.ResourceSha256 : null));
        }
        var started = time.GetUtcNow();
        // The durable intent or observer handshake may have consumed the remaining authority.
        Require(grant.ExpiresAt - started > StageBudget);
        token.ThrowIfCancellationRequested();
        var result = await runChild(child, settings, token);
        var finished = time.GetUtcNow();
        token.ThrowIfCancellationRequested();
        Require(finished < grant.ExpiresAt);
        Require(result.Purpose == request.Purpose && result.Policy == request.Policy && result.Kind == request.Kind &&
            result.RunId == request.RunId && result.RunAttempt == request.RunAttempt && result.JobId == request.JobId &&
            result.SourceCommit == request.SourceCommit && result.ScopeSha256 == request.ScopeSha256 &&
            result.Provider == request.Provider && result.Version == request.Version && result.Platform == request.Platform &&
            result.StartedAt >= started && result.CompletedAt >= result.StartedAt && result.CompletedAt <= finished &&
            result.Cases.Length == expected.Length && result.Prerequisites.Length == 0);
        Witness evidence = await ReceiveAsync<Witness>(stage, token);
        string actor = stage switch
        {
            "controlled" or "local-refusal" => "isolated",
            "denied" or "auth-denied" or "write-denied" => scope.DeniedIdentity,
            "write-create" or "write-update" => scope.AdministrativeIdentity,
            _ => scope.RuntimeIdentity
        };
        Require(evidence.Actor == actor && evidence.Observer == scope.ObserverIdentity &&
            evidence.IntentSha256 == intent && evidence.Cases.Length == expected.Length);
        if (stage == "lifetime")
        {
            var local = result.LifetimeObservation ?? throw Invalid();
            var remote = evidence.Lifetime ?? throw Invalid();
            Require(local.RequestStartedAt >= started && local.ExpiryObservedAt <= finished &&
                input.GetProperty("ttlSeconds").GetInt32() == remote.TtlSeconds &&
                input.GetProperty("maximumTtlSeconds").GetInt32() == remote.MaximumTtlSeconds);
            VerifyLifetime(local, remote, time.GetUtcNow());
        }
        else Require(evidence.Lifetime is null && result.LifetimeObservation is null);
        if (stage == "denied") VerifyDenied(result.DeniedUseSha256, evidence.Denied ?? throw Invalid(), finished);
        else Require(evidence.Denied is null && result.DeniedUseSha256 is null);
        if (stage is "write-create" or "write-update" or "recreation" or "smoke")
        {
            Revision revision = evidence.Revision ?? throw Invalid();
            VerifyRevision(stage, revision, creation: stage == "recreation" ? smoke : created, result.RecreatedUseSha256);
            if (stage is "smoke" or "recreation")
                Require(revision.Version == input.GetProperty("version").GetInt32());
            if (stage == "smoke") smoke = revision;
            if (stage == "write-create") created = revision;
            if (stage == "recreation") replacement = revision;
        }
        else Require(evidence.Revision is null && result.RecreatedUseSha256 is null);

        head = Hash(evidence);
        var rows = new NativeCaseResult[expected.Length];
        for (int i = 0; i < rows.Length; i++)
        {
            var definition = expected[i];
            var key = definition.Key;
            var row = result.Cases[i];
            var observation = evidence.Cases[i];
            Require(row.Provider == key.Provider && row.Scope == key.Scope && row.Operation == key.Operation &&
                row.Variant == key.Variant && row.Case == key.Case && row.Passed && row.EffectObserved &&
                row.ReasonCode == "observed" && !row.CleanupIncomplete && row.WitnessSha256 is null &&
                row.FixtureSha256 is null && row.ObservationKind == definition.ObservationKind &&
                observation.DefinitionSha256 == Hash(definition) && observation.Kind == definition.ObservationKind &&
                Manifest.IsHash(observation.ReadingSha256) && readings.Add(observation.ReadingSha256));
            rows[i] = row with { FixtureSha256 = grant.FixtureSha256, WitnessSha256 = observation.ReadingSha256 };
        }
        next++;
        closed = false;
        return result with { Cases = rows, DeniedUseSha256 = null, LifetimeObservation = null, RecreatedUseSha256 = null };
    }

    internal async Task CompleteAsync(CancellationToken token)
    {
        Require(!closed && next == NativeInfrastructureTests.Order.Length && created is not null && replacement is not null &&
            readings.Count == request.Expected.Count(d => d.Key.Scope == grant.Scope.Label));
        closed = true;
        using var expiry = Expiry(WitnessWindow);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token1: token, token2: expiry.Token);
        token = deadline.Token;
        string intent = await BeginAsync("cleanup", token);
        Cleanup cleanup = await ReceiveAsync<Cleanup>("cleanup", token);
        VerifyCleanup(request, grant.Scope, cleanup, intent, created!, replacement!);
        await WriteOnceAsync(prefix + "complete", new Completion(Hash(cleanup)), token);
    }

    internal static void VerifyCleanup(NativeRunRequest request, NativeProviderScope scope, Cleanup cleanup,
        string intent, Revision created, Revision replacement) =>
        Require(cleanup.IntentSha256 == intent && cleanup.Observer == scope.ObserverIdentity &&
            cleanup.Setup == scope.SetupIdentity && cleanup.Fenced && cleanup.Removed &&
            cleanup.ResourceSha256 == created.ResourceSha256 && cleanup.ReplacementSha256 == replacement.ResourceSha256 &&
            cleanup.ResourceSha256 != cleanup.ReplacementSha256 && cleanup.Prerequisites.Length == 8 &&
            cleanup.Prerequisites.SequenceEqual(request.Prerequisites.Where(p => p.Scope == scope.Label)
                .Select(p => new NativePrerequisiteResult(p.Provider, p.Scope, p.Prerequisite, Confirmed: true))));

    internal static void VerifyDenied(string? challenge, DeniedLifetime remote, DateTimeOffset finished) =>
        Require(Manifest.IsHash(remote.DeniedUseSha256) && challenge == remote.DeniedUseSha256 &&
            remote.SameIssuance && remote.RenewalRejected && remote.ExpiresBefore == remote.ExpiresAfter &&
            remote.ExpiresAfter > finished);

    internal static void VerifyLifetime(NativeLifetimeObservation local, Lifetime remote, DateTimeOffset now)
    {
        Require(Manifest.IsHash(remote.IssuanceSha256) && local.IssuanceSha256 == remote.IssuanceSha256 &&
            remote.PrecisionMilliseconds is > 0 and <= 1000 &&
            remote.SkewMilliseconds is >= 0 and <= 1000 && remote.TtlSeconds is > 0 and <= 600 &&
            remote.MaximumTtlSeconds > remote.TtlSeconds && remote.MaximumTtlSeconds == local.MaximumTtlSeconds);
        var error = TimeSpan.FromMilliseconds(remote.PrecisionMilliseconds + remote.SkewMilliseconds);
        TimeSpan ttl = TimeSpan.FromSeconds(remote.TtlSeconds);
        TimeSpan maximum = TimeSpan.FromSeconds(remote.MaximumTtlSeconds);
        // Earliest defensible ceilings bound the SDK. Observer precision never grants extra runtime.
        Require(remote.ArmedAt <= local.RequestStartedAt && local.RequestStartedAt <= local.ReplyAt &&
            local.ReplyAt < local.ExpiresAt && remote.IssuedAt - local.ReplyAt <= error &&
            local.ExpiresAt - local.RequestStartedAt == ttl && local.ExpiresAt - remote.IssuedAt <= ttl - error &&
            remote.RenewedAt - local.ReplyAt >= error && remote.RenewedAt - remote.IssuedAt < ttl - error - error &&
            local.RenewedExpiresAt > local.ExpiresAt && local.RenewedExpiresAt - remote.RenewedAt <= ttl - error &&
            local.RenewedExpiresAt - local.RequestStartedAt <= maximum &&
            local.ExpiryObservedAt >= local.RenewedExpiresAt && local.ExpiryObservedAt <= now &&
            remote.ExpiredAt <= now && remote.ExpiredAt >= local.RenewedExpiresAt);
        TimeSpan effective = TimeSpan.FromTicks(Math.Min(val1: (remote.RenewedAt - remote.IssuedAt + ttl).Ticks, val2: maximum.Ticks));
        Require((remote.ExpiredAt - remote.IssuedAt - effective).Duration() <= error + error);
    }

    internal static void VerifyRevision(string stage, Revision revision, Revision? creation, string? challenge = null)
    {
        Require(Manifest.IsHash(revision.ResourceSha256) && revision.Receipt == (stage == "smoke" ? "Observed" : "Applied") &&
            revision.RecreatedUseSha256 == challenge && (stage == "recreation" ? Manifest.IsHash(challenge!) : challenge is null) &&
            revision.Version > 0 && revision.MetadataOnly && stage switch
            {
                "smoke" => creation is null,
                "write-create" => creation is null && revision.Version == 1 && revision.PreviousVersion == 0 && revision.ChangedMaterial,
                "write-update" => creation is not null && revision.ResourceSha256 == creation.ResourceSha256 &&
                    revision.PreviousResourceSha256 == creation.ResourceSha256 && revision.PreviousVersion == creation.Version &&
                    revision.Version == creation.Version + 1 && revision.ChangedMaterial && revision.PriorVersionRead,
                "recreation" => creation is not null && revision.PreviousResourceSha256 == creation.ResourceSha256 &&
                    revision.PreviousVersion == creation.Version && revision.Version == creation.Version && !revision.ChangedMaterial &&
                    revision.ResourceSha256 != revision.PreviousResourceSha256,
                _ => false
            });
    }

    internal static string Target(string stage, JsonElement input) => Hash(new Commitment(stage,
        input.EnumerateObject().Where(p => p.Name is "origin" or "projectId" or "environment" or
            "folder" or "key" or "missingKey" or "clientId" or "version" or "previousVersion" or "denied")
            .OrderBy(p => p.Name, StringComparer.Ordinal).ToDictionary(p => p.Name, p => p.Value)));

    internal static string Hash<T>(T value) => Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(value, NativeRunProtocol.JsonOptions));
    private CancellationTokenSource Expiry(TimeSpan required)
    {
        TimeSpan remaining = grant.ExpiresAt - time.GetUtcNow();
        Require(remaining > required);
        return new CancellationTokenSource(remaining, time);
    }

    private Task<string> BeginAsync(string stage, CancellationToken token) =>
        WriteOnceAsync(prefix + stage + ".intent", new Intent(Stage: stage, Head: head, Guid.NewGuid()), token);

    private async Task<T> ReceiveAsync<T>(string stage, CancellationToken token)
    {
        string path = prefix + stage + ".witness";
        using var watcher = new FileSystemWatcher(path: Path.GetDirectoryName(path)!, filter: Path.GetFileName(path));
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        watcher.Created += (_, _) => ready.TrySetResult();
        watcher.Renamed += (_, _) => ready.TrySetResult();
        watcher.Error += (_, _) => ready.TrySetException(Invalid());
        watcher.EnableRaisingEvents = true;
        if (!File.Exists(path)) await ready.Task.WaitAsync(WitnessWindow, time, token);
        T result = await ReadSignedAsync<T>(path, publicKey: grant.ObserverPublicKey, token);
        Require(grant.ExpiresAt > time.GetUtcNow());
        return result;
    }

    private static async Task<T> ReadSignedAsync<T>(string path, string publicKey, CancellationToken token)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        Require(stream.Length is > 0 and <= 1024 * 1024);
        byte[] buffer = new byte[stream.Length];
        await stream.ReadExactlyAsync(buffer, token);
        var signed = NativeRunProtocol.Parse<Signed>(buffer);
        using var verifier = Import(publicKey);
        Require(verifier.VerifyData(signed.Data, signed.Signature, HashAlgorithmName.SHA256));
        return NativeRunProtocol.Parse<T>(signed.Data);
    }

    private static ECDsa Import(string publicKey)
    {
        var verifier = ECDsa.Create();
        try
        {
            byte[] bytes = Convert.FromBase64String(publicKey);
            verifier.ImportSubjectPublicKeyInfo(bytes, out int read);
            Require(read == bytes.Length && verifier.ExportParameters(includePrivateParameters: false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value &&
                Convert.ToBase64String(verifier.ExportSubjectPublicKeyInfo()) == publicKey);
            return verifier;
        }
        catch
        {
            verifier.Dispose();
            throw;
        }
    }

    private static async Task<string> WriteOnceAsync<T>(string path, T entry, CancellationToken token)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(entry, NativeRunProtocol.JsonOptions);
        await using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await stream.WriteAsync(data, token);
        stream.Flush(flushToDisk: true);
        return Manifest.Hash(data);
    }

    public ValueTask DisposeAsync()
    {
        closed = true;
        return ValueTask.CompletedTask;
    }

    private static void Require(bool observed)
    {
        if (!observed) throw Invalid();
    }

    private static InvalidOperationException Invalid() => new("invalid-preview-proof");
}
