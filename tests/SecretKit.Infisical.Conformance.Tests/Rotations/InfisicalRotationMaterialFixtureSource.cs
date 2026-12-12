using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// Independently measures the fixture's journals. The private channel remains the
// same concrete source client used by a selected native service.
internal sealed class InfisicalRotationMaterialFixtureSource : HttpMessageHandler
{
    private sealed record RecoveryGrant(RotationMaterialRoot Root, RotationMaterialStamp Stamp, string CensusHash);

    private readonly object gate = new();
    private readonly InfisicalRotationMaterialFixture fixture;
    private RotationMaterialRoot? root;
    private RotationMaterialBinding? binding;
    private RotationMaterialArm? arm;
    private RecoveryGrant? grant;
    private string registration = "";
    private long sequence;
    private long baselineGeneration;
    private int baselineReads;
    private int baselineMappings;
    private long baselineConfiguration;
    private long baselineMappingRevision;
    private bool fenced;
    private bool closed;
    private bool privateDestroyed;
    private bool extraPendingWork;
    private bool extraPendingDelivery;
    private int opens;
    private int arms;
    private int measurements;
    private int recoveries;
    private int releases;
    private int releaseRequests;
    private int destructiveCleanupEntries;
    private int registrations;
    private RotationMaterialRoot? recoveredRoot;
    private RotationMaterialRoot? closedRoot;
    internal ConcurrentBag<byte[]> Buffers { get; } = [];
    internal int Opens { get { lock (gate) return opens; } }
    internal int Arms { get { lock (gate) return arms; } }
    internal int Measurements { get { lock (gate) return measurements; } }
    internal int Recoveries { get { lock (gate) return recoveries; } }
    internal int Releases { get { lock (gate) return releases; } }
    internal int ReleaseRequests { get { lock (gate) return releaseRequests; } }
    internal int DestructiveCleanupEntries { get { lock (gate) return destructiveCleanupEntries; } }
    internal int Registrations { get { lock (gate) return registrations; } }
    internal string SecondaryFault { get; set; } = "";
    internal Action? OnRecovered { get; set; }
    internal RotationMaterialRoot? OriginalRoot { get { lock (gate) return root; } }
    internal RotationMaterialRoot? RecoveredRoot { get { lock (gate) return recoveredRoot; } }
    internal RotationMaterialRoot? ClosedRoot { get { lock (gate) return closedRoot; } }
    internal bool PrivateDestroyed { get { lock (gate) return privateDestroyed; } }
    internal Action<string, JsonObject>? Change { get; set; }

    internal InfisicalRotationMaterialFixtureSource(InfisicalRotationMaterialFixture fixture) => this.fixture = fixture;
    internal InfisicalRotationMaterialSource Client() => new(new(
        new(new("https://source.invalid/private/"), Token: "source-channel-token", Identity: "rotation-material-source", 15),
        this, length => { byte[] bytes = new byte[length]; Buffers.Add(bytes); return bytes; }),
        "rotation-material-source", RotationMaterialSource.ControlledFixture);

    internal void RecordPendingWork() { lock (gate) extraPendingWork = true; }
    internal void RecordPendingDelivery() { lock (gate) extraPendingDelivery = true; }
    internal void RecordBorrowedDamage() => fixture.MarkBorrowedDamaged();

    private RotationMaterialStamp StampLocked() => new(root!, RegistrationId: registration, ClockAuthority: "provider-application-clock",
        EventId: "event-" + ++sequence, sequence, InfisicalRotationMaterialFixture.Clock.AddTicks(sequence));

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        byte[] bytes = await request.Content!.ReadAsByteArrayAsync(token);
        Buffers.Add(bytes);
        try
        {
            using var document = JsonDocument.Parse(bytes);
            JsonElement body = document.RootElement;
            string route = request.RequestUri!.AbsolutePath.Split('/').Last();
            if (route == "close") return new(HttpStatusCode.Gone);

            object? facts;
            Action? callback = null;
            lock (gate)
            {
                facts = route switch
                {
                    "open" => OpenLocked(body),
                    "arm" => ArmLocked(body),
                    "authenticate" => AuthenticateLocked(body),
                    "complete" => CompleteLocked(body),
                    "recover" => RecoverLocked(body, out callback),
                    "release" => TryReleaseLocked(body),
                    _ => throw new InvalidOperationException("fixture-route")
                };
            }
            callback?.Invoke();
            if (facts is null) return new(HttpStatusCode.Conflict);
            if (fixture.Mode == "lost-" + route)
                throw new HttpRequestException("controlled-source-response-withheld");
            var node = JsonSerializer.SerializeToNode(facts, InfisicalRotationMaterialFixture.Json)!.AsObject();
            Change?.Invoke(route, node);
            byte[] responseBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce = body.GetProperty("nonce").GetString(),
                observerIdentity = "rotation-material-source",
                observedAt = DateTimeOffset.UtcNow,
                facts = node
            }, InfisicalRotationMaterialFixture.Json);
            Buffers.Add(responseBytes);
            return new(HttpStatusCode.OK) { Content = new ClearingContent(responseBytes) };
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private RotationMaterialBinding OpenLocked(JsonElement body)
    {
        root = body.GetProperty("root").Deserialize<RotationMaterialRoot>(InfisicalRotationMaterialFixture.Json)!;
        opens++;
        fixture.Provision(root, body.GetProperty("material"), body.GetProperty("setupCapability").GetString()!);
        registration = "root-registration";
        registrations++;
        return binding = new(StampLocked(), OwnedSetup: true, NeverEnabled: true, SetupSettled: true, ConfigurationAndMappingMatch: true, ExactMaterialKnown: true, CompleteBackendInventory: true,
            IndependentJournals: fixture.Mode != "echo-source", AdminAccepted: true, WrongAdminRejected: true, ValidAdminRechecked: true);
    }

    private RotationMaterialArm ArmLocked(JsonElement body)
    {
        var selected = body.GetProperty("binding").Deserialize<RotationMaterialBinding>(InfisicalRotationMaterialFixture.Json)!;
        RotationMaterialTrial.Require(selected == binding && !fenced);
        arms++;
        registration = "read-registration";
        registrations++;
        baselineGeneration = fixture.Generation;
        baselineReads = fixture.MetadataReads;
        baselineMappings = fixture.MappedCount;
        baselineConfiguration = fixture.ConfigurationRevision;
        baselineMappingRevision = fixture.MappingRevision;
        return arm = new(StampLocked(), selected, CaptureArmed: true);
    }

    private RotationMaterialAuthentication AuthenticateLocked(JsonElement body)
    {
        measurements++;
        var selected = body.GetProperty("arm").Deserialize<RotationMaterialArm>(InfisicalRotationMaterialFixture.Json)!;
        RotationMaterialTrial.Require(selected == arm);
        var actual = body.GetProperty("actual");
        var wrong = body.GetProperty("wrong");
        bool valid = fixture.BackendAuthenticate(actual, wrong: false);
        bool rejected = !fixture.BackendAuthenticate(wrong, wrong: true);
        bool recheck = fixture.BackendAuthenticate(actual, wrong: false);
        bool allowed = fixture.BackendAuthenticate(actual, wrong: false, "read");
        bool denied = !fixture.BackendAuthenticate(actual, wrong: false, "write");
        return new(StampLocked(), selected, ExactSuppliedMaterial: fixture.Exact(actual),
            CoherentGeneration: fixture.Generation == baselineGeneration, Valid: Auth(valid), Wrong: Auth(!rejected), Recheck: Auth(recheck),
            AllowedActions: allowed ? ["read"] : [], DeniedActions: denied ? ["write"] : [], FreshSessions: true, IndependentBackend: true);
    }

    private RotationMaterialWindow CompleteLocked(JsonElement body)
    {
        var selected = body.GetProperty("arm").Deserialize<RotationMaterialArm>(InfisicalRotationMaterialFixture.Json)!;
        var status = body.GetProperty("status").Deserialize<SecretErrorCategory?>(InfisicalRotationMaterialFixture.Json);
        RotationMaterialTrial.Require(selected == arm);
        fenced = fixture.Mode != "late-work";
        return new(StampLocked(), selected, status, fixture.MetadataReads - baselineReads, OriginalSettled: true, ExcludesLateWork: fenced,
            ConfigurationUnchanged: fixture.ConfigurationRevision == baselineConfiguration,
            MappingUnchanged: fixture.MappingRevision == baselineMappingRevision && fixture.MappedCount == baselineMappings,
            MaterialUnchanged: fixture.Generation == baselineGeneration, BackendInventoryUnchanged: fixture.Residual == baselineMappings + 2,
            IndependentReadWindow: true, NoReplay: fixture.MetadataReads - baselineReads <= 1, PendingDeliveries: 0, PendingWork: fixture.Mode == "pending-work" ? 1 : 0);
    }

    private RotationMaterialRecovery? RecoverLocked(JsonElement body, out Action? callback)
    {
        callback = null;
        var original = body.GetProperty("root").Deserialize<RotationMaterialRoot>(InfisicalRotationMaterialFixture.Json)!;
        if (root is null || closed || original != root) return null;
        recoveries++;
        recoveredRoot = original;
        fenced = fixture.Mode != "late-work";
        if (fixture.Mode == "borrowed-damage") fixture.MarkBorrowedDamaged();
        var stamp = StampLocked();
        var recovery = SnapshotLocked(stamp);
        grant = recovery.Releasable
            ? new(original, stamp, RotationMaterialRelease.Fingerprint(recovery))
            : null;
        callback = OnRecovered;
        return recovery;
    }

    private RotationMaterialCleanup? TryReleaseLocked(JsonElement body)
    {
        releaseRequests++;
        // Single-use grant consumed unconditionally before live re-measurement or deletion.
        RecoveryGrant? current = grant;
        grant = null;
        var original = body.GetProperty("root").Deserialize<RotationMaterialRoot>(InfisicalRotationMaterialFixture.Json)!;
        string? eventId = body.TryGetProperty("recoverEventId", out var ev) && ev.ValueKind == JsonValueKind.String
            ? ev.GetString() : null;
        string? censusHash = body.TryGetProperty("censusHash", out var ch) && ch.ValueKind == JsonValueKind.String
            ? ch.GetString() : null;
        if (current is null || root is null || closed || original != root || original != current.Root ||
            eventId != current.Stamp.EventId || censusHash != current.CensusHash)
            return null;
        // Atomic live CWE-367 re-measurement under lock without mutating sequence.
        var liveSnapshot = SnapshotLocked(current.Stamp);
        if (!liveSnapshot.Releasable ||
            RotationMaterialRelease.Fingerprint(liveSnapshot) != current.CensusHash)
            return null;
        destructiveCleanupEntries++;
        closedRoot = original;
        var cleanup = fixture.Cleanup(original);
        if (fixture.Residual == 0)
        {
            registrations = 0;
            closed = true;
            releases++;
        }
        privateDestroyed = fixture.PrivateDestroyed;
        return new(original, OriginalSettled: true, ExcludesLateWork: fenced, OwnedSetupAbsent: cleanup.Setup, MappedSecretsAbsent: cleanup.Secrets,
            BackendResourcesAbsent: cleanup.Backend, CapturedMaterialRetired: cleanup.Retired, fixture.BorrowedPreserved, privateDestroyed, CompleteInventory: true, registrations, PendingDeliveries: 0, PendingWork: 0);
    }

    private RotationMaterialRecovery SnapshotLocked(RotationMaterialStamp stamp) =>
        new(stamp, OriginalSettled: true, ExcludesLateWork: fenced, fixture.BorrowedPreserved, CompleteInventory: true,
            OriginalReads: fixture.MetadataReads - baselineReads,
            fixture.OwnedSetupCount, MappedSecretCount: fixture.MappedCount, fixture.BackendResourceCount,
            ActiveRegistrations: registrations,
            PendingDeliveries: fixture.Mode == "pending-delivery" || extraPendingDelivery ? 1 : 0,
            PendingWork: fixture.Mode == "pending-work" || SecondaryFault == "recover-pending" || extraPendingWork ? 1 : 0);

    private static BackendAuthentication Auth(bool value) => value ? BackendAuthentication.Accepted : BackendAuthentication.Rejected;

    private sealed class ClearingContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal ClearingContent(byte[] bytes) : base(bytes) => this.bytes = bytes;
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
