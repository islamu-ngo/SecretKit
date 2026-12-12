using System.Net;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Measures the independent provider's committed encrypted storage and journals.
// It cannot create effects from an expected row or the returned SDK metadata.
internal sealed class InfisicalBulkAuxiliaryFixtureSource(InfisicalBulkAuxiliaryFixture provider) : IBulkAuxiliarySource
{
    private sealed record RecoveryGrant
    {
        public required BulkAuxiliaryRoot Root { get; init; }
        public required string RecoverEvent { get; init; }
        public required string CensusHash { get; init; }
        public required string Registration { get; init; }
        public required long Sequence { get; init; }
        public required DateTimeOffset At { get; init; }
    }

    public BulkAuxiliarySourceKind Kind => BulkAuxiliarySourceKind.ControlledFixture;
    public string Identity => "controlled-bulk-storage";
    private int opens, observations, recoveries, releases, releaseRequests;
    internal int Opens { get { lock (provider.Gate) return opens; } }
    internal int Observations { get { lock (provider.Gate) return observations; } }
    internal int Recoveries { get { lock (provider.Gate) return recoveries; } }
    internal int Releases { get { lock (provider.Gate) return releases; } }
    internal int ReleaseRequests { get { lock (provider.Gate) return releaseRequests; } }
    internal int Registrations { get { lock (provider.Gate) return sessions.Count; } }
    internal bool LoseResponse { get; set; }
    internal TaskCompletionSource ResponseRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Action<BulkAuxiliaryRoot>? OnRecovered { get; set; }
    internal HttpMessageHandler Transport => new Channel(this);
    internal List<BulkAuxiliaryFence> Fences { get; } = [];
    private readonly Dictionary<string, BulkAuxiliaryBinding> sessions = [];
    private readonly Dictionary<string, BulkAuxiliaryFence> fences = [];
    private readonly Dictionary<string, RecoveryGrant> grants = [];
    internal IBulkAuxiliarySource CreateObserver(Func<int, byte[]>? allocate = null) =>
        new InfisicalBulkAuxiliarySource(new(new(new("https://bulk-source.invalid/"),
            Token: "private-source-token", Identity, 15), new Channel(this), allocate), Identity, Kind);

    // The source protocol transport is host-owned, distinct from provider HTTP.
    // Only private typed fixture commands are decoded here.
    private sealed class Channel(InfisicalBulkAuxiliaryFixtureSource source) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            byte[] bytes = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(token);
            using var owned = new PrivateBytes(bytes);
            if (request.Headers.Authorization?.Parameter != "private-source-token") return new(HttpStatusCode.Forbidden);
            string action = request.RequestUri!.AbsolutePath.Split('/').Last();
            if (action == "close") return new(HttpStatusCode.Gone);
            using var document = JsonDocument.Parse(bytes.Length == 0 ? "{}"u8.ToArray() : bytes);
            var command = document.RootElement;
            T Read<T>(string name) => command.GetProperty(name).Deserialize<T>(InfisicalStaticFamilies.Options)!;
            var root = Read<BulkAuxiliaryRoot>("root");
            object facts;
            switch (action)
            {
                case "open":
                    var baseline = Read<BulkAuxiliaryRow[]>("baseline");
                    try { facts = await source.OpenAsync(root, baseline, token); }
                    finally { foreach (var row in baseline) row.Erase(); }
                    break;
                case "complete":
                    facts = await source.CompleteAsync(root, Read<DispatchEvidence>("receipt"), token); break;
                case "observe":
                    facts = await source.ObserveAsync(root, token); break;
                case "recover":
                    facts = await source.RecoverAsync(root, token); break;
                case "release":
                    if (!command.TryGetProperty("recoverEvent", out var re) || re.ValueKind != JsonValueKind.String ||
                        !command.TryGetProperty("censusHash", out var ch) || ch.ValueKind != JsonValueKind.String)
                        return new(HttpStatusCode.Conflict);
                    var released = source.TryRelease(root, re.GetString()!, ch.GetString()!, token);
                    if (released is null) return new(HttpStatusCode.Conflict);
                    facts = released;
                    break;
                default: throw new NativeCaseFailureException("observer-unavailable");
            }
            try
            {
                return new(HttpStatusCode.OK)
                {
                    Content = new PrivateContent(JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        schemaVersion = 1,
                        nonce = command.GetProperty("nonce").GetString(),
                        observerIdentity = source.Identity,
                        observedAt = DateTimeOffset.UtcNow,
                        facts
                    }, BulkAuxiliaryContract.Options))
                };
            }
            finally
            {
                if (facts is BulkAuxiliaryBinding binding) foreach (var row in binding.Baseline) row.Erase();
                if (facts is BulkAuxiliarySnapshot snapshot) foreach (var row in snapshot.Rows) row.Erase();
            }
        }
    }
    private sealed class PrivateBytes(byte[] bytes) : IDisposable
    {
        public void Dispose() => System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
    }
    private sealed class PrivateContent : ByteArrayContent
    {
        private readonly byte[] owned;
        internal PrivateContent(byte[] bytes) : base(bytes) { owned = bytes; }
        protected override void Dispose(bool disposing)
        {
            if (disposing) System.Security.Cryptography.CryptographicOperations.ZeroMemory(owned);
            base.Dispose(disposing);
        }
    }

    public ValueTask<BulkAuxiliaryBinding> OpenAsync(BulkAuxiliaryRoot root,
        BulkAuxiliaryRow[] baseline, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            opens++;
            provider.Open(root, baseline);
            var binding = new BulkAuxiliaryBinding(root, Registration: Guid.NewGuid().ToString("D"), SourceIdentity: Identity,
                ClockAuthority: "provider-application-clock", ClockEpoch: "controlled-epoch", provider.Tick(), provider.Now,
                NamespaceCollisionCheckedBeforeSetup: true, RootInitiallyAbsent: true, ProtectedStorageQualified: provider.Fault != "unqualified", OriginalCaptureArmed: true, provider.BorrowedPreserved, provider.Storage(root));
            sessions.Add(root.Id, binding with { Baseline = [] });
            if (provider.Fault == "lost-open")
            {
                foreach (var row in binding.Baseline) row.Erase();
                throw new NativeCaseFailureException("observer-unavailable");
            }
            return ValueTask.FromResult(binding);
        }
    }
    public ValueTask<BulkAuxiliaryFence> CompleteAsync(BulkAuxiliaryRoot root,
        DispatchEvidence receipt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var binding = Get(root);
            BulkAuxiliaryContract.Require(!fences.ContainsKey(root.Id));
            var requests = provider.Requests.Where(r => r.Root == root.Id).ToArray();
            var original = requests.FirstOrDefault();
            bool exact = requests.All(r => r.Method == root.Method && r.Shape == root.Shape &&
                r.Project == root.ProjectId && r.Environment == root.Environment &&
                r.Folder == root.Folder && r.Role == root.Role);
            bool settled = provider.Fault is not ("late" or "replay");
            provider.Seal(root); // Future original deliveries cannot apply.
            var fence = new BulkAuxiliaryFence(root, binding.Registration, EventId: Guid.NewGuid().ToString("D"),
                RequestId: original?.Id, OriginalRequests: requests.Sum(r => r.Count), CommittedRows: provider.Commits.Where(c => c.Root == root.Id).Sum(c => c.Rows),
                provider.Tick(), provider.Now, receipt, ExactOriginalScopeIdentityMethodShape: exact && provider.Fault != "wrong-shape",
                settled, LateWorkExcluded: settled, NoReplay: requests.Sum(r => r.Count) <= 1);
            fences.Add(root.Id, fence); Fences.Add(fence);
            if (provider.Fault == "lost-complete") throw new NativeCaseFailureException("observer-unavailable");
            return ValueTask.FromResult(fence);
        }
    }
    public ValueTask<BulkAuxiliarySnapshot> ObserveAsync(BulkAuxiliaryRoot root, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var binding = Get(root);
            var fence = fences[root.Id];
            observations++;
            var rows = provider.Fault == "metadata-echo" ? [] : provider.Storage(root);
            if (provider.Fault == "extra-row")
                rows = [.. rows, new("EXTRA", Material: "extra"u8.ToArray(), Comment: [], [], [], [], SkipMultilineEncoding: false, ReminderNote: null, ReminderRepeatDays: null, 1)];
            if (provider.Fault == "wrong-plaintext" && rows.Length > 0)
            {
                rows[0].Erase();
                rows[0] = rows[0] with { Material = "incorrect"u8.ToArray() };
            }
            return ValueTask.FromResult(new BulkAuxiliarySnapshot(root, binding.Registration,
                FenceEvent: fence.EventId, EventId: Guid.NewGuid().ToString("D"), provider.Tick(), provider.Now,
                FullBatchMappedBackendInventory: provider.Fault != "incomplete-inventory", IndependentProtectedStorageRead: provider.Fault != "metadata-echo",
                provider.BorrowedPreserved, rows));
        }
    }
    public ValueTask<BulkAuxiliaryRecovery> RecoverAsync(BulkAuxiliaryRoot root, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        BulkAuxiliaryRecovery snapshot;
        Action<BulkAuxiliaryRoot>? callback;
        lock (provider.Gate)
        {
            recoveries++;
            bool registered = sessions.TryGetValue(root.Id, out var binding) && binding.Root == root;
            if (registered) provider.Seal(root); // Non-destructive fence; never deletes storage or drops registration.
            string eventId = Guid.NewGuid().ToString("D");
            long seq = provider.Tick();
            DateTimeOffset now = provider.Now;
            snapshot = BuildRecoveryLocked(root, eventId, seq, now);
            if (BulkAuxiliaryRecovery.Releasable(root, snapshot))
                grants[root.Id] = new()
                {
                    Root = root,
                    RecoverEvent = eventId,
                    CensusHash = snapshot.Fingerprint(),
                    Registration = snapshot.Registration,
                    Sequence = seq,
                    At = now
                };
            else
                grants.Remove(root.Id);
            callback = OnRecovered;
        }
        callback?.Invoke(root);
        return ValueTask.FromResult(snapshot);
    }
    public ValueTask<BulkAuxiliaryCleanup> ReleaseAsync(BulkAuxiliaryRoot root,
        BulkAuxiliaryRelease release, CancellationToken token) =>
        ValueTask.FromResult(TryRelease(root, release.RecoverEvent, release.CensusHash, token) ??
            throw new NativeCaseFailureException("cleanup-incomplete"));

    internal BulkAuxiliaryCleanup? TryRelease(BulkAuxiliaryRoot root, string recoverEvent,
        string censusHash, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            releaseRequests++;
            // Single-use grant consumed atomically before any re-measurement or removal.
            if (!grants.Remove(root.Id, out var grant)) return null;
            if (grant.Root != root || grant.RecoverEvent != recoverEvent || grant.CensusHash != censusHash)
                return null;
            // Re-measure live state atomically under lock without ticking sequence (CWE-367 guard).
            BulkAuxiliaryRecovery live = BuildRecoveryLocked(root, grant.RecoverEvent, grant.Sequence, grant.At);
            if (!BulkAuxiliaryRecovery.Releasable(root, live) || live.Fingerprint() != grant.CensusHash)
                return null;
            bool removed = provider.Release(root);
            if (removed)
            {
                sessions.Remove(root.Id);
                fences.Remove(root.Id);
                releases++;
            }
            return new BulkAuxiliaryCleanup(root, live.OriginalSettled, live.LateWorkExcluded,
                RootAbsent: removed, FullInventoryEmpty: removed, provider.BorrowedPreserved, PrivateCopiesReleased: removed, Registrations: sessions.Count, live.PendingDeliveries);
        }
    }

    private BulkAuxiliaryRecovery BuildRecoveryLocked(BulkAuxiliaryRoot root, string eventId,
        long sequence, DateTimeOffset at)
    {
        bool registered = sessions.TryGetValue(root.Id, out var binding) && binding.Root == root;
        var requests = provider.Requests.Where(r => r.Root == root.Id).ToArray();
        int originalRequests = requests.Sum(r => r.Count);
        int committedRows = provider.Commits.Where(c => c.Root == root.Id).Sum(c => c.Rows);
        string? requestId = requests.FirstOrDefault()?.Id;
        bool hasFence = fences.TryGetValue(root.Id, out var fence);
        bool noReplay = originalRequests <= 1 && (!hasFence || fence!.NoReplay);
        bool settled = (hasFence ? fence!.Settled : provider.Fault is not ("late" or "replay")) && noReplay;
        bool lateWorkExcluded = (hasFence ? fence!.LateWorkExcluded : provider.Fault is not ("late" or "replay")) && noReplay;
        if (hasFence && originalRequests != fence!.OriginalRequests)
        {
            settled = false;
            lateWorkExcluded = false;
            noReplay = false;
        }
        int pendingDeliveries = provider.Fault == "pending-delivery" || provider.SecondaryFault == "recover-pending" ? 1 : 0;
        int pendingWork = provider.Fault == "late" || provider.SecondaryFault == "recover-work" ? 1 : 0;
        return new BulkAuxiliaryRecovery(
            root,
            Registration: registered ? binding!.Registration : "",
            eventId,
            sequence,
            at,
            OriginalSettled: settled,
            lateWorkExcluded,
            noReplay,
            originalRequests,
            committedRows,
            requestId,
            provider.HasRoot(root),
            provider.OwnedKeys(root),
            provider.BorrowedPreserved,
            Registrations: sessions.Count,
            pendingDeliveries,
            pendingWork);
    }

    private BulkAuxiliaryBinding Get(BulkAuxiliaryRoot root)
    {
        BulkAuxiliaryContract.Require(sessions.TryGetValue(root.Id, out var binding) && binding.Root == root);
        return binding!;
    }
}
