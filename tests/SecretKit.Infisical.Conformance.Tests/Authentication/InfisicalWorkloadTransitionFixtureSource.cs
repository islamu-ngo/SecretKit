using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalWorkloadTransitionFixtureSource(InfisicalWorkloadTransitionFixture provider) : IWorkloadTransitionSource
{
    private sealed record RecoveryGrant(WorkloadTransitionRoot Root, string RecoverEvent, string CensusHash,
        WorkloadTransitionStamp Stamp);

    public string Identity => "controlled-workload-source";
    public WorkloadTransitionSourceKind Kind => WorkloadTransitionSourceKind.ControlledFixture;
    private readonly Dictionary<string, Session> sessions = [];
    private readonly Dictionary<string, RecoveryGrant> grants = [];
    private long sequence;
    private int opens, recoveries, releases, releaseRequests;
    internal int Opens { get { lock (provider.Gate) return opens; } }
    internal int Recoveries { get { lock (provider.Gate) return recoveries; } }
    internal int Releases { get { lock (provider.Gate) return releases; } }
    internal int ReleaseRequests { get { lock (provider.Gate) return releaseRequests; } }
    internal int Registrations { get { lock (provider.Gate) return sessions.Values.Count(s => !s.Closed); } }
    internal Action<WorkloadTransitionRoot>? OnRecovered { get; set; }
    internal HttpMessageHandler Transport => new Channel(this);
    internal List<WorkloadTransitionFence> Fences { get; } = [];
    internal List<WorkloadTransitionCleanup> Cleanups { get; } = [];
    internal bool PauseIssuer { get; set; }
    internal TaskCompletionSource IssuerEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource IssuerRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal List<string> IssuerWork { get; } = [];
    private System.Collections.Concurrent.ConcurrentBag<byte[]> Copies => provider.Copies;

    private sealed class Session(WorkloadTransitionRoot root)
    {
        internal WorkloadTransitionRoot Root { get; } = root;
        internal string Registration { get; } = Guid.NewGuid().ToString();
        internal int Stage;
        internal bool Closed, Pending;
        internal CancellationTokenSource Abort { get; } = new();
        internal TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal WorkloadTransitionIssuance? Issued;
        internal WorkloadTransitionWindow? Window;
        internal WorkloadTransitionArm? Arm;
    }

    internal IWorkloadTransitionSource CreateClient() => new InfisicalWorkloadTransitionSource(new(new(
        new("https://workload-source.invalid/"), Token: "source-channel-token", Identity, 15), new Channel(this), length =>
        {
            byte[] bytes = new byte[length]; provider.Copies.Add(bytes); return bytes;
        }), Identity, Kind);

    private sealed class Channel(InfisicalWorkloadTransitionFixtureSource source) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            byte[] bytes = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(token);
            source.Copies.Add(bytes);
            try
            {
                if (request.Headers.Authorization?.Parameter != "source-channel-token") return new(HttpStatusCode.Forbidden);
                if (!request.RequestUri!.AbsolutePath.StartsWith("/workload-transition/", StringComparison.Ordinal))
                    return new(HttpStatusCode.NotFound);
                string route = request.RequestUri.Segments.Last();
                if (route == "close") return new(HttpStatusCode.Gone);
                using var document = JsonDocument.Parse(bytes.Length == 0 ? "{}"u8.ToArray() : bytes);
                NativeRunProtocol.RejectDuplicates(document.RootElement);
                var command = document.RootElement;
                var root = command.GetProperty("root").Deserialize<WorkloadTransitionRoot>(WorkloadTransitionContract.Options)!;
                object facts;
                switch (route)
                {
                    case "reserve":
                        using (var capability = SecretMaterial.FromText(command.GetProperty("capability").GetString()!))
                            facts = await source.ReserveAsync(root, capability, token);
                        break;
                    case "open":
                        facts = await source.OpenAsync(root, token); break;
                    case "begin":
                        facts = await source.BeginAsync(root, command.GetProperty("phase").GetString()!, token); break;
                    case "observe":
                        facts = await source.ObserveAsync(root, command.GetProperty("phase").GetString()!, token); break;
                    case "arm":
                        facts = await source.ArmAsync(root, token); break;
                    case "settle":
                        facts = await source.SettleAsync(root, token); break;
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
                byte[] reply = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    schemaVersion = 1,
                    nonce = command.GetProperty("nonce").GetString(),
                    observerIdentity = source.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts
                }, WorkloadTransitionContract.Options);
                source.Copies.Add(reply);
                return new(HttpStatusCode.OK) { Content = new PrivateContent(reply) };
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
    }

    private sealed class PrivateContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal PrivateContent(byte[] bytes) : base(bytes) { this.bytes = bytes; }
        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
            base.Dispose(disposing);
        }
    }

    private Session Enter(WorkloadTransitionRoot root, int stage)
    {
        WorkloadTransitionContract.Require(sessions.TryGetValue(root.Id, out var session) &&
            WorkloadTransitionContract.SameRoot(a: session.Root, b: root) && !session.Closed && !session.Pending && session.Stage == stage);
        session!.Stage++; return session;
    }

    private WorkloadTransitionStamp Stamp(Session session) => new(session.Root, session.Registration,
        Event: Guid.NewGuid().ToString(), ++sequence, new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero));

    public ValueTask<WorkloadTransitionReservation> ReserveAsync(WorkloadTransitionRoot root,
        SecretMaterial capability, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            bool validProfile = root.Kind == WorkloadTransitionSourceKind.NativeProvider
                ? root.Profile.Revision == NativeEnvironment.AdmittedManagementRelease && root.Profile.Deployment == "owned-local"
                : root.Profile.Revision == "controlled-workload-v1" && root.Profile.Deployment == "controlled-deployment";
            WorkloadTransitionContract.Require(root.Source == Identity &&
                (root.Kind == Kind || root.Kind == WorkloadTransitionSourceKind.NativeProvider) &&
                root.Origin == provider.Origin.AbsoluteUri && root.Organization == InfisicalWorkloadTransitionFixture.Organization &&
                root.Authorities == InfisicalWorkloadTransitionFixture.Authorities &&
                validProfile && root.Profile.Epoch == "controlled-epoch" &&
                WorkloadTransitionContract.SameMaterial(capability, "workload-capability") &&
                !sessions.ContainsKey(root.Id), "missing-input");
            var session = new Session(root); sessions.Add(root.Id, session); Enter(root, 0);
            provider.Reserve(root);
            if (provider.Fault == "lost-reserve") throw new NativeCaseFailureException("observer-unavailable");
            return ValueTask.FromResult(new WorkloadTransitionReservation(Stamp(session), CollisionChecked: true, Exclusive: true,
                EnrolledBeforeCreation: provider.Fault != "unenrolled", provider.Borrowed));
        }
    }

    public async ValueTask<WorkloadTransitionIssuance> OpenAsync(WorkloadTransitionRoot root, CancellationToken token)
    {
        Session session;
        lock (provider.Gate)
        {
            session = Enter(root, 1); session.Pending = true; opens++;
            // Work enrollment precedes the pause as well as all resource creation.
            provider.Enroll(kind: "issuer-work", root.Id);
            IssuerWork.Add("enrolled:" + root.Id);
        }
        try
        {
            if (PauseIssuer)
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(token1: token, token2: session.Abort.Token);
                IssuerEntered.TrySetResult();
                await IssuerRelease.Task.WaitAsync(linked.Token);
            }
            lock (provider.Gate)
            {
                session.Abort.Token.ThrowIfCancellationRequested();
                session.Issued = provider.Bootstrap(Stamp(session));
                if (provider.Fault == "lost-open") throw new NativeCaseFailureException("observer-unavailable");
                return session.Issued;
            }
        }
        finally
        {
            lock (provider.Gate)
            {
                session.Pending = false; IssuerWork.Add("terminal:" + root.Id); session.Finished.TrySetResult();
            }
        }
    }

    public ValueTask<WorkloadTransitionWindow> BeginAsync(WorkloadTransitionRoot root, string phase, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var session = Enter(root, phase == "before" ? 2 : 6);
            session.Window = new(Stamp(session), phase, Exclusive: true, StateHeld: provider.Fault != "unheld-window");
            provider.Begin(session.Window.Stamp.Event);
            return ValueTask.FromResult(session.Window);
        }
    }

    public ValueTask<WorkloadTransitionObservation> ObserveAsync(WorkloadTransitionRoot root, string phase, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var session = Enter(root, phase == "before" ? 3 : 7);
            string window = session.Window!.Stamp.Event;
            var snapshots = provider.Snapshot(window);
            var ingress = provider.Ingress.Where(i => i.Event.Window == window).ToArray();
            var reviews = provider.Reviews.Where(r => r.Event.Window == window).ToArray();
            var tokens = provider.IssuedTokens.Where(t => t.Event.Window == window).ToArray();
            var access = provider.Access.Where(a => a.Event.Window == window).ToArray();
            // Faults alter one independent journal, never the effect predicate.
            if (provider.Fault == "review-revision") reviews = reviews.Select(r =>
                r with { ConfigurationRevision = "unrelated-revision" }).ToArray();
            if (provider.Fault == "review-duplicate" && reviews.Length > 0) reviews = [.. reviews, reviews[0]];
            if (provider.Fault == "access-principal") access = access.Select(a =>
                a with { Identity = root.Authorities.Runtime }).ToArray();
            if (provider.Fault == "wrong-epoch") ingress = ingress.Select(i =>
                i with { Event = i.Event with { Epoch = "different-epoch" } }).ToArray();
            if (provider.Fault == "wrong-deployment") ingress = ingress.Select(i =>
                i with { Event = i.Event with { Deployment = "different-deployment" } }).ToArray();
            if (provider.Fault == "journal-schema") ingress = ingress.Select(i =>
                i with { Event = i.Event with { Schema = "unqualified-v2" } }).ToArray();
            if (provider.Fault == "duplicate-request" && ingress.Length > 1)
                ingress[1] = ingress[1] with { RequestId = ingress[0].RequestId };
            provider.End();
            return ValueTask.FromResult(new WorkloadTransitionObservation(Stamp(session), window, phase, Complete: true,
                provider.Target, provider.Control, snapshots, ingress, reviews, tokens, access, provider.Borrowed));
        }
    }

    public ValueTask<WorkloadTransitionArm> ArmAsync(WorkloadTransitionRoot root, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var session = Enter(root, 4);
            session.Arm = new(Stamp(session), WorkloadTransitionContract.Intent(root, session.Issued!), Exclusive: true, 1);
            provider.Arm(session.Arm.Stamp.Event);
            if (provider.Fault == "lost-arm") throw new NativeCaseFailureException("observer-unavailable");
            return ValueTask.FromResult(session.Arm);
        }
    }

    public ValueTask<WorkloadTransitionFence> SettleAsync(WorkloadTransitionRoot root, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            var session = Enter(root, 5); provider.SealDispatch();
            string arm = session.Arm!.Stamp.Event;
            var commits = provider.Storage.Where(s => s.Event.Window == arm).ToArray();
            if (provider.Fault == "source-echo")
            {
                var writer = root.Profile.Journals.Single(j => j.Kind == "storage");
                commits = [new(new(Root: root.Id, root.Nonce, root.Profile.Deployment, root.Profile.Epoch,
                    ProviderRevision: root.Profile.Revision, Journal: "storage", writer.Writer, writer.Schema, Id: Guid.NewGuid().ToString(),
                    provider.Storage.Max(s => s.Event.Sequence) + 1, arm),
                    CauseRequest: provider.Ingress.Single(i => i.Event.Window == arm).RequestId, session.Issued!.Target.Identity,
                    PreviousRevision: session.Issued.Baseline.Revision,
                    WorkloadTransitionContract.Expected(root, session.Issued) with { Revision = "invented-echo" })];
            }
            if (provider.Fault == "commit-cause") commits = commits.Select(c => c with { CauseRequest = "unrelated-ingress" }).ToArray();
            if (provider.Fault == "commit-predecessor") commits = commits.Select(c => c with { PreviousRevision = "unrelated" }).ToArray();
            var facts = new WorkloadTransitionFence(Stamp(session), arm, Terminal: provider.Fault != "unterminated",
                Exclusive: true, NoReplay: provider.Fault != "replay", 0,
                provider.Ingress.Where(i => i.Event.Window == arm).ToArray(), commits);
            Fences.Add(facts); return ValueTask.FromResult(facts);
        }
    }

    public async ValueTask<WorkloadTransitionRecovery> RecoverAsync(WorkloadTransitionRoot root, CancellationToken token)
    {
        Session session;
        Task? pending;
        lock (provider.Gate)
        {
            WorkloadTransitionContract.Require(sessions.TryGetValue(root.Id, out var found) &&
                WorkloadTransitionContract.SameRoot(a: found.Root, b: root) && !found.Closed, "cleanup-incomplete");
            session = found!;
            if (provider.Owns(root)) { provider.SealCreation(); provider.SealDispatch(); }
            session.Abort.Cancel();
            pending = session.Pending ? session.Finished.Task : null;
        }
        if (pending is not null) await pending.WaitAsync(token);
        if (provider.Owns(root)) await provider.DrainAsync(token);
        WorkloadTransitionRecovery recovery;
        Action<WorkloadTransitionRoot>? callback;
        lock (provider.Gate)
        {
            recoveries++;
            var stamp = Stamp(session);
            recovery = BuildRecoveryLocked(session, stamp);
            bool owns = provider.Owns(root);
            if (WorkloadTransitionRecovery.Releasable(root, recovery) && (!owns || provider.BorrowedPreserved))
                grants[root.Id] = new(root, RecoverEvent: stamp.Event, CensusHash: recovery.Fingerprint(), stamp);
            else
                grants.Remove(root.Id);
            callback = OnRecovered;
        }
        callback?.Invoke(root);
        return recovery;
    }

    public ValueTask<WorkloadTransitionCleanup> ReleaseAsync(WorkloadTransitionRoot root,
        WorkloadTransitionRelease release, CancellationToken token) =>
        ValueTask.FromResult(TryRelease(root, release.RecoverEvent, release.CensusHash, token) ??
            throw new NativeCaseFailureException("cleanup-incomplete"));

    internal WorkloadTransitionCleanup? TryRelease(WorkloadTransitionRoot root, string recoverEvent,
        string censusHash, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (provider.Gate)
        {
            releaseRequests++;
            // Single-use grant consumed unconditionally before re-measurement or removal.
            if (!grants.Remove(root.Id, out var grant)) return null;
            if (!sessions.TryGetValue(root.Id, out var session) || session.Closed ||
                !WorkloadTransitionContract.SameRoot(a: session.Root, b: root) ||
                !WorkloadTransitionContract.SameRoot(a: grant.Root, b: root) ||
                grant.RecoverEvent != recoverEvent || grant.CensusHash != censusHash)
                return null;
            // Re-measure live state atomically under lock without ticking sequence (CWE-367 guard).
            WorkloadTransitionRecovery live = BuildRecoveryLocked(session, grant.Stamp);
            bool owns = provider.Owns(root);
            if (!WorkloadTransitionRecovery.Releasable(root, live) || (owns && !provider.BorrowedPreserved) ||
                live.Fingerprint() != grant.CensusHash)
                return null;
            if (owns) provider.Close();
            var remaining = owns ? provider.RemainingInventory : [];
            if (remaining.Length == 0)
            {
                session.Closed = true;
                releases++;
            }
            var facts = new WorkloadTransitionCleanup(Stamp(session), CreationFence: true, DispatchFence: true,
                live.CompleteInventory, live.PendingWork, Registrations: session.Closed ? 0 : 1,
                live.Enrolled, remaining, provider.Borrowed);
            Cleanups.Add(facts);
            return facts;
        }
    }

    private WorkloadTransitionRecovery BuildRecoveryLocked(Session session, WorkloadTransitionStamp stamp)
    {
        bool owns = provider.Owns(session.Root);
        bool completeInventory = provider.Fault != "cleanup-incomplete-inventory" &&
            provider.SecondaryFault != "recover-incomplete";
        bool originalTerminal = !owns || provider.Fault != "unterminated";
        bool noReplay = !owns || (provider.Fault != "replay" && provider.Originals <= 1);
        int originals = owns ? provider.Originals : 0;
        int commits = owns && session.Arm is { } a ? provider.Storage.Count(s => s.Event.Window == a.Stamp.Event) : 0;
        var enrolled = owns ? provider.Inventory.Where(r => provider.Fault != "cleanup-token-inventory" || r.Kind != "token").ToArray() : [];
        var remaining = owns ? provider.RemainingInventory : [];
        return new WorkloadTransitionRecovery(stamp, CreationFence: true, DispatchFence: true, completeInventory, originalTerminal, noReplay,
            originals, commits, PendingWork: 0, Registrations: session.Closed ? 0 : 1, enrolled, remaining, provider.Borrowed);
    }
}
