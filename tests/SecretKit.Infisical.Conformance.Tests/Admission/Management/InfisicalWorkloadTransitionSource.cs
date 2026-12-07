using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalWorkloadTransitionSource(InfisicalLifecycleObservers channel, string identity,
    WorkloadTransitionSourceKind kind = WorkloadTransitionSourceKind.NativeProvider) : IWorkloadTransitionSource
{
    public string Identity => identity;
    public WorkloadTransitionSourceKind Kind => kind;
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = [];
    private readonly HashSet<string> nonces = new(StringComparer.Ordinal);

    private sealed class Session(WorkloadTransitionRoot root)
    {
        internal WorkloadTransitionRoot Root { get; } = root;
        internal int Stage;
        internal bool Busy, Failed, Recovering, Closed;
        internal (string RecoverEvent, string CensusHash)? Fence;
    }

    public ValueTask<WorkloadTransitionReservation> ReserveAsync(WorkloadTransitionRoot root,
        SecretMaterial capability, CancellationToken token)
    {
        lock (gate)
        {
            WorkloadTransitionContract.Require(root.Source == Identity && root.Kind == Kind &&
                nonces.Add(root.Nonce) && sessions.TryAdd(root.Id, new(root)), "missing-input");
        }
        return Post<WorkloadTransitionReservation>(root, 0, "reserve", writer =>
            capability.Use(writer, static (value, w) => w.WriteString("capability", value)), token);
    }

    public ValueTask<WorkloadTransitionIssuance> OpenAsync(WorkloadTransitionRoot root, CancellationToken token) =>
        Post<WorkloadTransitionIssuance>(root, 1, "open", null, token);

    public ValueTask<WorkloadTransitionWindow> BeginAsync(WorkloadTransitionRoot root, string phase, CancellationToken token) =>
        Post<WorkloadTransitionWindow>(root, Phase(phase, 2, 6), "begin", w => w.WriteString("phase", phase), token);

    public ValueTask<WorkloadTransitionObservation> ObserveAsync(WorkloadTransitionRoot root, string phase, CancellationToken token) =>
        Post<WorkloadTransitionObservation>(root, Phase(phase, 3, 7), "observe", w => w.WriteString("phase", phase), token);

    public ValueTask<WorkloadTransitionArm> ArmAsync(WorkloadTransitionRoot root, CancellationToken token) =>
        Post<WorkloadTransitionArm>(root, 4, "arm", null, token);

    public ValueTask<WorkloadTransitionFence> SettleAsync(WorkloadTransitionRoot root, CancellationToken token) =>
        Post<WorkloadTransitionFence>(root, 5, "settle", null, token);

    public async ValueTask<WorkloadTransitionRecovery> RecoverAsync(WorkloadTransitionRoot root, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            WorkloadTransitionContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                WorkloadTransitionContract.SameRoot(candidate.Root, root) && !candidate.Closed &&
                !candidate.Recovering, "cleanup-incomplete");
            session = candidate!;
            session.Recovering = true;
            session.Fence = null;
        }
        var facts = await channel.PostAsync<WorkloadTransitionRecovery>("workload-transition/recover", w =>
        {
            w.WritePropertyName("root");
            JsonSerializer.Serialize(w, root, WorkloadTransitionContract.Options);
        }, token);
        if (WorkloadTransitionRecovery.Releasable(root, facts))
        {
            lock (gate)
            {
                if (!session.Closed && session.Recovering)
                    session.Fence = (facts.Stamp.Event, facts.Fingerprint());
            }
        }
        return facts;
    }

    public async ValueTask<WorkloadTransitionCleanup> ReleaseAsync(WorkloadTransitionRoot root,
        WorkloadTransitionRelease release, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            WorkloadTransitionContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                WorkloadTransitionContract.SameRoot(candidate.Root, root) && !candidate.Closed &&
                candidate.Recovering && candidate.Fence is { } fence &&
                fence.RecoverEvent == release.RecoverEvent && fence.CensusHash == release.CensusHash,
                "cleanup-incomplete");
            session = candidate!;
            session.Fence = null;
            session.Closed = true;
        }
        try
        {
            return await channel.PostAsync<WorkloadTransitionCleanup>("workload-transition/release", w =>
            {
                w.WritePropertyName("root");
                JsonSerializer.Serialize(w, root, WorkloadTransitionContract.Options);
                w.WriteString("recoverEvent", release.RecoverEvent);
                w.WriteString("censusHash", release.CensusHash);
            }, token);
        }
        finally
        {
            lock (gate) sessions.Remove(root.Id);
        }
    }

    private async ValueTask<T> Post<T>(WorkloadTransitionRoot root, int stage, string route,
        Action<Utf8JsonWriter>? fields, CancellationToken token) where T : notnull
    {
        Session session;
        lock (gate)
        {
            WorkloadTransitionContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                WorkloadTransitionContract.SameRoot(candidate.Root, root) && !candidate.Closed &&
                !candidate.Recovering && !candidate.Busy && !candidate.Failed && candidate.Stage == stage);
            session = candidate!;
            session.Busy = session.Failed = true;
            session.Stage++;
        }
        try
        {
            var result = await channel.PostAsync<T>("workload-transition/" + route, w =>
            {
                w.WritePropertyName("root");
                JsonSerializer.Serialize(w, root, WorkloadTransitionContract.Options);
                fields?.Invoke(w);
            }, token);
            lock (gate)
            {
                WorkloadTransitionContract.Require(!session.Closed && !session.Recovering);
                session.Failed = false;
            }
            return result;
        }
        finally { lock (gate) session.Busy = false; }
    }

    private static int Phase(string phase, int before, int after) => phase switch
    {
        "before" => before,
        "after" => after,
        _ => throw new SecretKit.TestFixtures.NativeCaseFailureException("observer-unavailable")
    };

    public override string ToString() => "[InfisicalWorkloadTransitionSource]";
}
