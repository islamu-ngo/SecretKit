using System.Diagnostics.CodeAnalysis;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using C = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.ManagementOperationNativeCapture;
using E = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.ManagementOperationEffects;
using R = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.ManagementOperationResourceCollector;
using S = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.ManagementOperationStatusCollector;

namespace SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;

internal sealed partial class ManagementOperationFixtureObserverService
{
    private bool statusDeniedVaultRecoverProfile, statusDeniedVaultRecoverCleanup;
    private VaultAdministrationEffects.Configuration? deniedVaultRecoverConfiguration;
    private StatusDeniedVaultRecoverWriterExclusion? deniedVaultRecoverExclusion;
    internal sealed class StatusDeniedVaultRecoverWriterExclusion(Guid namespaceEpoch, bool continuousWriterExclusion,
        bool noOlderInflightInvocations, bool noNameReuse, bool noPriorRecoverSinceDeletedBaseline, CancellationToken continuityToken)
    {
        internal Guid NamespaceEpoch { get; } = namespaceEpoch;
        internal bool ContinuousWriterExclusion { get; } = continuousWriterExclusion;
        internal bool NoOlderInflightInvocations { get; } = noOlderInflightInvocations;
        internal bool NoNameReuse { get; } = noNameReuse;
        internal bool NoPriorRecoverSinceDeletedBaseline { get; } = noPriorRecoverSinceDeletedBaseline;
        internal CancellationToken ContinuityToken { get; } = continuityToken;
        public override string ToString() => "[StatusDeniedVaultRecoverWriterExclusion]";
    }
    private sealed class DeniedVaultRecoverRun(StatusDeniedVaultRecoverWriterExclusion? exclusion)
    {
        internal readonly StatusDeniedVaultRecoverWriterExclusion? Exclusion = exclusion;
        internal readonly SemaphoreSlim Release = new(1, 1);
        internal CancellationToken[] Tokens = [];
        internal volatile bool Invalid;
        internal object? Pending;
        internal RoleFixtureJournal.Snapshot? Ready, Begun, Drained, Read;
        internal DeniedVaultRecoverRead? Baseline, Observed;
        internal C.StatusDeniedVaultRecoverStartProof? Start;
        internal C.StatusDeniedVaultRecoverDeniedProof? Denied;
        internal PendingStatusWitness? Status;
        internal bool Settled, PhysicalDrain;
    }
    private sealed record DeniedVaultRecoverRead(R ActiveReader, C.Binding Binding, R.Window ActiveWindow,
        Task<R.Measurement> ActiveTask, R.StatusDeniedVaultRecoverReadProof Active, R DeletedReader,
        C.Binding DeletedBinding, R.Window DeletedWindow, Task<R.Measurement> DeletedTask,
        R.StatusDeniedVaultRecoverReadProof Deleted, Task<VaultFixtureProvisioner.Result> ParentTask,
        Guid Subscription, DateTimeOffset ArmedAt, DateTimeOffset FinishedAt);
    private sealed record DeniedVaultRecoverFacts(RoleFixtureJournal.Snapshot Before, RoleFixtureJournal.Snapshot After,
        Guid Dispatch, int Edge, DeniedVaultRecoverRun Run, CancellationToken[] Tokens, Task[] Tasks,
        VaultFixtureProvisioner.Plan Parent, C.Binding Binding, C.Window? Window, VaultAdministration? Client,
        VaultScope? Scope, ManagementReceipt? Receipt, ManagementOperation? Handle, Task? StartTask, Task? CheckTask,
        DeniedVaultRecoverRead? Baseline, DeniedVaultRecoverRead? Observed, PendingStatusWitness? Status,
        C.StatusDeniedVaultRecoverStartProof? Start, C.StatusDeniedVaultRecoverDeniedProof? Denied);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Session, DeniedVaultRecoverRun> deniedVaultRecoverRuns =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, DeniedVaultRecoverFacts> deniedVaultRecoverFacts =
        new(ReferenceEqualityComparer.Instance);
    internal sealed class StatusDeniedVaultRecoverAdmission(ManagementOperationFixtureObserverService source)
    {
        internal Guid Dispatch => source.deniedVaultRecoverFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 1, false);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 1, true);
        internal RoleFixtureJournal.Snapshot Postimage => RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(source.deniedVaultRecoverFacts[this].After);
    }
    internal sealed class StatusDeniedVaultRecoverStartDrain(ManagementOperationFixtureObserverService source)
    {
        internal Guid Dispatch => source.deniedVaultRecoverFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 2, false);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 2, true);
        internal RoleFixtureJournal.Snapshot Postimage => RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(source.deniedVaultRecoverFacts[this].After);
    }
    internal sealed class StatusDeniedVaultRecoverReadAdmission(ManagementOperationFixtureObserverService source)
    {
        internal Guid Dispatch => source.deniedVaultRecoverFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 3, false);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 3, true);
        internal RoleFixtureJournal.Snapshot Postimage => RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(source.deniedVaultRecoverFacts[this].After);
    }
    internal sealed class StatusDeniedVaultRecoverObservation(ManagementOperationFixtureObserverService source)
    {
        internal Guid Dispatch => source.deniedVaultRecoverFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 4, false);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 4, true);
        internal RoleFixtureJournal.Snapshot Postimage => RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(source.deniedVaultRecoverFacts[this].After);
    }
    internal sealed class StatusDeniedVaultRecoverInvocationDrain(ManagementOperationFixtureObserverService source)
    {
        internal Guid Dispatch => source.deniedVaultRecoverFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 5, false);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) => source.ValidateDeniedVaultRecover(this, journal, state, 5, true);
        internal RoleFixtureJournal.Snapshot Postimage => RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(source.deniedVaultRecoverFacts[this].After);
    }
    private static bool DeniedVaultRecoverExclusionValid(StatusDeniedVaultRecoverWriterExclusion? exclusion) =>
        exclusion is
        {
            NamespaceEpoch: var epoch, ContinuousWriterExclusion: true, NoOlderInflightInvocations: true,
            NoNameReuse: true, NoPriorRecoverSinceDeletedBaseline: true
        } &&
        epoch != Guid.Empty && !exclusion.ContinuityToken.IsCancellationRequested;
    private bool ValidateDeniedVaultRecover(object candidate, RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state, int edge, bool post) =>
        ReferenceEquals(journal, provisioner.Journal) && deniedVaultRecoverFacts.TryGetValue(candidate, out var f) &&
        f.Edge == edge && f.Tasks.All(t => t.IsCompleted) &&
        (edge == 5 || !disposed && !state.Closing && !f.Run.Invalid &&
            ReferenceEquals(f.Run.Exclusion, deniedVaultRecoverExclusion) && DeniedVaultRecoverExclusionValid(f.Run.Exclusion) &&
            f.Tokens.All(t => !t.IsCancellationRequested)) &&
        (edge != 4 || f.Start is not null && f.Denied is not null && ReferenceEquals(f.Denied.Start, f.Start) &&
            ReferenceEquals(f.Start.StartTask, f.StartTask) && ReferenceEquals(f.Denied.CheckTask, f.CheckTask) &&
            f.Baseline is not null && f.Observed is not null && f.Status is not null &&
            ReferenceEquals(f.Status.Target, f.Start.Target)) &&
        RoleFixtureJournal.SameStatusDeniedVaultRecoverSnapshot(post ? f.After : f.Before, state);
    private bool DeniedVaultRecoverLive(Session session)
    {
        if (!deniedVaultRecoverRuns.TryGetValue(session, out var run)) return false;
        if (disposed || session.Closed || lifetime.IsCancellationRequested || run.Invalid ||
            !ReferenceEquals(run.Exclusion, deniedVaultRecoverExclusion) || !DeniedVaultRecoverExclusionValid(run.Exclusion) ||
            run.Tokens.Any(t => t.IsCancellationRequested)) { run.Invalid = true; return false; }
        return true;
    }
    private void TrackDeniedVaultRecover(Session session, params CancellationToken[] tokens)
    {
        var run = deniedVaultRecoverRuns[session];
        run.Tokens = [.. run.Tokens, .. tokens];
        Require(DeniedVaultRecoverLive(session));
    }
    internal static ManagementOperationFixtureObserverService ForStatusDeniedVaultRecover(Uri origin, string owner,
        string observerIdentity, SecretMaterial capability, VaultFixtureProvisioner.HostScope scope, VaultFixtureProvisioner provisioner,
        S.Authority statusReader, R.Authority resourceReader, HttpPipelineTransport selectedBackend, S.Limits statusLimits,
        R.Limits resourceLimits, Limits limits, TimeProvider time, StatusDeniedVaultRecoverWriterExclusion writerExclusion)
    {
        Require(DeniedVaultRecoverExclusionValid(writerExclusion));
        var configuration = provisioner.StatusDeniedVaultRecoverConfiguration(scope, statusReader, resourceReader, selectedBackend);
        return new(origin, owner, observerIdentity, capability, scope, provisioner, statusReader, resourceReader,
            selectedBackend, statusLimits, resourceLimits, limits, time)
        { statusDeniedVaultRecoverProfile = true, deniedVaultRecoverConfiguration = configuration, deniedVaultRecoverExclusion = writerExclusion };
    }
    internal static ManagementOperationFixtureObserverService ForStatusDeniedVaultRecoverCleanup(Uri origin, string owner,
        string observerIdentity, SecretMaterial capability, VaultFixtureProvisioner.HostScope scope, VaultFixtureProvisioner provisioner,
        Limits limits, TimeProvider? time = null)
    {
        provisioner.RequireStatusDeniedVaultRecoverCleanup(scope);
        return new(origin, owner, observerIdentity, capability, scope, provisioner, limits, time)
        { statusDeniedVaultRecoverProfile = true, statusDeniedVaultRecoverCleanup = true };
    }

    private void IssueDeniedVaultRecover(Session session, object candidate, int edge, RoleFixtureJournal.Snapshot preimage)
    {
        var run = deniedVaultRecoverRuns[session];
        Require(run.Pending is null && (edge == 5 || DeniedVaultRecoverLive(session)));
        var pre = RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(preimage);
        Task[] tasks = [.. new Task?[] { run.Baseline?.ActiveTask, run.Baseline?.DeletedTask, run.Baseline?.ParentTask,
            session.StartTask, run.Status?.Task, run.Observed?.ActiveTask, run.Observed?.DeletedTask, run.Observed?.ParentTask,
            session.StatusTask }.OfType<Task>()];
        Require(tasks.All(t => t.IsCompleted));
        Require(deniedVaultRecoverFacts.TryAdd(candidate, new(pre,
            RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(RoleFixtureJournal.StatusDeniedVaultRecoverSelectedImage(pre, session.Dispatch, edge, run.Baseline?.Deleted.ResponseSha256)),
            session.Dispatch, edge, run, run.Tokens.ToArray(), tasks, session.Plan!, session.Binding!, session.Capture,
            session.Client, session.ActualVaultScope, session.Receipt, session.Handle, session.StartTask, session.StatusTask,
            run.Baseline, run.Observed, run.Status, run.Start, run.Denied)));
        run.Pending = candidate;
    }
    private RoleFixtureJournal.Snapshot PersistDeniedVaultRecover(Session session)
    {
        var run = deniedVaultRecoverRuns[session];
        var candidate = run.Pending ?? throw Failure();
        Require(deniedVaultRecoverFacts.TryGetValue(candidate, out var f));
        try
        {
            // Revalidate reference membership outside Jlock. The transaction
            // below sees only the frozen fact, never a nested C/R callback.
            if (f.Edge != 5)
            {
                Require(DeniedVaultRecoverLive(session) && f.Baseline is not null && OwnsDeniedVaultRecoverReads(f.Baseline));
                if (f.Edge >= 2)
                    Require(OwnsDeniedVaultRecoverStart(session, out var start) && ReferenceEquals(start, f.Start));
                if (f.Edge >= 3)
                    Require(f.Observed is not null && OwnsDeniedVaultRecoverReads(f.Observed) &&
                        f.Status is not null && f.Status.Task.IsCompletedSuccessfully && f.Status.Transport.Valid);
                if (f.Edge == 4)
                    Require(capture.TryGetStatusDeniedVaultRecoverDenied(f.Window!, f.Binding, f.Client!, f.Scope!,
                        f.Receipt!, f.StartTask!, f.Handle!, f.CheckTask!, out var denied) && ReferenceEquals(denied, f.Denied));
            }
            var journal = provisioner.Journal;
            var image = candidate switch
            {
                StatusDeniedVaultRecoverAdmission admission => journal.BeginStatusDeniedVaultRecoverInvocation(owner, session.Selector, session.Plan!.LeaseId, admission),
                StatusDeniedVaultRecoverStartDrain drain => journal.EndStatusDeniedVaultRecoverStart(owner, session.Selector, session.Plan!.LeaseId, session.Dispatch, drain),
                StatusDeniedVaultRecoverReadAdmission admission => journal.AdmitStatusDeniedVaultRecoverRead(owner, session.Selector, session.Plan!.LeaseId, session.Dispatch, admission),
                StatusDeniedVaultRecoverObservation observation => journal.CompleteStatusDeniedVaultRecoverRead(owner, session.Selector, session.Plan!.LeaseId, session.Dispatch, observation),
                StatusDeniedVaultRecoverInvocationDrain drain => journal.EndStatusDeniedVaultRecoverInvocation(owner, session.Selector, session.Plan!.LeaseId, session.Dispatch, drain),
                _ => throw Failure()
            };
            Require(RoleFixtureJournal.SameStatusDeniedVaultRecoverSnapshot(f.After, image));
            if (f.Edge == 1) run.Begun = RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(image);
            if (f.Edge == 2) run.Drained = RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(image);
            if (f.Edge == 3) run.Read = RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(image);
            if (f.Edge == 4) run.Settled = true;
            run.Pending = null;
            return image;
        }
        catch (IOException) { throw; }
        catch { run.Invalid = true; run.Pending = null; throw; }
    }
    internal RoleFixtureJournal.Snapshot RetryStatusDeniedVaultRecoverPersistence(FixtureSelector selector, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Session session;
        DeniedVaultRecoverRun run;
        lock (gate)
        {
            ValidateSelector(selector);
            Require(statusDeniedVaultRecoverProfile && !disposed);
            Require(sessions.TryGetValue(selector.Nonce, out session!));
            Require(session.Selector == selector && session.Active == 0 && !session.Releasing);
            run = deniedVaultRecoverRuns[session];
            Require(run.Release.Wait(0));
            session.Active++; active++;
        }
        try
        {
            session.Plan ??= provisioner.OpenCleanupPlan(owner, selector);
            if (provisioner.HasStatusDeniedVaultRecoverPersistence(session.Plan))
                return provisioner.RetryStatusDeniedVaultRecoverPersistence(session.Plan);
            if (!session.Closed && run.Pending is not StatusDeniedVaultRecoverInvocationDrain)
                TrackDeniedVaultRecover(session, token);
            Require(!session.Closed || run.Pending is StatusDeniedVaultRecoverInvocationDrain);
            return PersistDeniedVaultRecover(session);
        }
        finally { Leave(session); run.Release.Release(); }
    }
    private void RequireDeniedVaultRecoverImage(Session session, RoleFixtureJournal.Snapshot image)
    {
        Require(DeniedVaultRecoverLive(session) && provisioner.MatchesOwnedPlan(session.Plan!, image) &&
            RoleFixtureJournal.SameStatusDeniedVaultRecoverSnapshot(image, provisioner.Journal.Read(owner, session.Selector)));
    }
    private bool OwnsDeniedVaultRecoverStart(Session session, [NotNullWhen(true)] out C.StatusDeniedVaultRecoverStartProof? proof)
    {
        proof = null;
        return DeniedVaultRecoverLive(session) && session.Capture is not null && session.Binding is not null &&
            session.Client is not null && session.ActualVaultScope is not null && session.Receipt is not null &&
            session.StartTask is { IsCompletedSuccessfully: true } && session.Handle is not null &&
            capture.TryGetStatusDeniedVaultRecoverStart(session.Capture, session.Binding, session.Client, session.ActualVaultScope,
                session.Receipt, session.StartTask, session.Handle, out proof);
    }
    private static bool OwnsDeniedVaultRecoverReads(DeniedVaultRecoverRead read) =>
        read.ActiveReader.OwnsStatusDeniedVaultRecoverRead(read.Active, read.ActiveWindow, read.Binding, read.Active.Phase, read.ActiveTask) &&
        read.DeletedReader.OwnsStatusDeniedVaultRecoverRead(read.Deleted, read.DeletedWindow, read.DeletedBinding, read.Deleted.Phase, read.DeletedTask) &&
        read.ParentTask.IsCompletedSuccessfully;

    private async Task<HttpResponseMessage> PrepareDeniedVaultRecover(E.Prepare input, CancellationToken token, CancellationToken caller)
    {
        ValidateSelector(input.Selection);
        var expected = deniedVaultRecoverConfiguration;
        Require(expected is not null);
        Require(!statusDeniedVaultRecoverCleanup && input.Operation == ManagementMutation.RecoverVault &&
            input.SubscriptionId == scope.SubscriptionId && input.ResourceGroup == scope.ResourceGroup &&
            input.Location == scope.Location && input.TenantId == scope.TenantId && Text(input.WebhookUrl, 2048) &&
            VaultAdministrationEffects.SameConfiguration(expected,
                new(input.Location, input.TenantId, input.Sku, true, false, input.RetentionDays, true, [])));
        Session session;
        lock (gate)
        {
            Require(!disposed && sessions.Count < 32 && !sessions.ContainsKey(input.Selection.Nonce));
            session = new(input.Selection with { }) { Active = 1, Preparation = input with { Selection = input.Selection with { } } };
            sessions.Add(session.Selector.Nonce, session);
            Require(deniedVaultRecoverRuns.TryAdd(session, new(deniedVaultRecoverExclusion)));
        }
        try
        {
            TrackDeniedVaultRecover(session, token, caller);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, session.Stop.Token, deniedVaultRecoverExclusion!.ContinuityToken);
            TrackDeniedVaultRecover(session, linked.Token);
            session.Plan = provisioner.PlanFixture(owner, session.Selector, VaultFixtureProvisioner.Preparation.Deleted,
                [], seedCanary: false, originalCallerToken: caller, preparationToken: linked.Token);
            provisioner.BindStatusDeniedVaultRecoverLifetime(session.Plan, () => Require(DeniedVaultRecoverLive(session)));
            var task = provisioner.ProvisionAsync(session.Plan, cancellationToken: linked.Token, originalCallerToken: caller).AsTask();
            var prepared = await task.ConfigureAwait(false);
            Require(prepared.State == VaultFixtureProvisioner.State.Ready && prepared.VaultPresent == false &&
                prepared.DeletedVaultPresent == true && prepared.Configuration is null && prepared.DeletedVault is not null &&
                provisioner.OwnsStatusDeniedVaultRecoverPreparation(session.Plan));
            var image = provisioner.Journal.Read(owner, session.Selector);
            Require(DeniedVaultRecoverLive(session) && image.Idle && !image.Closing && RoleFixtureJournal.StatusDeniedVaultRecoverRoot(image));
            deniedVaultRecoverRuns[session].Ready = RoleFixtureJournal.CopyStatusDeniedVaultRecoverSnapshot(image);
            session.Lease = new(new(session.Selector.Nonce, image.LeaseId, observerIdentity, S.ArmOrigin, "2026-02-01",
                time.GetUtcNow(), image.Resources.Select(r => r.Id).ToArray()), session.Plan.VaultName,
                null, null, null, ManagementMutation.RecoverVault, NativeProvisioningState.Succeeded);
            return Reply(session.Lease);
        }
        finally { LeaveSession(session); }
    }
    private HttpResponseMessage ArmDeniedVaultRecover(ObserveLease input, CancellationToken token, CancellationToken caller)
    {
        Session session;
        lock (gate)
        {
            session = Find(input.Nonce, input.LeaseId);
            Require(DeniedVaultRecoverLive(session) && session.Active == 0 && !session.ArmClaimed &&
                input.Phase == "subscribe-before-trigger" && input.SubscriptionId is null);
            session.ArmClaimed = true; session.Active++;
        }
        try
        {
            TrackDeniedVaultRecover(session, token, caller);
            RequireDeniedVaultRecoverImage(session, deniedVaultRecoverRuns[session].Ready!);
            var binding = new C.Binding(session.Selector, session.Plan!.LeaseId, provisioner.Scope(session.Plan),
                ManagementMutation.RecoverVault, scope.Location, "2026-02-01");
            var counterpart = new C.Binding(session.Selector, session.Plan.LeaseId,
                new DeletedVaultScope(new(scope.SubscriptionId), scope.Location, session.Plan.VaultName),
                ManagementMutation.RecoverVault, scope.Location, "2026-02-01");
            session.Binding = binding; session.CounterpartBinding = counterpart;
            session.Before = before.ArmStatusDeniedVaultRecover(binding, deniedVaultRecoverConfiguration!, R.StatusDeniedVaultRecoverReadPhase.BaselineActiveAbsent);
            session.CounterpartBefore = statusCounterpartBeforeCollector!.ArmStatusDeniedVaultRecover(counterpart,
                deniedVaultRecoverConfiguration!, R.StatusDeniedVaultRecoverReadPhase.BaselineDeleted);
            session.Subscription = Guid.NewGuid(); session.ArmedAt = time.GetUtcNow(); session.Armed = true;
            return Reply(new ObservationSubscription(session.Plan.LeaseId, session.Selector.Nonce, session.Subscription, session.ArmedAt));
        }
        finally { LeaveSession(session); }
    }
    private async Task<HttpResponseMessage> ObserveDeniedVaultRecover(ObserveLease input, CancellationToken token, CancellationToken caller)
    {
        bool baseline = input.Phase == "baseline-before-dispatch";
        Session session;
        DeniedVaultRecoverRun run;
        lock (gate)
        {
            session = Find(input.Nonce, input.LeaseId); run = deniedVaultRecoverRuns[session];
            bool valid = DeniedVaultRecoverLive(session) && session.Active == 0 && run.Pending is null && session.Armed &&
                input.SubscriptionId == session.Subscription && (baseline ? !session.BaselineClaimed && !session.StartClaimed :
                    input.Phase == "selected-state" && session.StartFinished && session.StartSucceeded && run.Drained is not null && !session.AfterClaimed);
            if (!valid) run.Invalid = true;
            Require(valid);
            if (baseline) session.BaselineClaimed = true; else session.AfterClaimed = true;
            session.Active++;
        }
        try
        {
            TrackDeniedVaultRecover(session, token, caller);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource([.. run.Tokens, session.Stop.Token, run.Exclusion!.ContinuityToken]);
            TrackDeniedVaultRecover(session, linked.Token);
            var image = baseline ? run.Ready! : run.Drained!;
            RequireDeniedVaultRecoverImage(session, image);
            var expected = deniedVaultRecoverConfiguration!;
            DateTimeOffset earliest = session.ArmedAt;
            if (!baseline)
            {
                Require(run.Baseline is not null && OwnsDeniedVaultRecoverReads(run.Baseline));
                Require(OwnsDeniedVaultRecoverStart(session, out var start) && ReferenceEquals(run.Start, start) &&
                    capture.OwnsStatusTarget(start.Target, session.Binding!));
                var authority = unknownStatusReader!;
                using var transport = new PendingStatusTransport(authority.Transport, start!.Target.TargetUri,
                    unknownStatusLimits!.MaximumResponseBytes, expectedState: "Succeeded", resourceState: false);
                var collector = new S(capture, authority with { Transport = transport }, unknownStatusLimits, time);
                var window = collector.Arm(start.Target, session.Binding!);
                var task = collector.CollectAsync(window, session.Binding!, linked.Token).AsTask();
                var status = await task.ConfigureAwait(false);
                transport.Dispose();
                Require(task.IsCompletedSuccessfully && transport.Valid && ReferenceEquals(status.Binding, session.Binding) &&
                    status.WindowId == window.Id && status.ArmedAt == window.ArmedAt && status.StartedAt >= session.StartedAt &&
                    status.FinishedAt >= status.StartedAt && status.ResponseComplete && status.Terminal && status.HttpStatus == 200 &&
                    status.Status == ObservedCall.Accepted && status.OperationState == NativeProvisioningState.Succeeded &&
                    status.StartDispatch == start.StartDispatch && status.StartResponseSha256 == start.ResponseSha256 &&
                    status.TargetSha256 == start.Target.TargetSha256 && Text(status.NativeRequestId, 256));
                run.Status = new(collector, window, task, start.Target, session.Binding!, transport, linked.Token);
                earliest = status.FinishedAt;
            }
            var reader = baseline ? before : after;
            var deletedReader = baseline ? statusCounterpartBeforeCollector! : statusCounterpartAfterCollector!;
            var activeWindow = baseline ? session.Before! : session.After!;
            var deletedWindow = baseline ? session.CounterpartBefore! : session.CounterpartAfter!;
            var activePhase = baseline ? R.StatusDeniedVaultRecoverReadPhase.BaselineActiveAbsent : R.StatusDeniedVaultRecoverReadPhase.SelectedActive;
            var deletedPhase = baseline ? R.StatusDeniedVaultRecoverReadPhase.BaselineDeleted : R.StatusDeniedVaultRecoverReadPhase.SelectedDeletedAbsent;
            var activeTask = reader.CollectAsync(activeWindow, session.Binding!, linked.Token, caller).AsTask();
            using var activeResult = await activeTask.ConfigureAwait(false);
            Require(reader.TryGetStatusDeniedVaultRecoverRead(activeWindow, session.Binding!, activePhase, activeTask, out var activeProof) &&
                activeProof.HttpStatus == (baseline ? 404 : 200) && activeProof.StartedAt >= earliest &&
                activeProof.FinishedAt >= activeProof.StartedAt &&
                (baseline ? activeProof.NativeTask.IsFaulted && activeResult.ResourceStatus == ObservedCall.Rejected(SecretErrorCategory.Absent) :
                    activeResult.PersistedStateEligible && activeResult.ResourceStatus == ObservedCall.Accepted &&
                    activeResult.NativeState == "Succeeded" && activeResult.ResourceId == session.Plan!.VaultId) &&
                VaultAdministrationEffects.SameConfiguration(activeProof.ExpectedConfiguration, expected));
            var deletedTask = deletedReader.CollectAsync(deletedWindow, session.CounterpartBinding!, linked.Token, caller).AsTask();
            using var deletedResult = await deletedTask.ConfigureAwait(false);
            Require(deletedReader.TryGetStatusDeniedVaultRecoverRead(deletedWindow, session.CounterpartBinding!, deletedPhase, deletedTask, out var deletedProof) &&
                deletedProof.HttpStatus == (baseline ? 200 : 404) && deletedProof.StartedAt >= activeProof.FinishedAt &&
                deletedProof.FinishedAt >= deletedProof.StartedAt &&
                (baseline ? deletedProof.NativeTask.IsCompletedSuccessfully && deletedResult.ResourceStatus == ObservedCall.Accepted &&
                    deletedProof.DeletedVault is { } tombstone && tombstone.OriginalResourceId == session.Plan!.VaultId :
                    deletedProof.NativeTask.IsFaulted && deletedResult.ResourceStatus == ObservedCall.Rejected(SecretErrorCategory.Absent)));
            var parentTask = provisioner.ObserveAsync(owner, session.Selector, linked.Token).AsTask();
            var parent = await parentTask.ConfigureAwait(false);
            Require(parent.State == (baseline ? VaultFixtureProvisioner.State.Ready : VaultFixtureProvisioner.State.Pending) &&
                parent.VaultPresent == !baseline && parent.DeletedVaultPresent == baseline &&
                (baseline ? parent.Configuration is null && parent.DeletedVault is { } parentDeleted &&
                    deletedProof.DeletedVault is { } observedDeleted && parentDeleted.DeletedOn == observedDeleted.DeletedOn &&
                    parentDeleted.ScheduledPurgeOn == observedDeleted.ScheduledPurgeOn &&
                    parentDeleted.PurgeProtected == observedDeleted.PurgeProtected &&
                    provisioner.OwnsStatusDeniedVaultRecoverDeletedBaseline(session.Plan!, deletedProof.ResponseSha256) :
                    parent.DeletedVault is null && parent.Configuration is not null &&
                    VaultAdministrationEffects.SameConfiguration(parent.Configuration, expected)) &&
                RoleFixtureJournal.SameStatusDeniedVaultRecoverSnapshot(image, parent.Journal));
            RequireDeniedVaultRecoverImage(session, image);
            var finished = time.GetUtcNow();
            Require(finished >= deletedProof.FinishedAt);
            var observation = new DeniedVaultRecoverRead(reader, session.Binding!, activeWindow, activeTask, activeProof, deletedReader,
                session.CounterpartBinding!, deletedWindow, deletedTask, deletedProof, parentTask, session.Subscription, session.ArmedAt, finished);
            if (baseline) { run.Baseline = observation; session.BaselineAt = finished; session.BaselineReady = true; }
            else { run.Observed = observation; session.IndependentAt = finished; session.IndependentReady = true; }
            return Reply(Project(session, finished, baseline ? NativeProvisioningState.Unknown : NativeProvisioningState.Succeeded,
                baseline ? ObservedCall.Rejected(SecretErrorCategory.Absent) : ObservedCall.Accepted, baseline ? null : expected));
        }
        finally { LeaveSession(session); }
    }

    private async ValueTask<SecretOutcome<ManagementOperation>> StartDeniedVaultRecover(FixtureSelector selector, VaultAdministration client,
        ManagementScope originalScope, ManagementMutation operation, E.Input input, ManagementReceipt receipt, CancellationToken caller)
    {
        ArgumentNullException.ThrowIfNull(client); ArgumentNullException.ThrowIfNull(receipt);
        Session session;
        DeniedVaultRecoverRun run;
        lock (gate)
        {
            session = OpenSelector(selector); run = deniedVaultRecoverRuns[session];
            bool valid = !statusDeniedVaultRecoverCleanup && DeniedVaultRecoverLive(session) && session.Active == 0 &&
                !session.StartClaimed && run.Pending is null && session.Armed && session.BaselineReady && run.Baseline is not null &&
                InputMatches(session, input) && operation == ManagementMutation.RecoverVault && originalScope is VaultScope vault &&
                vault.ExportResourceId() == session.Plan!.VaultId && !caller.IsCancellationRequested;
            session.StartClaimed = true;
            if (!valid) run.Invalid = true;
            Require(valid);
            session.Active++; active++;
        }
        try
        {
            TrackDeniedVaultRecover(session, caller);
            RequireDeniedVaultRecoverImage(session, run.Ready!);
            Require(provisioner.OwnsStatusDeniedVaultRecoverPreparation(session.Plan!) && OwnsDeniedVaultRecoverReads(run.Baseline!) &&
                provisioner.OwnsStatusDeniedVaultRecoverDeletedBaseline(session.Plan!, run.Baseline!.Deleted.ResponseSha256));
            session.Dispatch = Guid.NewGuid();
            session.Binding = new(session.Selector, session.Plan!.LeaseId, originalScope, operation, scope.Location, "2026-02-01");
            session.Client = client; session.ActualVaultScope = (VaultScope)originalScope; session.Receipt = receipt;
            IssueDeniedVaultRecover(session, new StatusDeniedVaultRecoverAdmission(this), 1, run.Ready!);
            PersistDeniedVaultRecover(session);
            provisioner.RetainStatusDeniedVaultRecoverDispatch(session.Plan, session.Dispatch);
            session.StartedAt = time.GetUtcNow();
            Require(session.StartedAt >= session.BaselineAt);
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                [.. run.Tokens, caller, lifetime.Token, session.Stop.Token, deadline.Token, run.Exclusion!.ContinuityToken]);
            TrackDeniedVaultRecover(session, linked.Token);
            session.Capture = capture.ArmStatusDeniedVaultRecover(session.Binding);
            var expected = deniedVaultRecoverConfiguration!;
            session.After = after.ArmStatusDeniedVaultRecover(session.Binding, expected, R.StatusDeniedVaultRecoverReadPhase.SelectedActive);
            session.CounterpartAfter = statusCounterpartAfterCollector!.ArmStatusDeniedVaultRecover(session.CounterpartBinding!,
                expected, R.StatusDeniedVaultRecoverReadPhase.SelectedDeletedAbsent);
            var result = await capture.StartStatusDeniedVaultRecoverAsync(session.Capture, session.Selector, client, originalScope, input,
                receipt, linked.Token, task => session.StartTask = task,
                () => RequireDeniedVaultRecoverImage(session, run.Begun!)).ConfigureAwait(false);
            session.Handle = result.IsSuccess ? result.Value : null;
            Require(result.IsSuccess);
            Require(OwnsDeniedVaultRecoverStart(session, out var proof));
            run.Start = proof; session.StartSucceeded = true;
            IssueDeniedVaultRecover(session, new StatusDeniedVaultRecoverStartDrain(this), 2, run.Begun!);
            PersistDeniedVaultRecover(session);
            return result;
        }
        finally
        {
            session.StartFinished = true;
            try
            {
                if (run.Pending is null && (run.Invalid || run.Drained is null))
                {
                    run.Invalid = true;
                    if (session.Capture is not null) await capture.SealAsync(session.Capture).ConfigureAwait(false);
                    run.PhysicalDrain = true;
                }
                DrainDeniedVaultRecover(session);
            }
            finally { Leave(session); }
        }
    }
    private async ValueTask<ProvisioningCheck> CheckDeniedVaultRecover(FixtureSelector selector, ManagementOperation handle, CancellationToken caller)
    {
        Session session;
        DeniedVaultRecoverRun run;
        lock (gate)
        {
            session = OpenSelector(selector); run = deniedVaultRecoverRuns[session];
            Require(ReferenceEquals(handle, session.Handle));
            bool valid = !statusDeniedVaultRecoverCleanup && DeniedVaultRecoverLive(session) && session.Active == 0 &&
                !session.StatusClaimed && run.Pending is null && session.StartFinished && session.StartSucceeded &&
                session.IndependentReady && run.Observed is not null && run.Status is not null && !caller.IsCancellationRequested;
            session.StatusClaimed = true;
            if (!valid) run.Invalid = true;
            Require(valid);
            session.Active++; active++;
        }
        try
        {
            TrackDeniedVaultRecover(session, caller);
            RequireDeniedVaultRecoverImage(session, run.Drained!);
            Require(OwnsDeniedVaultRecoverStart(session, out var start) && ReferenceEquals(start, run.Start) &&
                OwnsDeniedVaultRecoverReads(run.Baseline!) && OwnsDeniedVaultRecoverReads(run.Observed!) &&
                run.Baseline!.Subscription == session.Subscription && run.Observed!.Subscription == session.Subscription &&
                run.Baseline.ArmedAt == session.ArmedAt && run.Observed.ArmedAt == session.ArmedAt &&
                run.Status!.Task.IsCompletedSuccessfully && run.Status.Transport.Valid && ReferenceEquals(run.Status.Target, start!.Target));
            IssueDeniedVaultRecover(session, new StatusDeniedVaultRecoverReadAdmission(this), 3, run.Drained!);
            PersistDeniedVaultRecover(session);
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                [.. run.Tokens, caller, lifetime.Token, session.Stop.Token, deadline.Token, run.Exclusion!.ContinuityToken]);
            TrackDeniedVaultRecover(session, linked.Token);
            var result = await capture.CheckStatusDeniedVaultRecoverAsync(session.Capture!, session.Selector, handle, linked.Token,
                task => session.StatusTask = task, originalCallerToken: caller).ConfigureAwait(false);
            Require(result is { Error.Category: SecretErrorCategory.Denied } && handle.State == NativeProvisioningState.Pending && session.Receipt!.Evidence == DispatchEvidence.Pending);
            Require(capture.TryGetStatusDeniedVaultRecoverDenied(session.Capture!, session.Binding!, session.Client!, session.ActualVaultScope!,
                session.Receipt, session.StartTask!, handle, session.StatusTask!, out var proof) && ReferenceEquals(proof.Start, run.Start));
            RequireDeniedVaultRecoverImage(session, run.Read!);
            run.Denied = proof; run.PhysicalDrain = true;
            IssueDeniedVaultRecover(session, new StatusDeniedVaultRecoverObservation(this), 4, run.Read!);
            PersistDeniedVaultRecover(session);
            session.StatusSucceeded = true;
            return result;
        }
        finally
        {
            try
            {
                if (!run.Settled && run.Pending is null)
                {
                    run.Invalid = true;
                    if (session.Capture is not null) await capture.SealAsync(session.Capture).ConfigureAwait(false);
                    run.PhysicalDrain = true;
                }
                DrainDeniedVaultRecover(session);
            }
            finally { Leave(session); }
        }
    }
    private void DrainDeniedVaultRecover(Session session)
    {
        var run = deniedVaultRecoverRuns[session];
        if (run.Pending is StatusDeniedVaultRecoverInvocationDrain) { PersistDeniedVaultRecover(session); return; }
        // A pending image never disappears merely because Close or disposal ran.
        if (run.Pending is not null || run.Settled || session.Dispatch == Guid.Empty ||
            run.Read is null && run.Drained is not null && !run.Invalid ||
            session.StartTask is { IsCompleted: false } || session.StatusTask is { IsCompleted: false } ||
            session.Capture is not null && !run.PhysicalDrain) return;
        var image = provisioner.Journal.Read(owner, session.Selector);
        if (image.RecoverVault?.InvocationDispatch != session.Dispatch ||
            image.Resources[0] is not { InvocationTerminated: false }) return;
        run.Invalid = true;
        IssueDeniedVaultRecover(session, new StatusDeniedVaultRecoverInvocationDrain(this), 5, image);
        PersistDeniedVaultRecover(session);
    }

    private async Task<HttpResponseMessage> ReleaseDeniedVaultRecover(FixtureSelector selector, CancellationToken token, CancellationToken caller)
    {
        ValidateReleaseSelector(selector);
        Session session;
        DeniedVaultRecoverRun run;
        lock (gate)
        {
            if (!sessions.TryGetValue(selector.Nonce, out session!))
            {
                Require(!disposed && sessions.Count < 32);
                session = new(selector with { }); sessions.Add(selector.Nonce, session);
                Require(deniedVaultRecoverRuns.TryAdd(session, new(null)));
            }
            Require(session.Selector == selector);
            run = deniedVaultRecoverRuns[session];
        }
        await run.Release.WaitAsync(token).ConfigureAwait(false);
        try
        {
            token.ThrowIfCancellationRequested(); caller.ThrowIfCancellationRequested();
            lock (gate)
            {
                Require(!session.Releasing);
                session.Releasing = true;
                if (!session.Closed && session.Active == 0 && run.Pending is not null)
                {
                    if (run.Pending is not StatusDeniedVaultRecoverInvocationDrain)
                        TrackDeniedVaultRecover(session, token, caller);
                    PersistDeniedVaultRecover(session);
                }
                if (session.Active == 0 && session.Plan is not null && provisioner.HasStatusDeniedVaultRecoverPersistence(session.Plan))
                    provisioner.RetryStatusDeniedVaultRecoverPersistence(session.Plan);
                provisioner.CloseSelectedRoot(owner, selector);
                session.Closed = true; run.Invalid = true;
                if (session.Active == 0) session.PrivateDrained.TrySetResult();
            }
            if (session.Capture is not null) capture.RevokeStatusDeniedVaultRecoverSelected(session.Capture);
            session.Stop.Cancel();
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, caller, deadline.Token);
            var image = provisioner.Journal.Read(owner, selector);
            try
            {
                await session.PrivateDrained.Task.WaitAsync(linked.Token).ConfigureAwait(false);
                if (session.Capture is not null) await capture.SealAsync(session.Capture).WaitAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && !caller.IsCancellationRequested)
            { return Reply(ReleaseMeasurement(session, image)); }
            run.PhysicalDrain = true;
            DrainDeniedVaultRecover(session);
            image = provisioner.Journal.Read(owner, selector);
            if (image.Released || image.Resources.Length == 0 || !image.Idle) return Reply(ReleaseMeasurement(session, image));
            session.Plan ??= provisioner.OpenCleanupPlan(owner, selector);
            var result = await provisioner.ReleaseAsync(owner, selector, purge: true, cancellationToken: linked.Token,
                originalCallerToken: caller).ConfigureAwait(false);
            return Reply(ReleaseMeasurement(session, result.Journal, result.State == VaultFixtureProvisioner.State.Released ? 0 : 1));
        }
        finally { lock (gate) session.Releasing = false; run.Release.Release(); }
    }

    private ValueTask DisposeDeniedVaultRecoverAsync()
    {
        TaskCompletionSource completion;
        Session[] owned;
        bool valid = true;
        lock (gate)
        {
            if (disposal is not null) return new(disposal.Task);
            completion = disposal = new(TaskCreationOptions.RunContinuationsAsynchronously);
            owned = sessions.Values.ToArray();
            foreach (var session in owned)
            {
                try
                {
                    if (!session.Closed && session.Active == 0 && deniedVaultRecoverRuns[session].Pending is not null)
                        PersistDeniedVaultRecover(session);
                    if (session.Active == 0 && session.Plan is not null && provisioner.HasStatusDeniedVaultRecoverPersistence(session.Plan))
                        provisioner.RetryStatusDeniedVaultRecoverPersistence(session.Plan);
                    provisioner.CloseSelectedRoot(owner, session.Selector);
                }
                catch (Exception) { valid = false; }
                session.Closed = true;
                deniedVaultRecoverRuns[session].Invalid = true;
                if (session.Active == 0) session.PrivateDrained.TrySetResult();
            }
            disposed = true;
            if (active == 0) drained.TrySetResult();
        }
        _ = Drain();
        return new(completion.Task);
        async Task Drain()
        {
            foreach (var session in owned)
            {
                try { if (session.Capture is not null) capture.RevokeStatusDeniedVaultRecoverSelected(session.Capture); }
                catch (Exception) { valid = false; }
                try { session.Stop.Cancel(); } catch (Exception) { valid = false; }
            }
            try { lifetime.Cancel(); } catch (Exception) { valid = false; }
            try
            {
                await drained.Task.ConfigureAwait(false);
                foreach (var session in owned)
                {
                    try
                    {
                        if (session.Capture is not null) await capture.SealAsync(session.Capture).ConfigureAwait(false);
                        deniedVaultRecoverRuns[session].PhysicalDrain = true;
                        DrainDeniedVaultRecover(session);
                    }
                    catch (Exception) { valid = false; }
                    finally
                    {
                        try { session.Stop.Dispose(); } catch (Exception) { valid = false; }
                    }
                }
            }
            catch (Exception) { valid = false; }
            finally
            {
                try { lifetime.Dispose(); } catch (Exception) { valid = false; }
                if (valid) completion.TrySetResult(); else completion.TrySetException(Failure());
            }
        }
    }
}
