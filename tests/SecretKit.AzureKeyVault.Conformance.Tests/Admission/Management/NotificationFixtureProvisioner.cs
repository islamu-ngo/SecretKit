using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Azure.ResourceManager.EventGrid;
using Azure.ResourceManager.EventGrid.Models;
using SecretKit.AzureKeyVault.Management;

namespace SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;

// One local provisioning source. The host selects either an exclusive borrowed
// vault or an original owned parent source, and owns webhook readiness,
// credentials and transport. Neither declaration qualifies
// rights, a namespace, a webhook handshake or runtime delivery. Preflight 404 is
// not conditional creation or isolation from another authorized writer.
internal sealed class NotificationFixtureProvisioner : IAsyncDisposable
{
    private const string Origin = "https://management.azure.com";
    private const string Revision = "2025-02-15";
    private const string ResourceType = "Microsoft.EventGrid/eventSubscriptions";
    internal enum Preparation { Present, Absent }
    internal enum State { Ready, Pending, Incomplete, Denied, Uncertain, Closing, Released }
    internal enum Action { CreateSubscription, DeleteSubscription }
    // Trusted host assertion, NOT an observed Azure lock. The same namespace
    // must exclude every other writer, old in-flight invocation and name reuse
    // from allocation through verified closure, including process downtime.
    // This includes principals, policies, automation, operators and recovery.
    // A local lease expiry cannot release the namespace while remote work may
    // survive. Journal-directory writer integrity is also a trusted premise;
    // its unkeyed hash chain is corruption detection, not host authentication.
    internal sealed class ExclusiveCreationDeclaration
    {
        internal ExclusiveCreationDeclaration(Guid namespaceEpoch, bool continuousWriterExclusion)
        {
            Require(namespaceEpoch != Guid.Empty && continuousWriterExclusion);
            NamespaceEpoch = namespaceEpoch;
            ContinuousWriterExclusion = continuousWriterExclusion;
        }
        internal Guid NamespaceEpoch { get; }
        internal bool ContinuousWriterExclusion { get; }
        public override string ToString() => "[ExclusiveCreationDeclaration]";
    }
    internal sealed class ExclusiveCreationRegistration(NotificationFixtureProvisioner source)
    {
        internal RoleFixtureJournal.NotificationAbsentCreateState State =>
            source.exclusiveRegistrations[this].State;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot snapshot) =>
            ReferenceEquals(journal, source.journal) &&
            source.exclusiveRegistrations.TryGetValue(this, out var registration) &&
            snapshot.Owner == registration.Plan.Owner && snapshot.Selector == registration.Plan.Selector &&
            snapshot.LeaseId == registration.Plan.LeaseId && !snapshot.Closing &&
            registration.Rows.SequenceEqual(snapshot.Resources);
        public override string ToString() => "[ExclusiveCreationRegistration]";
    }
    internal static bool StatusNotificationDeleteCancellationSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.DeleteNotification" && selector.Case == "cancellation-boundary";
    internal static bool StatusNotificationDeleteIndependentSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.DeleteNotification" && selector.Case == "independent-effect";
    internal static bool StatusNotificationUpdateIndependentSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.UpdateNotification" && selector.Case == "independent-effect";

    internal static bool StatusDeniedNotificationUpdateSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant is "operation.UpdateNotification" or "operation.CreateOrUpdateNotification" &&
        selector.Case == "denied-authority";

    internal static bool StatusDeniedNotificationDeleteSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.DeleteNotification" && selector.Case == "denied-authority";

    internal enum StatusDeniedNotificationDeleteReadPhase { Baseline, Selected, Cleanup }

    internal sealed class StatusDeniedNotificationDeleteReadProof(Plan plan, Guid dispatch,
        StatusDeniedNotificationDeleteReadPhase phase, Task nativeTask, string requestSha256,
        string responseSha256, string nativeRequestId, int httpStatus, bool present,
        string? nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal StatusDeniedNotificationDeleteReadPhase Phase { get; } = phase;
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal bool Present { get; } = present;
        internal string? NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusDeniedNotificationDeleteReadProof]";
    }

    internal static bool StatusUnknownNotificationUpdateSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "status.Unknown" && selector.Case == "selected-contract";

    internal static bool StatusUnknownNotificationUpdateIndependentSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "status.Unknown" && selector.Case == "independent-effect";

    internal static bool StatusUnknownNotificationUpdateCancellationSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "status.Unknown" && selector.Case == "cancellation-boundary";

    internal static bool StatusNotificationCreateIndependentSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.CreateOrUpdateNotification" && selector.Case == "independent-effect";
    internal static bool StatusNotificationUpdateCancellationSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.UpdateNotification" && selector.Case == "cancellation-boundary";
    internal static bool StatusNotificationCreateCancellationSelector(FixtureSelector selector) =>
        selector is not null && selector.Operation == "a.management.ManagementOperation.CheckStatusAsync" &&
        selector.Variant == "operation.CreateOrUpdateNotification" && selector.Case == "cancellation-boundary";

    internal sealed class StatusNotificationCreateReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        bool present, string? nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt,
        string? rawLabels = null)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal bool Present { get; } = present;
        internal string? NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        internal string? RawLabels { get; } = rawLabels;
        public override string ToString() => "[StatusNotificationCreateReadProof]";
    }

    internal sealed class StatusNotificationUpdateReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusNotificationUpdateReadProof]";
    }

    internal sealed class StatusNotificationUpdateIndependentReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusNotificationUpdateIndependentReadProof]";
    }

    internal enum StatusDeniedNotificationUpdateReadPhase { Baseline, Selected, Cleanup }

    internal sealed class StatusDeniedNotificationUpdateReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt, StatusDeniedNotificationUpdateReadPhase phase)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal StatusDeniedNotificationUpdateReadPhase Phase { get; } = phase;
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusDeniedNotificationUpdateReadProof]";
    }

    internal enum StatusUnknownNotificationUpdateReadPhase { Baseline, SelectedUnknown, ReleaseTerminal }

    internal sealed class StatusUnknownNotificationUpdateReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt, StatusUnknownNotificationUpdateReadPhase phase)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal StatusUnknownNotificationUpdateReadPhase Phase { get; } = phase;
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusUnknownNotificationUpdateReadProof]";
    }

    internal enum StatusUnknownNotificationUpdateIndependentReadPhase { Baseline, SelectedUnknown, ReleaseTerminal }

    internal sealed class StatusUnknownNotificationUpdateIndependentReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt, StatusUnknownNotificationUpdateIndependentReadPhase phase)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal StatusUnknownNotificationUpdateIndependentReadPhase Phase { get; } = phase;
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusUnknownNotificationUpdateIndependentReadProof]";
    }

    internal enum StatusUnknownNotificationUpdateCancellationReadPhase { Baseline, SelectedUnknown, ReleaseTerminal }

    internal sealed class StatusUnknownNotificationUpdateCancellationReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt, StatusUnknownNotificationUpdateCancellationReadPhase phase)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal StatusUnknownNotificationUpdateCancellationReadPhase Phase { get; } = phase;
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusUnknownNotificationUpdateCancellationReadProof]";
    }

    internal sealed class StatusNotificationCreateIndependentReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        string nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal string NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusNotificationCreateIndependentReadProof]";
    }

    // Coordinates and a copied proof never confer original-reader authority.
    internal sealed class StatusNotificationDeleteReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        bool present, string? nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal bool Present { get; } = present;
        internal string? NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusNotificationDeleteReadProof]";
    }
    internal sealed class StatusNotificationDeleteIndependentReadProof(Plan plan, Guid dispatch, Task nativeTask,
        string requestSha256, string responseSha256, string nativeRequestId, int httpStatus,
        bool present, string? nativeState, DateTimeOffset startedAt, DateTimeOffset finishedAt)
    {
        internal Plan Plan { get; } = plan;
        internal VaultFixtureProvisioner.Plan? Parent { get; } = plan.ObjectPlan;
        internal string Owner { get; } = plan.Owner;
        internal FixtureSelector Selector { get; } = plan.Selector;
        internal Guid LeaseId { get; } = plan.LeaseId;
        internal Guid SelectedDispatch { get; } = dispatch;
        internal string Phase => SelectedDispatch == Guid.Empty ? "baseline-before-dispatch" : "selected-state";
        internal Task NativeTask { get; } = nativeTask;
        internal string RequestSha256 { get; } = requestSha256;
        internal string ResponseSha256 { get; } = responseSha256;
        internal string NativeRequestId { get; } = nativeRequestId;
        internal int HttpStatus { get; } = httpStatus;
        internal bool Present { get; } = present;
        internal string? NativeState { get; } = nativeState;
        internal DateTimeOffset StartedAt { get; } = startedAt;
        internal DateTimeOffset FinishedAt { get; } = finishedAt;
        public override string ToString() => "[StatusNotificationDeleteIndependentReadProof]";
    }
    internal sealed record HostScope([property: JsonIgnore] VaultScope Vault,
        bool ExclusiveFixtureVault, bool HttpsWebhookReady)
    {
        public override string ToString() => "[NotificationFixtureHostScope]";
    }
    internal sealed record Authority([property: JsonIgnore] TokenCredential Credential,
        [property: JsonIgnore] HttpPipelineTransport Transport)
    {
        public override string ToString() => "[NotificationFixtureAuthority]";
    }
    internal sealed record Limits(int MaximumResponseBytes, int MaximumRequestBytes,
        int MaximumRowBytes, int MaximumDepth, int MaximumHeaders, int MaximumHeaderBytes, TimeSpan Timeout);
    internal sealed class Receipt(Action action)
    {
        internal Action Action { get; } = action;
        internal Guid Dispatch { get; set; }
        internal bool Attempted => Dispatch != Guid.Empty;
        internal bool Terminated { get; set; }
        internal bool RemoteSettled { get; set; }
        internal int? HttpStatus { get; set; }
        internal State Outcome { get; set; } = State.Uncertain;
        // Actual installed SDK tasks and operations, not synthetic completions.
        internal Task<ArmOperation<EventSubscriptionResource>>? CreateTask { get; set; }
        internal Task<ArmOperation>? DeleteTask { get; set; }
        internal Operation? NativeOperation { get; set; }
        internal Task<Response>? StatusTask { get; set; }
        internal BoundaryTransport? Boundary { get; set; }
        internal bool StatusAttempted { get; set; }
        internal bool StatusValidated { get; set; }
        public override string ToString() => "[NotificationFixtureReceipt]";
    }
    internal sealed class Plan(object source, string owner, FixtureSelector selector, Guid lease,
        NotificationScope scope, Preparation preparation, bool restored = false,
        VaultFixtureProvisioner.Plan? objectPlan = null, IEnumerable<RoleFixtureJournal.Resource>? manifest = null)
    {
        internal object Source { get; } = source;
        internal string Owner { get; } = owner;
        internal FixtureSelector Selector { get; } = selector;
        internal Guid LeaseId { get; } = lease;
        internal NotificationScope Scope { get; } = scope;
        internal string ResourceId => Scope.Vault.ExportResourceId() + "/providers/" + ResourceType + "/" + Scope.SubscriptionName;
        internal Preparation Preparation { get; } = preparation;
        internal bool Restored { get; } = restored;
        internal VaultFixtureProvisioner.Plan? ObjectPlan { get; } = objectPlan;
        internal IReadOnlyList<RoleFixtureJournal.Resource> Manifest { get; } = Array.AsReadOnly((manifest ?? [])
            .Select(r => new RoleFixtureJournal.Resource(r.Id, r.Borrowed, CleanupOnly: r.CleanupOnly)).ToArray());
        internal int Consumed;
        internal readonly SemaphoreSlim Gate = new(1, 1);
        internal readonly List<Receipt> History = [];
        internal IReadOnlyList<Receipt> Receipts { get { lock (History) return History.ToArray(); } }
        public override string ToString() => "[NotificationFixturePlan]";
    }
    internal sealed class Result : IDisposable
    {
        internal required State State { get; init; }
        internal required RoleFixtureJournal.Snapshot Journal { get; init; }
        internal IReadOnlyList<Receipt> Receipts { get; init; } = [];
        internal bool? Present { get; init; }
        // Caller-owned copy. Null means unrepresentable/unknown, not defaults
        // taken from the known request, full-URL action or header action reads.
        internal NotificationConfiguration? Configuration { get; init; }
        internal bool ConfigurationKnown => Configuration is not null;
        internal DateTimeOffset ObservedAt { get; init; }
        internal Plan? SelectedPlan { get; init; }
        internal Guid SelectedDispatch { get; init; }
        // Diagnostic observation only; this is not native settlement evidence.
        internal string? NativeState { get; init; }
        internal StatusNotificationDeleteReadProof? StatusDeleteRead { get; init; }
        internal StatusNotificationDeleteIndependentReadProof? StatusDeleteIndependentRead { get; init; }
        internal StatusNotificationUpdateIndependentReadProof? StatusUpdateIndependentRead { get; init; }
        internal StatusUnknownNotificationUpdateIndependentReadProof? StatusUnknownIndependentRead { get; init; }
        internal StatusUnknownNotificationUpdateCancellationReadProof? StatusUnknownCancellationRead { get; init; }
        internal StatusDeniedNotificationUpdateReadProof? StatusDeniedUpdateRead { get; init; }
        internal StatusDeniedNotificationDeleteReadProof? StatusDeniedDeleteRead { get; init; }
        internal StatusUnknownNotificationUpdateReadProof? StatusUnknownRead { get; init; }
        internal StatusNotificationCreateIndependentReadProof? StatusCreateIndependentRead { get; init; }
        internal StatusNotificationUpdateReadProof? StatusUpdateRead { get; init; }
        internal StatusNotificationCreateReadProof? StatusCreateRead { get; init; }
        public void Dispose() => Configuration?.Dispose();
        public override string ToString() => "[NotificationFixtureResult]";
    }

    private enum NotificationUpdateFixtureStage { Admission, Drain, Absence }
    private sealed record NotificationUpdateFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        NotificationUpdateFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[NotificationUpdateFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, NotificationUpdateFixtureFacts>
        notificationUpdateFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusNotificationUpdateIndependentFixtureDrain> notificationUpdatePending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> notificationUpdateRevoked = new();

    internal sealed class StatusNotificationUpdateIndependentFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationUpdateFixture(this, journal, state, NotificationUpdateFixtureStage.Admission);
        public override string ToString() => "[StatusNotificationUpdateIndependentFixtureAdmission]";
    }
    internal sealed class StatusNotificationUpdateIndependentFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationUpdateFixture(this, journal, state, NotificationUpdateFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationUpdateFixture(this, journal, state, NotificationUpdateFixtureStage.Drain, true);
        public override string ToString() => "[StatusNotificationUpdateIndependentFixtureDrain]";
    }
    internal sealed class StatusNotificationUpdateIndependentAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationUpdateFixture(this, journal, state, NotificationUpdateFixtureStage.Absence);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.notificationUpdateFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateNotificationUpdateFixture(this, journal, state, NotificationUpdateFixtureStage.Absence, true);
        public override string ToString() => "[StatusNotificationUpdateIndependentAbsence]";
    }
    private bool ValidateNotificationUpdateFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, NotificationUpdateFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && notificationUpdateFixtureFacts.TryGetValue(capability, out var f) &&
        !notificationUpdateRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusNotificationUpdateIndependentSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeNotificationUpdateFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeNotificationUpdateFixture(FixtureSelector selector)
    {
        notificationUpdateRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in notificationUpdateFixtureFacts)
            if (pair.Value.Plan.Selector == selector) notificationUpdateFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginNotificationUpdateFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeNotificationUpdateFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!notificationUpdateRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusNotificationUpdateIndependentRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusNotificationUpdateIndependentFixtureAdmission(this);
        Require(notificationUpdateFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, NotificationUpdateFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusNotificationUpdateIndependentFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusNotificationUpdateIndependentSnapshot(postimage, committed));
            return FreezeNotificationUpdateFixture(committed);
        }
        finally { notificationUpdateFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistNotificationUpdateFixture(StatusNotificationUpdateIndependentFixtureDrain drain)
    {
        Require(notificationUpdateFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusNotificationUpdateIndependentFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            lock (plans)
                foreach (var receipt in notificationUpdatePending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    notificationUpdatePending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeNotificationUpdateFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainNotificationUpdateFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeNotificationUpdateFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusNotificationUpdateIndependentFixtureDrain(this);
        Require(notificationUpdateFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, NotificationUpdateFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) notificationUpdatePending.Add(receipt, drain);
        PersistNotificationUpdateFixture(drain);
    }

    private enum DeniedNotificationUpdateFixtureStage { Admission, Drain, Absence }
    private sealed record DeniedNotificationUpdateFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        DeniedNotificationUpdateFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[DeniedNotificationUpdateFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, DeniedNotificationUpdateFixtureFacts>
        deniedNotificationUpdateFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusDeniedNotificationUpdateFixtureDrain> deniedNotificationUpdatePending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> deniedNotificationUpdateRevoked = new();

    internal sealed class StatusDeniedNotificationUpdateFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Admission);
        public override string ToString() => "[StatusDeniedNotificationUpdateFixtureAdmission]";
    }
    internal sealed class StatusDeniedNotificationUpdateFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Drain, true);
        public override string ToString() => "[StatusDeniedNotificationUpdateFixtureDrain]";
    }
    internal sealed class StatusDeniedNotificationUpdateAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Absence);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Absence, true);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.deniedNotificationUpdateFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateDeniedNotificationUpdateFixture(this, journal, state, DeniedNotificationUpdateFixtureStage.Absence, true);
        public override string ToString() => "[StatusDeniedNotificationUpdateAbsence]";
    }
    private bool ValidateDeniedNotificationUpdateFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, DeniedNotificationUpdateFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && deniedNotificationUpdateFixtureFacts.TryGetValue(capability, out var f) &&
        !deniedNotificationUpdateRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusDeniedNotificationUpdateSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeDeniedNotificationUpdateFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeDeniedNotificationUpdateFixture(FixtureSelector selector)
    {
        deniedNotificationUpdateRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in deniedNotificationUpdateFixtureFacts)
            if (pair.Value.Plan.Selector == selector) deniedNotificationUpdateFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginDeniedNotificationUpdateFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeDeniedNotificationUpdateFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!deniedNotificationUpdateRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusDeniedNotificationUpdateRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusDeniedNotificationUpdateFixtureAdmission(this);
        Require(deniedNotificationUpdateFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, DeniedNotificationUpdateFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusDeniedNotificationUpdateFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusDeniedNotificationUpdateSnapshot(postimage, committed));
            return FreezeDeniedNotificationUpdateFixture(committed);
        }
        finally { deniedNotificationUpdateFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistDeniedNotificationUpdateFixture(StatusDeniedNotificationUpdateFixtureDrain drain)
    {
        Require(deniedNotificationUpdateFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusDeniedNotificationUpdateFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            lock (plans)
                foreach (var receipt in deniedNotificationUpdatePending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    deniedNotificationUpdatePending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeDeniedNotificationUpdateFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainDeniedNotificationUpdateFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeDeniedNotificationUpdateFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusDeniedNotificationUpdateFixtureDrain(this);
        Require(deniedNotificationUpdateFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, DeniedNotificationUpdateFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) deniedNotificationUpdatePending.Add(receipt, drain);
        PersistDeniedNotificationUpdateFixture(drain);
    }

    private enum UnknownNotificationUpdateFixtureStage { Admission, Drain, Absence }
    private sealed record UnknownNotificationUpdateFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        UnknownNotificationUpdateFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[UnknownNotificationUpdateFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, UnknownNotificationUpdateFixtureFacts>
        unknownNotificationUpdateFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusUnknownNotificationUpdateFixtureDrain> unknownNotificationUpdatePending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> unknownNotificationUpdateRevoked = new();

    internal sealed class StatusUnknownNotificationUpdateFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Admission);
        public override string ToString() => "[StatusUnknownNotificationUpdateFixtureAdmission]";
    }
    internal sealed class StatusUnknownNotificationUpdateFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Drain, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateFixtureDrain]";
    }
    internal sealed class StatusUnknownNotificationUpdateAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Absence);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Absence, true);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.unknownNotificationUpdateFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateUnknownNotificationUpdateFixture(this, journal, state, UnknownNotificationUpdateFixtureStage.Absence, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateAbsence]";
    }
    private bool ValidateUnknownNotificationUpdateFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, UnknownNotificationUpdateFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && unknownNotificationUpdateFixtureFacts.TryGetValue(capability, out var f) &&
        !unknownNotificationUpdateRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusUnknownNotificationUpdateSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeUnknownNotificationUpdateFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeUnknownNotificationUpdateFixture(FixtureSelector selector)
    {
        unknownNotificationUpdateRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in unknownNotificationUpdateFixtureFacts)
            if (pair.Value.Plan.Selector == selector) unknownNotificationUpdateFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginUnknownNotificationUpdateFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeUnknownNotificationUpdateFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!unknownNotificationUpdateRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusUnknownNotificationUpdateRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusUnknownNotificationUpdateFixtureAdmission(this);
        Require(unknownNotificationUpdateFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, UnknownNotificationUpdateFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusUnknownNotificationUpdateFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateSnapshot(postimage, committed));
            return FreezeUnknownNotificationUpdateFixture(committed);
        }
        finally { unknownNotificationUpdateFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateFixture(StatusUnknownNotificationUpdateFixtureDrain drain)
    {
        Require(unknownNotificationUpdateFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusUnknownNotificationUpdateFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            lock (plans)
                foreach (var receipt in unknownNotificationUpdatePending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    unknownNotificationUpdatePending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainUnknownNotificationUpdateFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeUnknownNotificationUpdateFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusUnknownNotificationUpdateFixtureDrain(this);
        Require(unknownNotificationUpdateFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, UnknownNotificationUpdateFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) unknownNotificationUpdatePending.Add(receipt, drain);
        PersistUnknownNotificationUpdateFixture(drain);
    }

    private enum UnknownNotificationUpdateIndependentFixtureStage { Admission, Drain, Absence }
    private sealed record UnknownNotificationUpdateIndependentFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        UnknownNotificationUpdateIndependentFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[UnknownNotificationUpdateIndependentFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, UnknownNotificationUpdateIndependentFixtureFacts>
        unknownNotificationUpdateIndependentFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusUnknownNotificationUpdateIndependentFixtureDrain> unknownNotificationUpdateIndependentPending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> unknownNotificationUpdateIndependentRevoked = new();

    internal sealed class StatusUnknownNotificationUpdateIndependentFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Admission);
        public override string ToString() => "[StatusUnknownNotificationUpdateIndependentFixtureAdmission]";
    }
    internal sealed class StatusUnknownNotificationUpdateIndependentFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Drain, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateIndependentFixtureDrain]";
    }
    internal sealed class StatusUnknownNotificationUpdateIndependentAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Absence);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Absence, true);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateUnknownNotificationUpdateIndependentFixture(this, journal, state, UnknownNotificationUpdateIndependentFixtureStage.Absence, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateIndependentAbsence]";
    }
    private bool ValidateUnknownNotificationUpdateIndependentFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, UnknownNotificationUpdateIndependentFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(capability, out var f) &&
        !unknownNotificationUpdateIndependentRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusUnknownNotificationUpdateIndependentSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeUnknownNotificationUpdateIndependentFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeUnknownNotificationUpdateIndependentFixture(FixtureSelector selector)
    {
        unknownNotificationUpdateIndependentRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in unknownNotificationUpdateIndependentFixtureFacts)
            if (pair.Value.Plan.Selector == selector) unknownNotificationUpdateIndependentFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginUnknownNotificationUpdateIndependentFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeUnknownNotificationUpdateIndependentFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!unknownNotificationUpdateIndependentRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusUnknownNotificationUpdateIndependentRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusUnknownNotificationUpdateIndependentFixtureAdmission(this);
        Require(unknownNotificationUpdateIndependentFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, UnknownNotificationUpdateIndependentFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusUnknownNotificationUpdateIndependentFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateIndependentSnapshot(postimage, committed));
            return FreezeUnknownNotificationUpdateIndependentFixture(committed);
        }
        finally { unknownNotificationUpdateIndependentFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateIndependentFixture(StatusUnknownNotificationUpdateIndependentFixtureDrain drain)
    {
        Require(unknownNotificationUpdateIndependentFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusUnknownNotificationUpdateIndependentFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            lock (plans)
                foreach (var receipt in unknownNotificationUpdateIndependentPending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    unknownNotificationUpdateIndependentPending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateIndependentFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainUnknownNotificationUpdateIndependentFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeUnknownNotificationUpdateIndependentFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusUnknownNotificationUpdateIndependentFixtureDrain(this);
        Require(unknownNotificationUpdateIndependentFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, UnknownNotificationUpdateIndependentFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) unknownNotificationUpdateIndependentPending.Add(receipt, drain);
        PersistUnknownNotificationUpdateIndependentFixture(drain);
    }

    private enum UnknownNotificationUpdateCancellationFixtureStage { Admission, Drain, Absence }
    private sealed record UnknownNotificationUpdateCancellationFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        UnknownNotificationUpdateCancellationFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[UnknownNotificationUpdateCancellationFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, UnknownNotificationUpdateCancellationFixtureFacts>
        unknownNotificationUpdateCancellationFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusUnknownNotificationUpdateCancellationFixtureDrain> unknownNotificationUpdateCancellationPending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> unknownNotificationUpdateCancellationRevoked = new();

    internal sealed class StatusUnknownNotificationUpdateCancellationFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Admission);
        public override string ToString() => "[StatusUnknownNotificationUpdateCancellationFixtureAdmission]";
    }
    internal sealed class StatusUnknownNotificationUpdateCancellationFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Drain, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateCancellationFixtureDrain]";
    }
    internal sealed class StatusUnknownNotificationUpdateCancellationAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Absence);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Absence, true);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateUnknownNotificationUpdateCancellationFixture(this, journal, state, UnknownNotificationUpdateCancellationFixtureStage.Absence, true);
        public override string ToString() => "[StatusUnknownNotificationUpdateCancellationAbsence]";
    }
    private bool ValidateUnknownNotificationUpdateCancellationFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, UnknownNotificationUpdateCancellationFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(capability, out var f) &&
        !unknownNotificationUpdateCancellationRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusUnknownNotificationUpdateCancellationSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeUnknownNotificationUpdateCancellationFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeUnknownNotificationUpdateCancellationFixture(FixtureSelector selector)
    {
        unknownNotificationUpdateCancellationRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in unknownNotificationUpdateCancellationFixtureFacts)
            if (pair.Value.Plan.Selector == selector) unknownNotificationUpdateCancellationFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginUnknownNotificationUpdateCancellationFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeUnknownNotificationUpdateCancellationFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!unknownNotificationUpdateCancellationRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusUnknownNotificationUpdateCancellationRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusUnknownNotificationUpdateCancellationFixtureAdmission(this);
        Require(unknownNotificationUpdateCancellationFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, UnknownNotificationUpdateCancellationFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusUnknownNotificationUpdateCancellationFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateCancellationSnapshot(postimage, committed));
            return FreezeUnknownNotificationUpdateCancellationFixture(committed);
        }
        finally { unknownNotificationUpdateCancellationFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateCancellationFixture(StatusUnknownNotificationUpdateCancellationFixtureDrain drain)
    {
        Require(unknownNotificationUpdateCancellationFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusUnknownNotificationUpdateCancellationFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            lock (plans)
                foreach (var receipt in unknownNotificationUpdateCancellationPending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    unknownNotificationUpdateCancellationPending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateCancellationFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainUnknownNotificationUpdateCancellationFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeUnknownNotificationUpdateCancellationFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusUnknownNotificationUpdateCancellationFixtureDrain(this);
        Require(unknownNotificationUpdateCancellationFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, UnknownNotificationUpdateCancellationFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) unknownNotificationUpdateCancellationPending.Add(receipt, drain);
        PersistUnknownNotificationUpdateCancellationFixture(drain);
    }

    private enum NotificationCreateIndependentFixtureStage { Admission, Drain, Absence }
    private sealed record NotificationCreateIndependentFixtureFacts(Plan Plan, RoleFixtureJournal.Snapshot Preimage,
        RoleFixtureJournal.Snapshot Postimage, string ResourceId, Guid Dispatch, bool Delete, bool Settled, bool Final,
        NotificationCreateIndependentFixtureStage Stage, CancellationToken[] Tokens, Task[] Tasks)
    {
        public override string ToString() => "[NotificationCreateIndependentFixtureFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, NotificationCreateIndependentFixtureFacts>
        notificationCreateIndependentFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Receipt, StatusNotificationCreateIndependentFixtureDrain> notificationCreateIndependentPending =
        new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> notificationCreateIndependentRevoked = new();

    internal sealed class StatusNotificationCreateIndependentFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationCreateIndependentFixture(this, journal, state, NotificationCreateIndependentFixtureStage.Admission);
        public override string ToString() => "[StatusNotificationCreateIndependentFixtureAdmission]";
    }
    internal sealed class StatusNotificationCreateIndependentFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal Guid Dispatch => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationCreateIndependentFixture(this, journal, state, NotificationCreateIndependentFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationCreateIndependentFixture(this, journal, state, NotificationCreateIndependentFixtureStage.Drain, true);
        public override string ToString() => "[StatusNotificationCreateIndependentFixtureDrain]";
    }
    internal sealed class StatusNotificationCreateIndependentAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) ? f.ResourceId : "";
        internal bool Final => source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateNotificationCreateIndependentFixture(this, journal, state, NotificationCreateIndependentFixtureStage.Absence);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.notificationCreateIndependentFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            source.ValidateNotificationCreateIndependentFixture(this, journal, state, NotificationCreateIndependentFixtureStage.Absence, true);
        public override string ToString() => "[StatusNotificationCreateIndependentAbsence]";
    }
    private bool ValidateNotificationCreateIndependentFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, NotificationCreateIndependentFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && notificationCreateIndependentFixtureFacts.TryGetValue(capability, out var f) &&
        !notificationCreateIndependentRevoked.ContainsKey(f.Plan.Selector.Nonce) && !closed && f.Stage == stage &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusNotificationCreateIndependentSnapshot(postimage ? f.Postimage : f.Preimage, state);

    private static RoleFixtureJournal.Snapshot FreezeNotificationCreateIndependentFixture(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeNotificationCreateIndependentFixture(FixtureSelector selector)
    {
        notificationCreateIndependentRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in notificationCreateIndependentFixtureFacts)
            if (pair.Value.Plan.Selector == selector) notificationCreateIndependentFixtureFacts.TryRemove(pair.Key, out _);
    }

    private RoleFixtureJournal.Snapshot BeginNotificationCreateIndependentFixture(Plan plan, string id, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeNotificationCreateIndependentFixture(ReadPlan(plan.Owner, plan.Selector));
        Require(!notificationCreateIndependentRevoked.ContainsKey(plan.Selector.Nonce) && !token.IsCancellationRequested &&
            !caller.IsCancellationRequested && !closed && RoleFixtureJournal.StatusNotificationCreateIndependentRoot(preimage));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = r.DeleteAttempted || delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusNotificationCreateIndependentFixtureAdmission(this);
        Require(notificationCreateIndependentFixtureFacts.TryAdd(capability, new(plan, preimage, postimage, id, dispatch,
            delete, false, false, NotificationCreateIndependentFixtureStage.Admission, [token, caller], [])));
        try
        {
            var committed = journal.BeginStatusNotificationCreateIndependentFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
            Require(RoleFixtureJournal.SameStatusNotificationCreateIndependentSnapshot(postimage, committed));
            return FreezeNotificationCreateIndependentFixture(committed);
        }
        finally { notificationCreateIndependentFixtureFacts.TryRemove(capability, out _); }
    }

    private RoleFixtureJournal.Snapshot PersistNotificationCreateIndependentFixture(StatusNotificationCreateIndependentFixtureDrain drain)
    {
        Require(notificationCreateIndependentFixtureFacts.TryGetValue(drain, out var f));
        try
        {
            var committed = journal.EndStatusNotificationCreateIndependentFixtureDispatch(f.Plan.Owner, f.Plan.Selector, f.Plan.LeaseId, drain);
            Require(RoleFixtureJournal.SameStatusNotificationCreateIndependentSnapshot(f.Postimage, committed));
            lock (plans)
                foreach (var receipt in notificationCreateIndependentPending.Where(p => ReferenceEquals(p.Value, drain)).Select(p => p.Key).ToArray())
                    notificationCreateIndependentPending.Remove(receipt);
            return committed;
        }
        catch (IOException) { throw; }
        catch
        {
            RevokeNotificationCreateIndependentFixture(f.Plan.Selector);
            // The actual invocation is drained, but invalid or closed history
            // can never become remote settlement authority.
            try { journal.EndDispatch(f.Plan.Owner, f.Plan.Selector, f.ResourceId, f.Dispatch, nativeSettled: false); }
            catch (InvalidOperationException) { }
            catch (IOException) { }
            throw;
        }
    }

    private void RetainNotificationCreateIndependentFixtureDrain(Plan plan, Receipt receipt, RoleFixtureJournal.Snapshot committed,
        string id, Guid dispatch, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) && !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeNotificationCreateIndependentFixture(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == id ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusNotificationCreateIndependentFixtureDrain(this);
        Require(notificationCreateIndependentFixtureFacts.TryAdd(drain, new(plan, preimage, postimage, id, dispatch,
            preimage.Closing, settled, false, NotificationCreateIndependentFixtureStage.Drain, [token, caller], tasks.ToArray())));
        lock (plans) notificationCreateIndependentPending.Add(receipt, drain);
        PersistNotificationCreateIndependentFixture(drain);
    }

    private enum DeniedNotificationDeleteFixtureStage { Admission, Drain, Absence }
    private sealed record DeniedNotificationDeleteFixtureFacts(Plan Plan,
        RoleFixtureJournal.Snapshot Preimage, RoleFixtureJournal.Snapshot Postimage,
        Guid Dispatch, bool Delete, bool Settled, DeniedNotificationDeleteFixtureStage Stage,
        CancellationToken[] Tokens, Task[] Tasks,
        ManagementOperationFixtureObserverService.StatusDeniedNotificationDeleteCleanupAuthority? Authority,
        bool Final = false)
    {
        public override string ToString() => "[DeniedNotificationDeleteFixtureFacts]";
    }
    private sealed record DeniedNotificationDeleteReadFacts(Task<Result> Outer,
        RoleFixtureJournal.Snapshot Image, CancellationToken[] Tokens, NotificationConfiguration? Configuration)
    {
        public override string ToString() => "[DeniedNotificationDeleteReadFacts]";
    }
    private readonly System.Collections.Concurrent.ConcurrentDictionary<object, DeniedNotificationDeleteFixtureFacts>
        deniedNotificationDeleteFixtureFacts = new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> deniedNotificationDeleteRevoked = new();
    private readonly Dictionary<StatusDeniedNotificationDeleteReadProof, DeniedNotificationDeleteReadFacts>
        deniedNotificationDeleteReads = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<Task> deniedNotificationDeleteWork = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<(Plan Plan, StatusDeniedNotificationDeleteReadPhase Phase, long Revision)>
        deniedNotificationDeleteSlots = [];
    private readonly Dictionary<Plan, (ManagementOperationFixtureObserverService.StatusDeniedNotificationDeleteCleanupAuthority Authority,
        RoleFixtureJournal.Snapshot Committed)> deniedNotificationDeleteAuthorities = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, StatusDeniedNotificationDeleteFixtureAdmission>
        deniedNotificationDeleteAdmissions = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, StatusDeniedNotificationDeleteFixtureDrain>
        deniedNotificationDeleteDrains = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, StatusDeniedNotificationDeleteAbsence>
        deniedNotificationDeleteAbsences = new(ReferenceEqualityComparer.Instance);

    internal sealed class StatusDeniedNotificationDeleteFixtureAdmission(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) ? f.Plan.ResourceId : "";
        internal Guid Dispatch => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Delete => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) && f.Delete;
        internal RoleFixtureJournal.Snapshot Postimage => FreezeDeniedNotificationDelete(source.deniedNotificationDeleteFixtureFacts[this].Postimage);
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Admission);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Admission, true);
        public override string ToString() => "[StatusDeniedNotificationDeleteFixtureAdmission]";
    }
    internal sealed class StatusDeniedNotificationDeleteFixtureDrain(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) ? f.Plan.ResourceId : "";
        internal Guid Dispatch => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) ? f.Dispatch : Guid.Empty;
        internal bool Settled => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) && f.Settled;
        internal RoleFixtureJournal.Snapshot Postimage => FreezeDeniedNotificationDelete(source.deniedNotificationDeleteFixtureFacts[this].Postimage);
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Drain);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Drain, true);
        public override string ToString() => "[StatusDeniedNotificationDeleteFixtureDrain]";
    }
    internal sealed class StatusDeniedNotificationDeleteAbsence(NotificationFixtureProvisioner source)
    {
        internal string ResourceId => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) ? f.Plan.ResourceId : "";
        internal bool Final => source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) && f.Final;
        internal RoleFixtureJournal.Snapshot Postimage => FreezeDeniedNotificationDelete(source.deniedNotificationDeleteFixtureFacts[this].Postimage);
        internal bool Validate(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Absence);
        internal bool AcceptPostimage(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state) =>
            source.ValidateDeniedNotificationDeleteFixture(this, journal, state, DeniedNotificationDeleteFixtureStage.Absence, true);
        internal bool ValidateParentDependency(RoleFixtureJournal journal, RoleFixtureJournal.Snapshot state,
            VaultFixtureProvisioner.Plan parent) =>
            source.deniedNotificationDeleteFixtureFacts.TryGetValue(this, out var f) &&
            ReferenceEquals(f.Plan.ObjectPlan, parent) && f.Preimage.Closing && f.Postimage.Closing &&
            state.Idle && state.Resources.Count(r => r.Id == f.Plan.ResourceId &&
                r.Absent && r.ActiveDispatch == Guid.Empty) == 1 && AcceptPostimage(journal, state);
        public override string ToString() => "[StatusDeniedNotificationDeleteAbsence]";
    }

    // Journal validators read only immutable source-issued facts, token/latch
    // state and the supplied image. No source lock, callback or journal read.
    private bool ValidateDeniedNotificationDeleteFixture(object capability, RoleFixtureJournal candidateJournal,
        RoleFixtureJournal.Snapshot state, DeniedNotificationDeleteFixtureStage stage, bool postimage = false) =>
        ReferenceEquals(journal, candidateJournal) && !closed &&
        deniedNotificationDeleteFixtureFacts.TryGetValue(capability, out var f) && f.Stage == stage &&
        !deniedNotificationDeleteRevoked.ContainsKey(f.Plan.Selector.Nonce) &&
        f.Tokens.All(t => !t.IsCancellationRequested) && f.Tasks.All(t => t.IsCompleted) &&
        RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(postimage ? f.Postimage : f.Preimage, state) &&
        (f.Authority is null
            ? !f.Preimage.Resources.Any(r => r.SelectedAttempted)
            : f.Authority.Validate(candidateJournal, state, f.Plan.ObjectPlan!, f.Plan));

    private static RoleFixtureJournal.Snapshot FreezeDeniedNotificationDelete(RoleFixtureJournal.Snapshot state) =>
        state with { Selector = state.Selector with { }, Resources = state.Resources.Select(r => r with { }).ToArray() };

    private void RevokeDeniedNotificationDelete(FixtureSelector selector)
    {
        deniedNotificationDeleteRevoked.TryAdd(selector.Nonce, 0);
        foreach (var pair in deniedNotificationDeleteFixtureFacts)
            if (pair.Value.Plan.Selector == selector) deniedNotificationDeleteFixtureFacts.TryRemove(pair.Key, out _);
    }

    internal void BindStatusDeniedNotificationDeleteCleanupAuthority(Plan child,
        ManagementOperationFixtureObserverService.StatusDeniedNotificationDeleteCleanupAuthority authority,
        RoleFixtureJournal.Snapshot committed)
    {
        Check(child);
        Require(authority is not null && StatusDeniedNotificationDeleteSelector(child.Selector) && !child.Restored &&
            child.ObjectPlan is { Restored: false } && prepared.Contains(child) &&
            child.Gate.CurrentCount == 1 && child.ObjectPlan.Busy == 0 &&
            !committed.Closing && committed.Idle &&
            authority.Validate(journal, committed, child.ObjectPlan, child) &&
            RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(committed, ReadPlan(child.Owner, child.Selector)));
        lock (plans)
        {
            if (deniedNotificationDeleteAuthorities.TryGetValue(child, out var retained))
                Require(ReferenceEquals(retained.Authority, authority) &&
                    RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(retained.Committed, committed));
            else deniedNotificationDeleteAuthorities.Add(child, (authority, FreezeDeniedNotificationDelete(committed)));
        }
    }

    private ManagementOperationFixtureObserverService.StatusDeniedNotificationDeleteCleanupAuthority?
        DeniedNotificationDeleteAuthority(Plan plan, RoleFixtureJournal.Snapshot image)
    {
        lock (plans)
        {
            Require(RoleFixtureJournal.StatusDeniedNotificationDeleteRoot(image) &&
                !deniedNotificationDeleteRevoked.ContainsKey(plan.Selector.Nonce));
            if (!image.Resources.Any(r => r.SelectedAttempted)) return null;
            Require(deniedNotificationDeleteAuthorities.TryGetValue(plan, out var retained));
            Require(!plan.Restored && plan.ObjectPlan is { Restored: false } &&
                retained.Authority.Validate(journal, image, plan.ObjectPlan, plan));
            return retained.Authority;
        }
    }

    private RoleFixtureJournal.Snapshot BeginDeniedNotificationDeleteFixture(Plan plan, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var preimage = FreezeDeniedNotificationDelete(ReadPlan(plan.Owner, plan.Selector));
        Require(!token.IsCancellationRequested && !caller.IsCancellationRequested && !closed && preimage.Idle &&
            !preimage.Resources.Any(r => r.SelectedAttempted) &&
            preimage.Resources.Single(r => r.Id == plan.ResourceId) is { DeleteAttempted: false } row &&
            (delete ? preimage.Closing && row.CreateAttempted && row.InvocationTerminated :
                !preimage.Closing && !row.CreateAttempted && !plan.Restored));
        Guid dispatch = Guid.NewGuid();
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with
            {
                CreateAttempted = r.CreateAttempted || !delete,
                DeleteAttempted = delete,
                InvocationTerminated = false,
                ActiveDispatch = dispatch,
                Absent = false
            } : r with { Absent = false }).ToArray()
        };
        var capability = new StatusDeniedNotificationDeleteFixtureAdmission(this);
        Require(deniedNotificationDeleteFixtureFacts.TryAdd(capability,
            new(plan, preimage, postimage, dispatch, delete, false,
                DeniedNotificationDeleteFixtureStage.Admission, [token, caller], [], null)));
        lock (plans) deniedNotificationDeleteAdmissions.Add(plan, capability);
        var committed = journal.BeginStatusDeniedNotificationDeleteFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, capability);
        Require(RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(postimage, committed));
        lock (plans) deniedNotificationDeleteAdmissions.Remove(plan);
        return FreezeDeniedNotificationDelete(committed);
    }

    private void RetainDeniedNotificationDeleteDrain(Plan plan, RoleFixtureJournal.Snapshot committed,
        Guid dispatch, bool delete, bool settled, CancellationToken token, CancellationToken caller, params Task[] tasks)
    {
        Require(tasks.Length != 0 && tasks.All(t => t.IsCompleted) &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = FreezeDeniedNotificationDelete(committed);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with
            { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch } : r).ToArray()
        };
        var drain = new StatusDeniedNotificationDeleteFixtureDrain(this);
        Require(deniedNotificationDeleteFixtureFacts.TryAdd(drain,
            new(plan, preimage, postimage, dispatch, delete, settled,
                DeniedNotificationDeleteFixtureStage.Drain, [token, caller], tasks.ToArray(), null)));
        lock (plans) deniedNotificationDeleteDrains.Add(plan, drain);
        // Exit publishes this candidate only after BOTH borrowers have left.
    }

    private bool RetryDeniedNotificationDeleteFixture(Plan plan)
    {
        StatusDeniedNotificationDeleteFixtureAdmission? admission;
        StatusDeniedNotificationDeleteFixtureDrain? drain;
        StatusDeniedNotificationDeleteAbsence? absence;
        lock (plans)
        {
            deniedNotificationDeleteAdmissions.TryGetValue(plan, out admission);
            deniedNotificationDeleteDrains.TryGetValue(plan, out drain);
            deniedNotificationDeleteAbsences.TryGetValue(plan, out absence);
        }
        if (admission is not null)
        {
            journal.BeginStatusDeniedNotificationDeleteFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, admission);
            lock (plans) deniedNotificationDeleteAdmissions.Remove(plan);
        }
        if (drain is not null)
        {
            Require(plan.Gate.CurrentCount == 1 && plan.ObjectPlan?.Busy == 0);
            journal.EndStatusDeniedNotificationDeleteFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, drain);
            lock (plans) deniedNotificationDeleteDrains.Remove(plan);
        }
        if (absence is not null) PersistDeniedNotificationDeleteAbsence(plan, absence);
        return admission is not null || drain is not null || absence is not null;
    }

    internal bool OwnsStatusDeniedNotificationDeleteRead(StatusDeniedNotificationDeleteReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return proof is not null && !closed && !deniedNotificationDeleteRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                StatusDeniedNotificationDeleteSelector(originalPlan.Selector) &&
                ReferenceEquals(originalPlan.Source, source) && ReferenceEquals(proof.Plan, originalPlan) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && !originalPlan.Restored && prepared.Contains(originalPlan) &&
                originalPlan.ObjectPlan is { Restored: false, Busy: 0 } && originalPlan.Gate.CurrentCount == 1 &&
                proof.Owner == originalPlan.Owner && proof.Selector == originalPlan.Selector &&
                proof.LeaseId == originalPlan.LeaseId && proof.SelectedDispatch == selectedDispatch &&
                deniedNotificationDeleteReads.TryGetValue(proof, out var facts) &&
                facts.Tokens.All(t => !t.IsCancellationRequested) && facts.Outer.IsCompletedSuccessfully &&
                ReferenceEquals(facts.Outer.Result.StatusDeniedDeleteRead, proof) &&
                (proof.Phase == StatusDeniedNotificationDeleteReadPhase.Baseline
                    ? selectedDispatch == Guid.Empty && proof is { HttpStatus: 200, Present: true, NativeState: "Succeeded" } &&
                        proof.NativeTask.IsCompletedSuccessfully && facts.Configuration is not null
                    : selectedDispatch != Guid.Empty && proof is { HttpStatus: 404, Present: false, NativeState: null } &&
                        proof.NativeTask.IsFaulted && facts.Configuration is null) &&
                (proof.Phase != StatusDeniedNotificationDeleteReadPhase.Cleanup
                    ? !ReadPlan(originalPlan.Owner, originalPlan.Selector).Closing :
                    RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(facts.Image,
                        ReadPlan(originalPlan.Owner, originalPlan.Selector)) &&
                    deniedNotificationDeleteAuthorities.TryGetValue(originalPlan, out var authority) &&
                    authority.Authority.Validate(journal, facts.Image, originalPlan.ObjectPlan, originalPlan));
    }

    internal ValueTask<Result> ReadStatusDeniedNotificationDeleteCleanupAsync(Plan originalPlan, Guid originalDispatch,
        CancellationToken token = default, CancellationToken originalCallerToken = default)
    {
        Check(originalPlan);
        Require(!originalPlan.Restored && originalDispatch != Guid.Empty);
        return RunDeniedNotificationDeleteRead(originalPlan, originalDispatch, StatusDeniedNotificationDeleteReadPhase.Cleanup,
            token, originalCallerToken);
    }

    // The returned Task<Result> is the actual outer observation task. Install
    // immutable membership after storage and borrowers drain, before completing
    // that task. Owns also checks its successful completion and result identity.
    private ValueTask<Result> RunDeniedNotificationDeleteRead(Plan plan, Guid dispatch,
        StatusDeniedNotificationDeleteReadPhase phase, CancellationToken token, CancellationToken caller)
    {
        Check(plan);
        token.ThrowIfCancellationRequested();
        caller.ThrowIfCancellationRequested();
        lock (plans) Require(!deniedNotificationDeleteAdmissions.ContainsKey(plan) &&
            !deniedNotificationDeleteDrains.ContainsKey(plan) && !deniedNotificationDeleteAbsences.ContainsKey(plan));
        if (phase == StatusDeniedNotificationDeleteReadPhase.Cleanup)
        {
            var image = ReadPlan(plan.Owner, plan.Selector);
            Require(image.Closing && image.Idle);
            _ = DeniedNotificationDeleteAuthority(plan, image);
            lock (plans)
                foreach (var retained in deniedNotificationDeleteReads)
                    if (ReferenceEquals(retained.Key.Plan, plan) && retained.Key.Phase == phase &&
                        retained.Key.SelectedDispatch == dispatch && retained.Value.Outer.IsCompletedSuccessfully &&
                        retained.Value.Tokens.All(t => !t.IsCancellationRequested) &&
                        RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(retained.Value.Image, image))
                        return new(retained.Value.Outer);
        }
        var completion = new TaskCompletionSource<Result>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (plans)
        {
            Require(!closed);
            deniedNotificationDeleteWork.Add(completion.Task);
        }
        _ = Complete();
        return new(completion.Task);

        async Task Complete()
        {
            Readback? read = null;
            Result? result = null;
            bool entered = false;
            CancellationToken deadlineToken = default, linkedToken = default;
            try
            {
                token.ThrowIfCancellationRequested();
                caller.ThrowIfCancellationRequested();
                Check(plan);
                var initial = ReadPlan(plan.Owner, plan.Selector);
                Require(StatusDeniedNotificationDeleteSelector(plan.Selector) &&
                    ownedVaultSource is not null &&
                    ownedVaultSource.MatchesStatusDeniedNotificationDeleteOperation(plan.Selector));
                if (phase == StatusDeniedNotificationDeleteReadPhase.Cleanup)
                {
                    Require(initial.Closing && initial.Idle);
                    _ = DeniedNotificationDeleteAuthority(plan, initial);
                    Require(initial.Resources.Single(r => r.Id == plan.ResourceId) is { ActiveDispatch: var active } &&
                        active == Guid.Empty);
                    if (initial.Resources.Any(r => r.SelectedAttempted))
                        lock (plans) Require(dispatch != Guid.Empty && deniedNotificationDeleteReads.Any(p =>
                            ReferenceEquals(p.Key.Plan, plan) && p.Key.Phase == StatusDeniedNotificationDeleteReadPhase.Selected &&
                            p.Key.SelectedDispatch == dispatch && p.Key.NativeTask.IsFaulted &&
                            p.Value.Outer.IsCompletedSuccessfully));
                }
                else
                {
                    lock (plans) Require(prepared.Contains(plan));
                    Require(!plan.Restored && !initial.Closing &&
                        plan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active });
                    var row = initial.Resources.Single(r => r.Id == plan.ResourceId);
                    Require(phase == StatusDeniedNotificationDeleteReadPhase.Baseline
                        ? dispatch == Guid.Empty && initial.Idle && row is { SelectedAttempted: false, DeleteAttempted: false, CreateAttempted: true, InvocationTerminated: true }
                        : dispatch != Guid.Empty && row is { SelectedAttempted: true, DeleteAttempted: false, CreateAttempted: true, InvocationTerminated: true } &&
                            row.ActiveDispatch == dispatch &&
                            initial.Resources.Where(r => r.Id != plan.ResourceId).All(r => r.ActiveDispatch == Guid.Empty));
                }
                long stage = phase == StatusDeniedNotificationDeleteReadPhase.Cleanup ? initial.Revision : 0;
                lock (plans)
                {
                    if (phase != StatusDeniedNotificationDeleteReadPhase.Cleanup &&
                        !deniedNotificationDeleteSlots.Add((plan, phase, stage)))
                    {
                        RevokeDeniedNotificationDelete(plan.Selector);
                        throw Failure();
                    }
                }
                entered = Enter(plan);
                Require(entered);
                using (var deadline = new CancellationTokenSource(limits.Timeout, time))
                using (var linked = CancellationTokenSource.CreateLinkedTokenSource(token, caller, deadline.Token))
                {
                    deadlineToken = deadline.Token;
                    linkedToken = linked.Token;
                    read = await Read(plan, linked.Token, () =>
                    {
                        Require(RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(initial, ReadPlan(plan.Owner, plan.Selector)));
                        token.ThrowIfCancellationRequested();
                        caller.ThrowIfCancellationRequested();
                    }, dispatch, caller, deniedDeletePhase: phase).ConfigureAwait(false);
                    linked.Token.ThrowIfCancellationRequested();
                    Require(read.Drained && read.ActualTask is { IsCompleted: true } &&
                        RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(initial, ReadPlan(plan.Owner, plan.Selector)));
                    result = new()
                    {
                        State = phase == StatusDeniedNotificationDeleteReadPhase.Baseline ? State.Ready :
                            phase == StatusDeniedNotificationDeleteReadPhase.Selected ? State.Pending : State.Closing,
                        Journal = initial,
                        Receipts = plan.Receipts,
                        Present = read.Present,
                        Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                        NativeState = read.NativeState,
                        ObservedAt = time.GetUtcNow(),
                        SelectedPlan = plan,
                        SelectedDispatch = dispatch,
                        StatusDeniedDeleteRead = read.StatusDeniedDeleteRead
                    };
                }
                read.Dispose();
                entered = false;
                Exit(plan);
                lock (plans)
                {
                    Require(plan.Gate.CurrentCount == 1 && plan.ObjectPlan?.Busy == 0 &&
                        !token.IsCancellationRequested && !caller.IsCancellationRequested &&
                        !deadlineToken.IsCancellationRequested && !linkedToken.IsCancellationRequested &&
                        !closed && !deniedNotificationDeleteRevoked.ContainsKey(plan.Selector.Nonce) &&
                        RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(initial, ReadPlan(plan.Owner, plan.Selector)));
                    if (result.StatusDeniedDeleteRead is { } proof)
                        deniedNotificationDeleteReads.Add(proof,
                            new(completion.Task, FreezeDeniedNotificationDelete(initial),
                                [token, caller, deadlineToken, linkedToken],
                                result.Configuration is null ? null : Copy(result.Configuration)));
                    completion.SetResult(result);
                }
            }
            catch (Exception exception)
            {
                Exception failure = exception;
                try { result?.Dispose(); }
                catch (Exception disposalException) { failure = disposalException; }
                if (entered)
                {
                    try
                    {
                        try { read?.Dispose(); }
                        finally { Exit(plan); }
                    }
                    catch (Exception drainException) { failure = drainException; }
                }
                if (failure is OperationCanceledException) completion.TrySetCanceled(token.IsCancellationRequested ? token : caller);
                else completion.TrySetException(failure);
            }
            finally { lock (plans) deniedNotificationDeleteWork.Remove(completion.Task); }
        }
    }

    private RoleFixtureJournal.Snapshot PersistDeniedNotificationDeleteAbsence(Plan plan,
        StatusDeniedNotificationDeleteAbsence absence)
    {
        var committed = journal.RecordStatusDeniedNotificationDeleteAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
        Require(RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(absence.Postimage, committed));
        ownedVaultSource!.RetainStatusDeniedNotificationDeleteAbsence(plan.ObjectPlan!, absence, committed);
        lock (plans) deniedNotificationDeleteAbsences.Remove(plan);
        return committed;
    }

    private RoleFixtureJournal.Snapshot RecordDeniedNotificationDeleteAbsence(Plan plan, Result read,
        CancellationToken token, CancellationToken caller)
    {
        var proof = read.StatusDeniedDeleteRead ?? throw Failure();
        DeniedNotificationDeleteReadFacts? retained;
        lock (plans) Require(deniedNotificationDeleteReads.TryGetValue(proof, out retained));
        Require(proof.Phase == StatusDeniedNotificationDeleteReadPhase.Cleanup &&
            read is { Present: false, Configuration: null } && proof.NativeTask.IsFaulted &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested &&
            retained.Outer.IsCompletedSuccessfully && plan.Gate.CurrentCount == 1 && plan.ObjectPlan?.Busy == 0);
        var preimage = FreezeDeniedNotificationDelete(retained.Image);
        Require(preimage.Closing && preimage.Idle &&
            RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(preimage, read.Journal) &&
            RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(preimage, ReadPlan(plan.Owner, plan.Selector)));
        var authority = DeniedNotificationDeleteAuthority(plan, preimage);
        var postimage = preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? preimage : preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        var absence = new StatusDeniedNotificationDeleteAbsence(this);
        Require(deniedNotificationDeleteFixtureFacts.TryAdd(absence,
            new(plan, preimage, postimage, Guid.Empty, false, false, DeniedNotificationDeleteFixtureStage.Absence,
                [.. retained.Tokens, token, caller], [proof.NativeTask, retained.Outer], authority)));
        lock (plans) deniedNotificationDeleteAbsences.Add(plan, absence);
        return PersistDeniedNotificationDeleteAbsence(plan, absence);
    }

    private async ValueTask<Result> ProvisionDeniedNotificationDelete(Plan plan, CancellationToken token,
        CancellationToken caller)
    {
        token.ThrowIfCancellationRequested();
        caller.ThrowIfCancellationRequested();
        Check(plan);
        Require(!plan.Restored && plan.Consumed == 0 && plan.Preparation == Preparation.Present &&
            ownedVaultSource is not null && ownedVaultSource.MatchesStatusDeniedNotificationDeleteOperation(plan.Selector));
        if (!Enter(plan, preparation: true)) return Finish(State.Pending, plan);
        State outcome;
        try
        {
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, caller, deadline.Token);
            Require(Interlocked.CompareExchange(ref plan.Consumed, 1, 0) == 0);
            var image = ReadPlan(plan.Owner, plan.Selector);
            Require(!image.Closing && image.Idle && image.Resources.Single(r => r.Id == plan.ResourceId) is
            { CreateAttempted: false, DeleteAttempted: false, SelectedAttempted: false, Absent: false });
            using var before = await Read(plan, linked.Token, caller: caller).ConfigureAwait(false);
            Require(!before.Present);
            outcome = await Mutate(plan, false, linked.Token, caller).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            token.ThrowIfCancellationRequested();
            caller.ThrowIfCancellationRequested();
            outcome = FailureState(exception);
        }
        finally { Exit(plan); }
        if (outcome != State.Ready) return Finish(outcome, plan);
        if (!Enter(plan)) return Finish(State.Pending, plan);
        try
        {
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, caller, deadline.Token);
            using var read = await Read(plan, linked.Token, caller: caller).ConfigureAwait(false);
            var image = ReadPlan(plan.Owner, plan.Selector);
            Require(!image.Closing && image.Idle && read is { Present: true, Owned: true, Succeeded: true, Configuration: not null } &&
                SameConfiguration(read.Configuration, baseline));
            lock (plans) prepared.Add(plan);
            return new()
            {
                State = State.Ready,
                Journal = image,
                Receipts = plan.Receipts,
                Present = true,
                Configuration = Copy(read.Configuration),
                ObservedAt = time.GetUtcNow()
            };
        }
        finally { Exit(plan); }
    }

    private async Task<State> MutateDeniedNotificationDelete(Plan plan, bool delete,
        CancellationToken token, CancellationToken caller)
    {
        var committed = BeginDeniedNotificationDeleteFixture(plan, delete, token, caller);
        Guid dispatch = committed.Resources.Single(r => r.Id == plan.ResourceId).ActiveDispatch;
        var receipt = new Receipt(delete ? Action.DeleteSubscription : Action.CreateSubscription) { Dispatch = dispatch };
        lock (plan.History) plan.History.Add(receipt);
        using var boundary = new BoundaryTransport(setup.Transport, plan, limits,
            delete ? RequestMethod.Delete : RequestMethod.Put, () =>
            {
                token.ThrowIfCancellationRequested();
                caller.ThrowIfCancellationRequested();
                Require(!closed && RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(committed,
                    ReadPlan(plan.Owner, plan.Selector)));
            }, () => Presence(plan));
        receipt.Boundary = boundary;
        Task? native = null;
        Operation? operation = null;
        List<Task> actualTasks = [];
        bool settled = false;
        State outcome = State.Uncertain;
        try
        {
            var client = Client(setup, boundary);
            if (delete)
            {
                var task = client.GetEventSubscriptionResource(new(plan.ResourceId)).DeleteAsync(WaitUntil.Started, token);
                actualTasks.Add(native = task);
                receipt.DeleteTask = task;
                operation = await task.ConfigureAwait(false);
            }
            else
            {
                var data = new EventGridSubscriptionData { Destination = Destination(), Filter = Filter() };
                data.Labels.Add(Label(plan));
                var task = client.GetEventSubscriptions(new(plan.Scope.Vault.ExportResourceId()))
                    .CreateOrUpdateAsync(WaitUntil.Started, plan.Scope.SubscriptionName, data, token);
                actualTasks.Add(native = task);
                receipt.CreateTask = task;
                var created = await task.ConfigureAwait(false);
                operation = created;
                if (created.HasCompleted)
                {
                    Require(created.HasValue);
                    ValidateNative(plan, created.Value.Data, boundary);
                }
            }
            receipt.NativeOperation = operation;
            Require(boundary.Valid && boundary.Status is 200 or 201 or 204);
            if (!operation.HasCompleted)
            {
                boundary.BeginStatus();
                for (int step = 0; step < 2; step++)
                {
                    var status = operation.UpdateStatusAsync(token).AsTask();
                    actualTasks.Add(status);
                    receipt.StatusTask = status;
                    using var response = await status.ConfigureAwait(false);
                    if (boundary.StatusSent || operation.HasCompleted) break;
                }
            }
            if (!delete && operation is ArmOperation<EventSubscriptionResource> createdOperation)
            {
                Require(createdOperation.HasCompleted && createdOperation.HasValue);
                ValidateNative(plan, createdOperation.Value.Data, boundary);
            }
            token.ThrowIfCancellationRequested();
            caller.ThrowIfCancellationRequested();
            settled = native.IsCompletedSuccessfully && actualTasks.All(t => t.IsCompletedSuccessfully) &&
                operation.HasCompleted && boundary.Valid && !boundary.HasAsync &&
                (delete ? boundary.Status is 200 or 204 : boundary.Status is 200 or 201 && boundary.Succeeded);
            outcome = settled ? State.Ready : State.Pending;
        }
        catch (Exception exception)
        {
            outcome = FailureState(exception);
        }
        finally
        {
            // Local task references, not the mutable receipt, own drain and
            // settlement. Raw storage disposal follows every actual native task.
            try { boundary.ClearBuffers(); }
            finally
            {
                receipt.HttpStatus = boundary.Status;
                receipt.Terminated = true;
                settled &= boundary.FixtureDrainComplete;
                receipt.RemoteSettled = settled;
                receipt.Outcome = outcome;
                if (native is { IsCompleted: true } && boundary.FixtureDrainComplete &&
                    !token.IsCancellationRequested && !caller.IsCancellationRequested && !closed)
                    RetainDeniedNotificationDeleteDrain(plan, committed, dispatch, delete, settled,
                        token, caller, actualTasks.ToArray());
                else journal.EndDispatch(plan.Owner, plan.Selector, plan.ResourceId, dispatch, nativeSettled: false);
            }
        }
        token.ThrowIfCancellationRequested();
        caller.ThrowIfCancellationRequested();
        return settled ? State.Ready : outcome;
    }

    private async ValueTask<Result> ReleaseDeniedNotificationDelete(Plan plan, CancellationToken token,
        CancellationToken caller, bool allowSetupDelete)
    {
        token.ThrowIfCancellationRequested();
        caller.ThrowIfCancellationRequested();
        Check(plan);
        if (RetryDeniedNotificationDeleteFixture(plan)) return Finish(State.Closing, plan);
        var image = ReadPlan(plan.Owner, plan.Selector);
        Require(image.Closing);
        if (!image.Idle) return Finish(State.Pending, plan);
        _ = DeniedNotificationDeleteAuthority(plan, image);
        Guid dispatch = Guid.Empty;
        if (image.Resources.Any(r => r.SelectedAttempted))
        {
            lock (plans)
                dispatch = deniedNotificationDeleteReads.Keys.Single(p => ReferenceEquals(p.Plan, plan) &&
                    p.Phase == StatusDeniedNotificationDeleteReadPhase.Selected).SelectedDispatch;
        }
        using var observed = await RunDeniedNotificationDeleteRead(plan, dispatch,
            StatusDeniedNotificationDeleteReadPhase.Cleanup, token, caller).ConfigureAwait(false);
        if (observed.Present == false)
        {
            var committed = RecordDeniedNotificationDeleteAbsence(plan, observed, token, caller);
            return new()
            {
                State = State.Closing,
                Journal = committed,
                Receipts = plan.Receipts,
                Present = false,
                ObservedAt = time.GetUtcNow()
            };
        }
        // Selection consumed the only child DELETE. Reappearance cannot grant
        // another one, even when its name/label looks owned.
        var row = ReadPlan(plan.Owner, plan.Selector).Resources.Single(r => r.Id == plan.ResourceId);
        if (!allowSetupDelete || row.SelectedAttempted || row.DeleteAttempted ||
            !row.CreateAttempted || !row.InvocationTerminated) return Finish(State.Uncertain, plan, true);
        if (!Enter(plan)) return Finish(State.Pending, plan);
        State outcome;
        try
        {
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, caller, deadline.Token);
            outcome = await Mutate(plan, true, linked.Token, caller).ConfigureAwait(false);
        }
        finally { Exit(plan); }
        if (outcome != State.Ready) return Finish(outcome, plan);
        // A successful separately journaled setup DELETE changed the stage.
        // Its own fresh absence is not the pre-mutation observation.
        using var absence = await RunDeniedNotificationDeleteRead(plan, Guid.Empty,
            StatusDeniedNotificationDeleteReadPhase.Cleanup, token, caller).ConfigureAwait(false);
        if (absence.Present != false) return Finish(State.Uncertain, plan, absence.Present);
        return new()
        {
            State = State.Closing,
            Journal = RecordDeniedNotificationDeleteAbsence(plan, absence, token, caller),
            Receipts = plan.Receipts,
            Present = false,
            ObservedAt = time.GetUtcNow()
        };
    }

    private readonly RoleFixtureJournal journal;
    private readonly HostScope host;
    private readonly Authority setup, observer;
    private readonly Limits limits;
    private readonly TimeProvider time;
    private readonly NotificationConfiguration? baselineConfiguration;
    private NotificationConfiguration baseline => baselineConfiguration ?? throw Failure();
    private readonly VaultFixtureProvisioner? ownedVaultSource;
    private readonly object source = new();
    private readonly Dictionary<(Guid Nonce, string Id), Plan> plans = [];
    private readonly HashSet<Plan> prepared = [];
    private readonly HashSet<StatusNotificationDeleteReadProof> statusDeleteReads = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<StatusNotificationDeleteIndependentReadProof> statusDeleteIndependentReads =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationUpdateIndependentReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusUpdateIndependentPending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationUpdateIndependentReadProof, CancellationToken[]> statusUpdateIndependentTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationUpdateIndependentReadProof, NotificationConfiguration> statusUpdateIndependentReads =
        new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusDeniedNotificationUpdateReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusDeniedUpdatePending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusDeniedNotificationUpdateReadProof, CancellationToken[]> statusDeniedUpdateTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusDeniedNotificationUpdateReadProof, NotificationConfiguration> statusDeniedUpdateReads =
        new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusDeniedNotificationUpdateReadProof, Task> statusDeniedUpdateOuterTasks = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<(Plan Plan, StatusDeniedNotificationUpdateReadPhase Phase)> statusDeniedUpdateSlots = [];
    private readonly Dictionary<Plan, StatusDeniedNotificationUpdateAbsence> deniedNotificationUpdateAbsencePending = new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusUnknownPending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateReadProof, CancellationToken[]> statusUnknownTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateReadProof, NotificationConfiguration> statusUnknownReads =
        new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateReadProof, Task> statusUnknownOuterTasks = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<(Plan Plan, StatusUnknownNotificationUpdateReadPhase Phase)> statusUnknownSlots = [];
    private readonly Dictionary<Plan, StatusUnknownNotificationUpdateAbsence> unknownNotificationUpdateAbsencePending = new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateIndependentReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusUnknownIndependentPending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateIndependentReadProof, CancellationToken[]> statusUnknownIndependentTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateIndependentReadProof, NotificationConfiguration> statusUnknownIndependentReads =
        new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateIndependentReadProof, Task> statusUnknownIndependentOuterTasks = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<(Plan Plan, StatusUnknownNotificationUpdateIndependentReadPhase Phase)> statusUnknownIndependentSlots = [];
    private readonly Dictionary<Plan, StatusUnknownNotificationUpdateIndependentAbsence> unknownNotificationUpdateIndependentAbsencePending = new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateCancellationReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusUnknownCancellationPending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateCancellationReadProof, CancellationToken[]> statusUnknownCancellationTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusUnknownNotificationUpdateCancellationReadProof, NotificationConfiguration> statusUnknownCancellationReads =
        new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusUnknownNotificationUpdateCancellationReadProof, Task> statusUnknownCancellationOuterTasks = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<(Plan Plan, StatusUnknownNotificationUpdateCancellationReadPhase Phase)> statusUnknownCancellationSlots = [];
    private readonly Dictionary<Plan, StatusUnknownNotificationUpdateCancellationAbsence> unknownNotificationUpdateCancellationAbsencePending = new(ReferenceEqualityComparer.Instance);

    private readonly Dictionary<StatusNotificationCreateIndependentReadProof, (NotificationConfiguration Configuration, CancellationToken[] Tokens)>
        statusCreateIndependentPending = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationCreateIndependentReadProof, CancellationToken[]> statusCreateIndependentTokens =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationCreateIndependentReadProof, NotificationConfiguration> statusCreateIndependentReads =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationUpdateReadProof, NotificationConfiguration> statusUpdateReads =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<StatusNotificationCreateReadProof, NotificationConfiguration?> statusCreateReads =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, ExclusiveCreationDeclaration> exclusivePlans = new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<ExclusiveCreationRegistration,
        (Plan Plan, RoleFixtureJournal.NotificationAbsentCreateState State, IReadOnlyList<RoleFixtureJournal.Resource> Rows)>
        exclusiveRegistrations = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, ManagementOperationNativeCapture.StatusNotificationCreateCancellationStartProof>
        exclusiveStarts = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<Plan, (ManagementOperationNativeCapture Capture,
        ManagementOperationNativeCapture.Window Window, ManagementOperationNativeCapture.Binding Binding,
        StatusNotificationCreateReadProof Baseline, Guid Dispatch)> exclusiveDispatches = new(ReferenceEqualityComparer.Instance);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, VaultFixtureProvisioner.Plan> ownedRoots = new();
    private Task? disposal;
    private bool closed;

    internal NotificationFixtureProvisioner(RoleFixtureJournal journal, HostScope host,
        NotificationConfiguration configuration, Authority setup, Authority observer,
        Limits limits, TimeProvider? time = null, VaultFixtureProvisioner? ownedVaultSource = null)
        : this(journal, host, configuration, setup, observer, limits, time, ownedVaultSource, cleanup: false) { }

    private NotificationFixtureProvisioner(RoleFixtureJournal journal, HostScope host,
        NotificationConfiguration? configuration, Authority setup, Authority observer,
        Limits limits, TimeProvider? time, VaultFixtureProvisioner? ownedVaultSource, bool cleanup)
    {
        Require(journal is not null && host is not null && host.Vault is not null &&
            host.ExclusiveFixtureVault && (cleanup || host.HttpsWebhookReady) &&
            setup is not null && observer is not null && setup.Credential is not null &&
            observer.Credential is not null && setup.Transport is not null && observer.Transport is not null &&
            !ReferenceEquals(setup.Credential, observer.Credential) &&
            !ReferenceEquals(setup.Transport, observer.Transport) && (cleanup || configuration is not null) &&
            (ownedVaultSource is null || ReferenceEquals(journal, ownedVaultSource.Journal)) &&
            limits is not null && limits.MaximumResponseBytes is >= 1024 and <= 16 * 1024 * 1024 &&
            limits.MaximumRequestBytes is >= 1024 and <= 1024 * 1024 &&
            limits.MaximumRowBytes is >= 1024 && limits.MaximumRowBytes <= limits.MaximumResponseBytes &&
            limits.MaximumDepth is >= 4 and <= 32 && limits.MaximumHeaders is >= 1 and <= 128 &&
            limits.MaximumHeaderBytes is >= 128 and <= 64 * 1024 &&
            limits.Timeout > TimeSpan.Zero && limits.Timeout <= TimeSpan.FromMinutes(2));
        baselineConfiguration = configuration is null ? null : Copy(configuration);
        this.ownedVaultSource = ownedVaultSource;
        this.journal = journal;
        this.host = host;
        this.setup = setup;
        this.observer = observer;
        this.limits = limits;
        this.time = time ?? TimeProvider.System;
    }

    internal Plan PlanFixture(string owner, FixtureSelector selector, Preparation preparation)
    {
        Require(ownedVaultSource is null && baselineConfiguration is not null && Enum.IsDefined(preparation) &&
            !((StatusNotificationUpdateIndependentSelector(selector) || StatusDeniedNotificationUpdateSelector(selector) || StatusDeniedNotificationDeleteSelector(selector) || StatusUnknownNotificationUpdateSelector(selector) || StatusUnknownNotificationUpdateIndependentSelector(selector) || StatusUnknownNotificationUpdateCancellationSelector(selector)) || StatusNotificationCreateIndependentSelector(selector)));
        lock (plans)
        {
            Require(!closed);
            var scope = new NotificationScope(host.Vault, "skn-" + Guid.NewGuid().ToString("N"));
            string id = host.Vault.ExportResourceId() + "/providers/" + ResourceType + "/" + scope.SubscriptionName;
            // Both coordinates are durable before even the preflight GET.
            var snapshot = journal.Prepare(owner, selector,
                [new(id, false), new(host.Vault.ExportResourceId(), true)]);
            var plan = new Plan(source, owner, selector, snapshot.LeaseId, scope, preparation, manifest: snapshot.Resources);
            plans.Add((selector.Nonce, id), plan);
            return plan;
        }
    }

    internal Plan PlanDeclaredSubscription(VaultFixtureProvisioner.Plan originalParent, string notificationName,
        Preparation preparation)
    {
        lock (plans)
        {
            Require(!closed && baselineConfiguration is not null && ownedVaultSource is not null && Enum.IsDefined(preparation));
            Require(ownedVaultSource.StatusDeniedNotificationDeleteProfile == StatusDeniedNotificationDeleteSelector(originalParent.Selector));
            if (StatusDeniedNotificationDeleteSelector(originalParent.Selector))
            {
                Require(ownedVaultSource.MatchesStatusDeniedNotificationDeleteOperation(originalParent.Selector) &&
                    baseline.EventTypes.SequenceEqual([VaultNotificationEvent.SecretNearExpiry]) &&
                    baseline.DeliveryAttributes.Count == 0);
                var endpoint = new Uri(baseline.Endpoint.Reveal(), UriKind.Absolute);
                Require(endpoint.Scheme == "https" && endpoint.UserInfo.Length == 0 && endpoint.Fragment.Length == 0);
            }
            Require(!((StatusNotificationUpdateIndependentSelector(originalParent.Selector) || StatusDeniedNotificationUpdateSelector(originalParent.Selector) || StatusDeniedNotificationDeleteSelector(originalParent.Selector) || StatusUnknownNotificationUpdateSelector(originalParent.Selector) || StatusUnknownNotificationUpdateIndependentSelector(originalParent.Selector) || StatusUnknownNotificationUpdateCancellationSelector(originalParent.Selector)) || StatusNotificationCreateIndependentSelector(originalParent.Selector)) ||
                preparation == Preparation.Present && originalParent.Preparation == VaultFixtureProvisioner.Preparation.Active &&
                !originalParent.Restored && !originalParent.SeedCanary && originalParent.PolicyChildren.Count == 0 &&
                originalParent.OwnedNotificationNames.Count == 1 && originalParent.PrivateEndpoint is null);
            ownedVaultSource.BindNotification(originalParent, journal, host.Vault, notificationName);
            var scope = new NotificationScope(host.Vault, notificationName);
            var plan = new Plan(source, originalParent.Owner, originalParent.Selector, originalParent.LeaseId,
                scope, preparation, objectPlan: originalParent, manifest: originalParent.Manifest);
            ownedRoots[originalParent.Selector.Nonce] = originalParent;
            plans.Add((plan.Selector.Nonce, plan.ResourceId), plan);
            return plan;
        }
    }

    internal void DeclareAbsentCreation(Plan plan, ExclusiveCreationDeclaration declaration)
    {
        lock (plans)
        {
            Check(plan);
            Require(declaration is { ContinuousWriterExclusion: true } && declaration.NamespaceEpoch != Guid.Empty &&
                plan is { Restored: false, Consumed: 0, Preparation: Preparation.Absent, ObjectPlan: not null } &&
                StatusNotificationCreateCancellationSelector(plan.Selector) && !exclusivePlans.ContainsKey(plan));
            var snapshot = ReadPlan(plan.Owner, plan.Selector);
            Require(RoleFixtureJournal.StatusNotificationCreateRoot(snapshot) && !snapshot.Closing &&
                snapshot.NotificationAbsentCreate is null && snapshot.Resources.All(r =>
                    !r.CreateAttempted && !r.SelectedAttempted && !r.DeleteAttempted &&
                    !r.InvocationTerminated && !r.Absent && r.ActiveDispatch == Guid.Empty));
            var state = new RoleFixtureJournal.NotificationAbsentCreateState(1, declaration.NamespaceEpoch,
                plan.ObjectPlan.VaultId, plan.ResourceId);
            var registration = new ExclusiveCreationRegistration(this);
            Require(exclusiveRegistrations.TryAdd(registration,
                (plan, state, Array.AsReadOnly(snapshot.Resources.ToArray()))));
            journal.DeclareNotificationAbsentCreate(plan.Owner, plan.Selector, plan.LeaseId, registration);
            exclusivePlans.Add(plan, declaration);
        }
    }

    internal bool OwnsExclusiveCreation(Plan plan, RoleFixtureJournal.Snapshot snapshot)
    {
        lock (plans)
            return !closed && ReferenceEquals(plan.Source, source) &&
                plans.TryGetValue((plan.Selector.Nonce, plan.ResourceId), out var retained) &&
                ReferenceEquals(retained, plan) && exclusivePlans.TryGetValue(plan, out var declaration) &&
                snapshot.NotificationAbsentCreate is { ContractVersion: 1 } state &&
                state.NamespaceEpoch == declaration.NamespaceEpoch && declaration.ContinuousWriterExclusion &&
                snapshot.Owner == plan.Owner && snapshot.Selector == plan.Selector && snapshot.LeaseId == plan.LeaseId &&
                state.ChildId == plan.ResourceId && state.ParentId == plan.ObjectPlan?.VaultId;
    }

    internal void BindAbsentCreationStart(Plan plan, StatusNotificationCreateReadProof baseline,
        ManagementOperationNativeCapture capture, ManagementOperationNativeCapture.Window window,
        ManagementOperationNativeCapture.Binding binding, VaultAdministration client, NotificationScope scope,
        ManagementReceipt receipt, Task startTask, ManagementOperation handle)
    {
        Require(OwnsStatusNotificationCreateRead(baseline, plan, Guid.Empty) && !baseline.Present);
        Require(capture.TryGetStatusNotificationCreateCancellationStart(window, binding, client, scope, receipt,
            startTask, handle, out var start));
        lock (plans)
        {
            var snapshot = ReadPlan(plan.Owner, plan.Selector);
            Require(OwnsExclusiveCreation(plan, snapshot) && snapshot.NotificationAbsentCreate is { } state &&
                exclusiveDispatches.TryGetValue(plan, out var original) &&
                ReferenceEquals(original.Capture, capture) && ReferenceEquals(original.Window, window) &&
                ReferenceEquals(original.Binding, binding) && ReferenceEquals(original.Baseline, baseline) &&
                original.Dispatch == state.InvocationDispatch &&
                state.InvocationDispatch != Guid.Empty && state.InvocationDispatch == start.SelectedDispatch &&
                state.SettledDispatch == Guid.Empty && start.NamespaceEpoch == state.NamespaceEpoch &&
                state.BaselineSha256 == ReadDigest(baseline) && !exclusiveStarts.ContainsKey(plan));
            exclusiveStarts.Add(plan, start);
        }
    }

    internal RoleFixtureJournal.NotificationAbsentCreateState BindAbsentCreationDispatch(Plan plan,
        StatusNotificationCreateReadProof baseline, Guid dispatch, ManagementOperationNativeCapture capture,
        ManagementOperationNativeCapture.Window window, ManagementOperationNativeCapture.Binding binding)
    {
        Require(OwnsStatusNotificationCreateRead(baseline, plan, Guid.Empty) &&
            baseline is { Present: false, HttpStatus: 404 } && baseline.NativeTask.IsFaulted);
        lock (plans)
        {
            var snapshot = ReadPlan(plan.Owner, plan.Selector);
            var creation = snapshot.NotificationAbsentCreate ?? throw Failure();
            Require(OwnsExclusiveCreation(plan, snapshot) && !snapshot.Closing &&
                dispatch != Guid.Empty &&
                creation.InvocationDispatch == dispatch && creation.SettledDispatch == Guid.Empty &&
                creation.BaselineSha256 == ReadDigest(baseline) &&
                snapshot.Resources.Single(r => r.Id == plan.ResourceId) is
                {
                    SelectedAttempted: true, CreateAttempted: true, InvocationTerminated: false,
                    DeleteAttempted: false, Absent: false
                } child && child.ActiveDispatch == dispatch &&
                !exclusiveDispatches.ContainsKey(plan));
            exclusiveDispatches.Add(plan, (capture, window, binding, baseline, dispatch));
            return creation;
        }
    }

    internal static string ReadDigest(StatusNotificationCreateReadProof proof) =>
        Digest(proof.RequestSha256, proof.ResponseSha256, proof.NativeRequestId,
            proof.HttpStatus.ToString(CultureInfo.InvariantCulture), proof.Present ? "present" : "absent",
            proof.NativeState ?? "", proof.SelectedDispatch.ToString("D"));

    internal static string Digest(params string[] values)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(values);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    // This profile admits known empty mappings only.
    internal static string ConfigurationDigest(NotificationConfiguration configuration) =>
        Digest(configuration.Endpoint.Reveal(),
            string.Join(",", configuration.EventTypes.Order().Select(e => e.ToString())),
            configuration.DeliveryAttributes.Count == 0 ? "empty" : throw Failure());

    internal static NotificationFixtureProvisioner ForOwnedCleanup(VaultFixtureProvisioner vaultSource,
        string owner, FixtureSelector selector, Authority setup, Authority observer, Limits limits, TimeProvider? time = null,
        ExclusiveCreationDeclaration? exclusiveCreation = null)
    {
        Require(vaultSource is not null);
        Require(vaultSource.StatusDeniedNotificationDeleteProfile == StatusDeniedNotificationDeleteSelector(selector));
        Require(!StatusDeniedNotificationDeleteSelector(selector) ||
            vaultSource.MatchesStatusDeniedNotificationDeleteOperation(selector));
        Require(!StatusDeniedNotificationUpdateSelector(selector) ||
            vaultSource.MatchesStatusDeniedNotificationOperation(selector));
        // An empty close tombstone has no vault coordinates. Its caller handles
        // it directly; never invent a dummy vault or a replacement topology.
        var parent = vaultSource.OpenCleanupPlan(owner, selector);
        var scope = vaultSource.Scope(parent);
        Require(parent.OwnedNotificationNames.Count != 0);
        var snapshot = vaultSource.Journal.Read(owner, selector);
        if (snapshot.NotificationAbsentCreate is { } absent)
            Require(exclusiveCreation is { ContinuousWriterExclusion: true } &&
                exclusiveCreation.NamespaceEpoch == absent.NamespaceEpoch);
        var source = new NotificationFixtureProvisioner(vaultSource.Journal, new(scope, true, false),
            null, setup, observer, limits, time, vaultSource, cleanup: true);
        Require(source.ownedRoots.TryAdd(selector.Nonce, parent));
        foreach (string name in parent.OwnedNotificationNames)
        {
            var plan = new Plan(source.source, owner, selector, parent.LeaseId, new(scope, name),
                Preparation.Absent, restored: true, objectPlan: parent, manifest: parent.Manifest)
            { Consumed = 1 };
            source.plans.Add((selector.Nonce, plan.ResourceId), plan);
            if (snapshot.NotificationAbsentCreate is not null)
                source.exclusivePlans.Add(plan, exclusiveCreation!);
        }
        return source;
    }

    internal RoleFixtureJournal.Snapshot CloseSelectedRoot(string owner, FixtureSelector selector)
    {
        Require((ownedVaultSource?.StatusDeniedNotificationDeleteProfile == true) == StatusDeniedNotificationDeleteSelector(selector));
        if (StatusDeniedNotificationDeleteSelector(selector))
        {
            Plan[] retained;
            lock (plans) retained = plans.Values.Where(p => p.Owner == owner && p.Selector == selector).ToArray();
            foreach (var plan in retained) RetryDeniedNotificationDeleteFixture(plan);
        }
        return journal.Close(owner, selector, snapshot => snapshot.Resources.Length == 0 || MatchesHost(snapshot));
    }

    internal bool OwnsStatusNotificationDeleteRead(StatusNotificationDeleteReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && proof is not null && statusDeleteReads.Contains(proof) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompleted &&
                StatusNotificationDeleteCancellationSelector(originalPlan.Selector);
    }

    internal bool OwnsStatusNotificationDeleteIndependentRead(StatusNotificationDeleteIndependentReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && proof is not null && statusDeleteIndependentReads.Contains(proof) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompleted &&
                StatusNotificationDeleteIndependentSelector(originalPlan.Selector);
    }

    internal bool OwnsStatusNotificationUpdateRead(StatusNotificationUpdateReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && proof is not null && statusUpdateReads.ContainsKey(proof) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                StatusNotificationUpdateCancellationSelector(originalPlan.Selector);
    }

    internal bool OwnsStatusNotificationUpdateIndependentRead(StatusNotificationUpdateIndependentReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !notificationUpdateRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusUpdateIndependentReads.ContainsKey(proof) &&
                statusUpdateIndependentTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                StatusNotificationUpdateIndependentSelector(originalPlan.Selector);
    }


    internal bool OwnsStatusDeniedNotificationUpdateRead(StatusDeniedNotificationUpdateReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !deniedNotificationUpdateRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusDeniedUpdateReads.ContainsKey(proof) &&
                statusDeniedUpdateTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                statusDeniedUpdateOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully &&
                proof.NativeState == "Succeeded" &&
                (proof.Phase == StatusDeniedNotificationUpdateReadPhase.Baseline ? selectedDispatch == Guid.Empty : selectedDispatch != Guid.Empty) &&
                StatusDeniedNotificationUpdateSelector(originalPlan.Selector);
    }


    internal bool OwnsStatusUnknownNotificationUpdateRead(StatusUnknownNotificationUpdateReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !unknownNotificationUpdateRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusUnknownReads.ContainsKey(proof) &&
                statusUnknownTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                statusUnknownOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully &&
                proof.NativeState == (proof.Phase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown ? "Unknown" : "Succeeded") &&
                (proof.Phase == StatusUnknownNotificationUpdateReadPhase.Baseline ? selectedDispatch == Guid.Empty : selectedDispatch != Guid.Empty) &&
                StatusUnknownNotificationUpdateSelector(originalPlan.Selector);
    }


    internal bool OwnsStatusUnknownNotificationUpdateIndependentRead(StatusUnknownNotificationUpdateIndependentReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !unknownNotificationUpdateIndependentRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusUnknownIndependentReads.ContainsKey(proof) &&
                statusUnknownIndependentTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                statusUnknownIndependentOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully &&
                proof.NativeState == (proof.Phase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown ? "Unknown" : "Succeeded") &&
                (proof.Phase == StatusUnknownNotificationUpdateIndependentReadPhase.Baseline ? selectedDispatch == Guid.Empty : selectedDispatch != Guid.Empty) &&
                StatusUnknownNotificationUpdateIndependentSelector(originalPlan.Selector);
    }


    internal bool OwnsStatusUnknownNotificationUpdateCancellationRead(StatusUnknownNotificationUpdateCancellationReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !unknownNotificationUpdateCancellationRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusUnknownCancellationReads.ContainsKey(proof) &&
                statusUnknownCancellationTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                statusUnknownCancellationOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully &&
                proof.NativeState == (proof.Phase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown ? "Unknown" : "Succeeded") &&
                (proof.Phase == StatusUnknownNotificationUpdateCancellationReadPhase.Baseline ? selectedDispatch == Guid.Empty : selectedDispatch != Guid.Empty) &&
                StatusUnknownNotificationUpdateCancellationSelector(originalPlan.Selector);
    }


    internal bool OwnsStatusNotificationCreateIndependentRead(StatusNotificationCreateIndependentReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && !notificationCreateIndependentRevoked.ContainsKey(originalPlan.Selector.Nonce) &&
                originalPlan.Gate.CurrentCount == 1 && originalPlan.ObjectPlan?.Busy == 0 && proof is not null && statusCreateIndependentReads.ContainsKey(proof) &&
                statusCreateIndependentTokens.TryGetValue(proof, out var tokens) && tokens.All(t => !t.IsCancellationRequested) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch && proof.NativeTask.IsCompletedSuccessfully &&
                StatusNotificationCreateIndependentSelector(originalPlan.Selector);
    }

    internal bool OwnsStatusNotificationCreateRead(StatusNotificationCreateReadProof proof,
        Plan originalPlan, Guid selectedDispatch)
    {
        lock (plans)
            return !closed && proof is not null && statusCreateReads.ContainsKey(proof) &&
                ReferenceEquals(proof.Plan, originalPlan) && ReferenceEquals(originalPlan.Source, source) &&
                ReferenceEquals(proof.Parent, originalPlan.ObjectPlan) && !originalPlan.Restored &&
                (originalPlan.Preparation == Preparation.Present || exclusivePlans.ContainsKey(originalPlan)) &&
                originalPlan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                plans.TryGetValue((originalPlan.Selector.Nonce, originalPlan.ResourceId), out var retained) &&
                ReferenceEquals(retained, originalPlan) && prepared.Contains(originalPlan) &&
                proof.SelectedDispatch == selectedDispatch &&
                (proof.NativeTask.IsCompletedSuccessfully &&
                    proof is { Present: true, HttpStatus: 200, NativeState: "Succeeded" } ||
                    selectedDispatch == Guid.Empty && exclusivePlans.ContainsKey(originalPlan) &&
                    proof.NativeTask.IsFaulted && proof is { Present: false, HttpStatus: 404, NativeState: null }) &&
                StatusNotificationCreateCancellationSelector(originalPlan.Selector);
    }

    internal async ValueTask<Result> ProvisionAsync(Plan plan, CancellationToken cancellationToken = default,
        CancellationToken? originalCallerToken = null)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
            return await ProvisionDeniedNotificationDelete(plan, cancellationToken, originalCallerToken ?? cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        Check(plan);
        Require(!plan.Restored && baselineConfiguration is not null && plan.Consumed == 0 &&
            (!StatusNotificationCreateCancellationSelector(plan.Selector) ||
                plan.ObjectPlan is not null && (plan.Preparation == Preparation.Present ||
                    OwnsExclusiveCreation(plan, ReadPlan(plan.Owner, plan.Selector)))));
        if (!Enter(plan, preparation: true)) return Finish(State.Pending, plan);
        try
        {
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            Require(Interlocked.CompareExchange(ref plan.Consumed, 1, 0) == 0);
            var snapshot = ReadPlan(plan.Owner, plan.Selector);
            Require(!snapshot.Closing && snapshot.Resources.All(r => r.ActiveDispatch == Guid.Empty) &&
                (plan.ObjectPlan is null ? snapshot.Resources.All(r => !r.CreateAttempted) :
                snapshot.Resources.Single(r => r.Id == plan.ResourceId) is { CreateAttempted: false, DeleteAttempted: false, SelectedAttempted: false, Absent: false }));
            using var before = await Read(plan, linked.Token).ConfigureAwait(false);
            Require(!before.Present); // Decline existing, even a same-nonce object.
            if (plan.Preparation == Preparation.Absent)
            {
                snapshot = ReadPlan(plan.Owner, plan.Selector);
                if (!snapshot.Closing && snapshot.Resources.All(r => r.ActiveDispatch == Guid.Empty))
                    lock (plans) prepared.Add(plan);
                return new()
                {
                    State = snapshot.Resources.Any(r => r.ActiveDispatch != Guid.Empty) ? State.Pending :
                        snapshot.Closing ? State.Closing : State.Ready,
                    Journal = snapshot,
                    Receipts = plan.Receipts,
                    Present = false,
                    ObservedAt = time.GetUtcNow()
                };
            }
            State state = await Mutate(plan, delete: false, linked.Token, originalCallerToken ?? cancellationToken).ConfigureAwait(false);
            if (state != State.Ready) return Finish(state, plan);
            var result = await ObserveCore(plan, linked.Token, completingPreparation: true,
                caller: originalCallerToken ?? cancellationToken).ConfigureAwait(false);
            if (result.State == State.Ready)
                lock (plans) prepared.Add(plan);
            return result;
        }
        catch (Exception exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), plan);
        }
        finally { Exit(plan); }
    }

    internal ValueTask<Result> ObserveAsync(string owner, FixtureSelector selector,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null) =>
        RunRead(Reconstruct(ReadPlan(owner, selector)), cancellationToken, originalCallerToken);

    internal ValueTask<Result> ObserveAsync(string owner, FixtureSelector selector, string notificationName,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null) =>
        RunRead(Reconstruct(ReadPlan(owner, selector), notificationName), cancellationToken, originalCallerToken);

    internal ValueTask<Result> ObserveSelectedAsync(Plan plan, Guid dispatch,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null) =>
        StatusDeniedNotificationDeleteSelector(plan.Selector)
            ? RunDeniedNotificationDeleteRead(plan, dispatch, StatusDeniedNotificationDeleteReadPhase.Selected,
                cancellationToken, originalCallerToken ?? cancellationToken)
            : ObserveSelectedCore(plan, dispatch, cancellationToken, originalCallerToken);

    private async ValueTask<Result> ObserveSelectedCore(Plan plan, Guid dispatch,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        (originalCallerToken ?? cancellationToken).ThrowIfCancellationRequested();
        _ = SelectedSnapshot();
        if (!Enter(plan)) return Finish(State.Pending, plan);
        Readback? read = null;
        try
        {
            // Keep both borrowers until the actual SDK read and timer disposal
            // drain, even when the transport ignores cancellation.
            using (var deadline = new CancellationTokenSource(limits.Timeout, time))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token))
            {
                _ = SelectedSnapshot();
                var readTask = Read(plan, linked.Token, () =>
                {
                    _ = SelectedSnapshot();
                    linked.Token.ThrowIfCancellationRequested();
                }, dispatch, originalCallerToken ?? cancellationToken);
                read = await readTask.ConfigureAwait(false);
                if (read.StatusUnknownIndependentRead is { } independentUnknownProof) lock (plans) statusUnknownIndependentOuterTasks.Add(independentUnknownProof, readTask);
                if (read.StatusUnknownCancellationRead is { } cancellationUnknownProof) lock (plans) statusUnknownCancellationOuterTasks.Add(cancellationUnknownProof, readTask);
                if (read.StatusDeniedUpdateRead is { } deniedProof) lock (plans) statusDeniedUpdateOuterTasks.Add(deniedProof, readTask);
                if (read.StatusUnknownRead is { } unknownProof) lock (plans) statusUnknownOuterTasks.Add(unknownProof, readTask);
                linked.Token.ThrowIfCancellationRequested();
            }
            // The host clock can reenter and close either source.
            DateTimeOffset observedAt = time.GetUtcNow();
            cancellationToken.ThrowIfCancellationRequested();
            var snapshot = SelectedSnapshot();
            return new()
            {
                State = State.Pending,
                Journal = snapshot,
                Receipts = plan.Receipts,
                Present = read.Present,
                Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                ObservedAt = observedAt,
                SelectedPlan = plan,
                SelectedDispatch = dispatch,
                NativeState = read.NativeState,
                StatusDeleteRead = read.StatusDeleteRead,
                StatusDeleteIndependentRead = read.StatusDeleteIndependentRead,
                StatusUpdateIndependentRead = read.StatusUpdateIndependentRead,
                StatusUnknownIndependentRead = read.StatusUnknownIndependentRead,
                StatusUnknownCancellationRead = read.StatusUnknownCancellationRead,
                StatusDeniedUpdateRead = read.StatusDeniedUpdateRead,
                StatusUnknownRead = read.StatusUnknownRead,
                StatusCreateIndependentRead = read.StatusCreateIndependentRead,
                StatusUpdateRead = read.StatusUpdateRead,
                StatusCreateRead = read.StatusCreateRead
            };
        }
        catch (Exception exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), plan);
        }
        finally
        {
            try { read?.Dispose(); }
            finally
            {
                Exit(plan);
                PublishUnknownNotificationUpdateIndependentRead(read?.StatusUnknownIndependentRead);
                PublishUnknownNotificationUpdateCancellationRead(read?.StatusUnknownCancellationRead);
                PublishDeniedNotificationUpdateRead(read?.StatusDeniedUpdateRead);
                PublishUnknownNotificationUpdateRead(read?.StatusUnknownRead);
                PublishNotificationUpdateIndependentRead(read?.StatusUpdateIndependentRead);
                PublishNotificationCreateIndependentRead(read?.StatusCreateIndependentRead);
            }
        }

        RoleFixtureJournal.Snapshot SelectedSnapshot()
        {
            lock (plans)
            {
                Check(plan);
                Require(!plan.Restored && (plan.Preparation == Preparation.Present ||
                    exclusiveStarts.ContainsKey(plan)) && prepared.Contains(plan) &&
                    plan.ObjectPlan is { Restored: false, Preparation: VaultFixtureProvisioner.Preparation.Active } &&
                    ownedVaultSource is not null && dispatch != Guid.Empty &&
                    plan.Selector.Operation == ManagementOperationEffects.Members[0].Operation &&
                    (plan.Selector.Variant is "operation.UpdateNotification" or "operation.CreateOrUpdateNotification" or
                        "operation.DeleteNotification" || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) &&
                    (plan.Selector.Case == "selected-contract" ||
                        StatusNotificationDeleteIndependentSelector(plan.Selector) ||
                        StatusNotificationDeleteCancellationSelector(plan.Selector) ||
                        (StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) ||
                        StatusNotificationCreateCancellationSelector(plan.Selector)));
                var parent = plan.ObjectPlan;
                var snapshot = ReadPlan(plan.Owner, plan.Selector);
                if (snapshot.NotificationAbsentCreate is { } creation)
                    Require(OwnsExclusiveCreation(plan, snapshot) && creation.InvocationDispatch == dispatch &&
                        creation.SettledDispatch == Guid.Empty && exclusiveStarts.TryGetValue(plan, out var start) &&
                        start.SelectedDispatch == dispatch && start.NamespaceEpoch == creation.NamespaceEpoch);
                Require(ownedVaultSource.MatchesOwnedPlan(parent, snapshot) &&
                    parent.Owner == plan.Owner && parent.Selector == plan.Selector &&
                    parent.LeaseId == plan.LeaseId && plan.LeaseId == snapshot.LeaseId &&
                    !parent.SeedCanary && parent.PolicyChildren.Count == 0 &&
                    parent.OwnedNotificationIds.Count == 1 && parent.OwnedNotificationIds[0] == plan.ResourceId &&
                    plan.Manifest.Count == snapshot.Resources.Length && plan.Manifest.All(m =>
                        snapshot.Resources.Count(r => r.Id == m.Id && r.Borrowed == m.Borrowed && r.CleanupOnly == m.CleanupOnly) == 1) &&
                    !snapshot.Closing && snapshot.Resources.Length == 4 && snapshot.Resources.All(r => !r.Borrowed) &&
                    snapshot.Resources.Single(r => r.Id == parent.VaultId) is { CleanupOnly: false } &&
                    snapshot.Resources.Single(r => r.Id == parent.SecretId) is { CleanupOnly: true } &&
                    snapshot.Resources.Single(r => r.Id == parent.DeletedId) is { CleanupOnly: true } &&
                    snapshot.Resources.Single(r => r.Id == plan.ResourceId) is { CleanupOnly: false, CreateAttempted: true, DeleteAttempted: false, SelectedAttempted: true, Absent: false, InvocationTerminated: true } selected &&
                    selected.ActiveDispatch == dispatch &&
                    snapshot.Resources.Where(r => r.Id != plan.ResourceId).All(r => r.ActiveDispatch == Guid.Empty));
                if (StatusNotificationDeleteCancellationSelector(plan.Selector) ||
                    StatusNotificationDeleteIndependentSelector(plan.Selector))
                    Require((StatusNotificationDeleteIndependentSelector(plan.Selector)
                            ? RoleFixtureJournal.StatusNotificationDeleteIndependentRoot(snapshot)
                            : RoleFixtureJournal.StatusNotificationDeleteRoot(snapshot)) &&
                        snapshot.Resources.Where(r => r.Id != plan.ResourceId).All(r => !r.SelectedAttempted &&
                            !r.DeleteAttempted && !r.Absent && (r.CleanupOnly
                                ? !r.CreateAttempted && !r.InvocationTerminated
                                : r.CreateAttempted && r.InvocationTerminated)));
                return snapshot;
            }
        }
    }

    internal async ValueTask<Result> ReadStatusDeniedNotificationUpdateCleanupAsync(Plan originalPlan, Guid originalDispatch,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Check(originalPlan);
        Require(StatusDeniedNotificationUpdateSelector(originalPlan.Selector) && !originalPlan.Restored && originalDispatch != Guid.Empty);
        if (!Enter(originalPlan)) return Finish(State.Pending, originalPlan);
        Readback? read = null;
        try
        {
            var snapshot = ReadPlan(originalPlan.Owner, originalPlan.Selector);
            Require(RoleFixtureJournal.StatusDeniedNotificationUpdateRoot(snapshot) && snapshot.Closing && snapshot.Idle && prepared.Contains(originalPlan) &&
                snapshot.Resources.Single(r => r.Id == originalPlan.ResourceId) is
                { InvocationTerminated: true, SelectedAttempted: true, DeleteAttempted: false } row &&
                row.ActiveDispatch == Guid.Empty && snapshot.Resources.Where(r => r.Id != originalPlan.ResourceId)
                    .All(r => r.ActiveDispatch == Guid.Empty));
            lock (plans) Require(statusDeniedUpdateReads.Keys.Any(p => ReferenceEquals(p.Plan, originalPlan) &&
                p.Phase == StatusDeniedNotificationUpdateReadPhase.Selected && p.SelectedDispatch == originalDispatch &&
                statusDeniedUpdateTokens[p].All(t => !t.IsCancellationRequested) &&
                statusDeniedUpdateOuterTasks.TryGetValue(p, out var outer) && outer.IsCompletedSuccessfully));
            using (var deadline = new CancellationTokenSource(limits.Timeout, time))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token))
            {
                var readTask = Read(originalPlan, linked.Token, () =>
                {
                    Require(RoleFixtureJournal.SameStatusDeniedNotificationUpdateSnapshot(snapshot,
                        ReadPlan(originalPlan.Owner, originalPlan.Selector)));
                    token.ThrowIfCancellationRequested();
                }, originalDispatch, token, deniedUpdatePhase: StatusDeniedNotificationUpdateReadPhase.Cleanup);
                read = await readTask.ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
                Require(read.StatusDeniedUpdateRead is not null);
                lock (plans) statusDeniedUpdateOuterTasks.Add(read.StatusDeniedUpdateRead, readTask);
            }
            token.ThrowIfCancellationRequested();
            return new()
            {
                State = State.Closing,
                Journal = ReadPlan(originalPlan.Owner, originalPlan.Selector),
                Receipts = originalPlan.Receipts,
                Present = read.Present,
                Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                ObservedAt = time.GetUtcNow(),
                SelectedPlan = originalPlan,
                SelectedDispatch = originalDispatch,
                NativeState = read.NativeState,
                StatusDeniedUpdateRead = read.StatusDeniedUpdateRead
            };
        }
        catch (Exception exception)
        {
            token.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), originalPlan);
        }
        finally
        {
            try { read?.Dispose(); }
            finally
            {
                Exit(originalPlan);
                PublishDeniedNotificationUpdateRead(read?.StatusDeniedUpdateRead);
            }
        }
    }

    internal async ValueTask<Result> ReadStatusUnknownNotificationUpdateTerminalAsync(Plan originalPlan, Guid originalDispatch,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Check(originalPlan);
        Require(StatusUnknownNotificationUpdateSelector(originalPlan.Selector) && !originalPlan.Restored && originalDispatch != Guid.Empty);
        if (!Enter(originalPlan)) return Finish(State.Pending, originalPlan);
        Readback? read = null;
        try
        {
            var snapshot = ReadPlan(originalPlan.Owner, originalPlan.Selector);
            Require(snapshot.Closing && prepared.Contains(originalPlan) &&
                snapshot.Resources.Single(r => r.Id == originalPlan.ResourceId) is
                { InvocationTerminated: true, SelectedAttempted: true, DeleteAttempted: false } row &&
                row.ActiveDispatch == originalDispatch && snapshot.Resources.Where(r => r.Id != originalPlan.ResourceId)
                    .All(r => r.ActiveDispatch == Guid.Empty));
            lock (plans) Require(statusUnknownReads.Keys.Any(p => ReferenceEquals(p.Plan, originalPlan) &&
                p.Phase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown && p.SelectedDispatch == originalDispatch &&
                statusUnknownTokens[p].All(t => !t.IsCancellationRequested) &&
                statusUnknownOuterTasks.TryGetValue(p, out var outer) && outer.IsCompletedSuccessfully));
            using (var deadline = new CancellationTokenSource(limits.Timeout, time))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token))
            {
                var readTask = Read(originalPlan, linked.Token, () =>
                {
                    Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateSnapshot(snapshot,
                        ReadPlan(originalPlan.Owner, originalPlan.Selector)));
                    token.ThrowIfCancellationRequested();
                }, originalDispatch, token, StatusUnknownNotificationUpdateReadPhase.ReleaseTerminal);
                read = await readTask.ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
                Require(read.StatusUnknownRead is not null);
                lock (plans) statusUnknownOuterTasks.Add(read.StatusUnknownRead, readTask);
            }
            token.ThrowIfCancellationRequested();
            return new()
            {
                State = State.Pending,
                Journal = ReadPlan(originalPlan.Owner, originalPlan.Selector),
                Receipts = originalPlan.Receipts,
                Present = read.Present,
                Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                ObservedAt = time.GetUtcNow(),
                SelectedPlan = originalPlan,
                SelectedDispatch = originalDispatch,
                NativeState = read.NativeState,
                StatusUnknownRead = read.StatusUnknownRead
            };
        }
        catch (Exception exception)
        {
            token.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), originalPlan);
        }
        finally
        {
            try { read?.Dispose(); }
            finally
            {
                Exit(originalPlan);
                PublishUnknownNotificationUpdateRead(read?.StatusUnknownRead);
            }
        }
    }

    internal async ValueTask<Result> ReadStatusUnknownNotificationUpdateIndependentTerminalAsync(Plan originalPlan, Guid originalDispatch,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Check(originalPlan);
        Require(StatusUnknownNotificationUpdateIndependentSelector(originalPlan.Selector) && !originalPlan.Restored && originalDispatch != Guid.Empty);
        if (!Enter(originalPlan)) return Finish(State.Pending, originalPlan);
        Readback? read = null;
        try
        {
            var snapshot = ReadPlan(originalPlan.Owner, originalPlan.Selector);
            Require(snapshot.Closing && prepared.Contains(originalPlan) &&
                snapshot.Resources.Single(r => r.Id == originalPlan.ResourceId) is
                { InvocationTerminated: true, SelectedAttempted: true, DeleteAttempted: false } row &&
                row.ActiveDispatch == originalDispatch && snapshot.Resources.Where(r => r.Id != originalPlan.ResourceId)
                    .All(r => r.ActiveDispatch == Guid.Empty));
            lock (plans) Require(statusUnknownIndependentReads.Keys.Any(p => ReferenceEquals(p.Plan, originalPlan) &&
                p.Phase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown && p.SelectedDispatch == originalDispatch &&
                statusUnknownIndependentTokens[p].All(t => !t.IsCancellationRequested) &&
                statusUnknownIndependentOuterTasks.TryGetValue(p, out var outer) && outer.IsCompletedSuccessfully));
            using (var deadline = new CancellationTokenSource(limits.Timeout, time))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token))
            {
                var readTask = Read(originalPlan, linked.Token, () =>
                {
                    Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateIndependentSnapshot(snapshot,
                        ReadPlan(originalPlan.Owner, originalPlan.Selector)));
                    token.ThrowIfCancellationRequested();
                }, originalDispatch, token, unknownIndependentPhase: StatusUnknownNotificationUpdateIndependentReadPhase.ReleaseTerminal);
                read = await readTask.ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
                Require(read.StatusUnknownIndependentRead is not null);
                lock (plans) statusUnknownIndependentOuterTasks.Add(read.StatusUnknownIndependentRead, readTask);
            }
            token.ThrowIfCancellationRequested();
            return new()
            {
                State = State.Pending,
                Journal = ReadPlan(originalPlan.Owner, originalPlan.Selector),
                Receipts = originalPlan.Receipts,
                Present = read.Present,
                Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                ObservedAt = time.GetUtcNow(),
                SelectedPlan = originalPlan,
                SelectedDispatch = originalDispatch,
                NativeState = read.NativeState,
                StatusUnknownIndependentRead = read.StatusUnknownIndependentRead
            };
        }
        catch (Exception exception)
        {
            token.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), originalPlan);
        }
        finally
        {
            try { read?.Dispose(); }
            finally
            {
                Exit(originalPlan);
                PublishUnknownNotificationUpdateIndependentRead(read?.StatusUnknownIndependentRead);
            }
        }
    }

    internal async ValueTask<Result> ReadStatusUnknownNotificationUpdateCancellationTerminalAsync(Plan originalPlan, Guid originalDispatch,
        CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        Check(originalPlan);
        Require(StatusUnknownNotificationUpdateCancellationSelector(originalPlan.Selector) && !originalPlan.Restored && originalDispatch != Guid.Empty);
        if (!Enter(originalPlan)) return Finish(State.Pending, originalPlan);
        Readback? read = null;
        try
        {
            var snapshot = ReadPlan(originalPlan.Owner, originalPlan.Selector);
            Require(snapshot.Closing && prepared.Contains(originalPlan) &&
                snapshot.Resources.Single(r => r.Id == originalPlan.ResourceId) is
                { InvocationTerminated: true, SelectedAttempted: true, DeleteAttempted: false } row &&
                row.ActiveDispatch == originalDispatch && snapshot.Resources.Where(r => r.Id != originalPlan.ResourceId)
                    .All(r => r.ActiveDispatch == Guid.Empty));
            lock (plans) Require(statusUnknownCancellationReads.Keys.Any(p => ReferenceEquals(p.Plan, originalPlan) &&
                p.Phase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown && p.SelectedDispatch == originalDispatch &&
                statusUnknownCancellationTokens[p].All(t => !t.IsCancellationRequested) &&
                statusUnknownCancellationOuterTasks.TryGetValue(p, out var outer) && outer.IsCompletedSuccessfully));
            using (var deadline = new CancellationTokenSource(limits.Timeout, time))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token))
            {
                var readTask = Read(originalPlan, linked.Token, () =>
                {
                    Require(RoleFixtureJournal.SameStatusUnknownNotificationUpdateCancellationSnapshot(snapshot,
                        ReadPlan(originalPlan.Owner, originalPlan.Selector)));
                    token.ThrowIfCancellationRequested();
                }, originalDispatch, token, unknownCancellationPhase: StatusUnknownNotificationUpdateCancellationReadPhase.ReleaseTerminal);
                read = await readTask.ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
                Require(read.StatusUnknownCancellationRead is not null);
                lock (plans) statusUnknownCancellationOuterTasks.Add(read.StatusUnknownCancellationRead, readTask);
            }
            token.ThrowIfCancellationRequested();
            return new()
            {
                State = State.Pending,
                Journal = ReadPlan(originalPlan.Owner, originalPlan.Selector),
                Receipts = originalPlan.Receipts,
                Present = read.Present,
                Configuration = read.Configuration is null ? null : Copy(read.Configuration),
                ObservedAt = time.GetUtcNow(),
                SelectedPlan = originalPlan,
                SelectedDispatch = originalDispatch,
                NativeState = read.NativeState,
                StatusUnknownCancellationRead = read.StatusUnknownCancellationRead
            };
        }
        catch (Exception exception)
        {
            token.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), originalPlan);
        }
        finally
        {
            try { read?.Dispose(); }
            finally
            {
                Exit(originalPlan);
                PublishUnknownNotificationUpdateCancellationRead(read?.StatusUnknownCancellationRead);
            }
        }
    }

    private void PublishNotificationUpdateIndependentRead(StatusNotificationUpdateIndependentReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusUpdateIndependentPending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && !ReadPlan(proof.Owner, proof.Selector).Closing);
            statusUpdateIndependentReads.Add(proof, pending.Configuration);
            statusUpdateIndependentTokens.Add(proof, pending.Tokens);
            statusUpdateIndependentPending.Remove(proof);
        }
    }

    private void PublishDeniedNotificationUpdateRead(StatusDeniedNotificationUpdateReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusDeniedUpdatePending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && (proof.Phase == StatusDeniedNotificationUpdateReadPhase.Cleanup ? ReadPlan(proof.Owner, proof.Selector).Closing : !ReadPlan(proof.Owner, proof.Selector).Closing) &&
                statusDeniedUpdateOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully);
            statusDeniedUpdateReads.Add(proof, pending.Configuration);
            statusDeniedUpdateTokens.Add(proof, pending.Tokens);
            statusDeniedUpdatePending.Remove(proof);
        }
    }

    private void PublishUnknownNotificationUpdateRead(StatusUnknownNotificationUpdateReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusUnknownPending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && (proof.Phase == StatusUnknownNotificationUpdateReadPhase.ReleaseTerminal ? ReadPlan(proof.Owner, proof.Selector).Closing : !ReadPlan(proof.Owner, proof.Selector).Closing) &&
                statusUnknownOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully);
            statusUnknownReads.Add(proof, pending.Configuration);
            statusUnknownTokens.Add(proof, pending.Tokens);
            statusUnknownPending.Remove(proof);
        }
    }

    private void PublishUnknownNotificationUpdateIndependentRead(StatusUnknownNotificationUpdateIndependentReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusUnknownIndependentPending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && (proof.Phase == StatusUnknownNotificationUpdateIndependentReadPhase.ReleaseTerminal ? ReadPlan(proof.Owner, proof.Selector).Closing : !ReadPlan(proof.Owner, proof.Selector).Closing) &&
                statusUnknownIndependentOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully);
            statusUnknownIndependentReads.Add(proof, pending.Configuration);
            statusUnknownIndependentTokens.Add(proof, pending.Tokens);
            statusUnknownIndependentPending.Remove(proof);
        }
    }

    private void PublishUnknownNotificationUpdateCancellationRead(StatusUnknownNotificationUpdateCancellationReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusUnknownCancellationPending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && (proof.Phase == StatusUnknownNotificationUpdateCancellationReadPhase.ReleaseTerminal ? ReadPlan(proof.Owner, proof.Selector).Closing : !ReadPlan(proof.Owner, proof.Selector).Closing) &&
                statusUnknownCancellationOuterTasks.TryGetValue(proof, out var outer) && outer.IsCompletedSuccessfully);
            statusUnknownCancellationReads.Add(proof, pending.Configuration);
            statusUnknownCancellationTokens.Add(proof, pending.Tokens);
            statusUnknownCancellationPending.Remove(proof);
        }
    }

    private void PublishNotificationCreateIndependentRead(StatusNotificationCreateIndependentReadProof? proof)
    {
        if (proof is null) return;
        lock (plans)
        {
            Require(statusCreateIndependentPending.TryGetValue(proof, out var pending) &&
                !closed && proof.Plan.Gate.CurrentCount == 1 && proof.Parent?.Busy == 0 &&
                pending.Tokens.All(t => !t.IsCancellationRequested) && !ReadPlan(proof.Owner, proof.Selector).Closing);
            statusCreateIndependentReads.Add(proof, pending.Configuration);
            statusCreateIndependentTokens.Add(proof, pending.Tokens);
            statusCreateIndependentPending.Remove(proof);
        }
    }

    private ValueTask<Result> RunRead(Plan plan, CancellationToken cancellationToken,
        CancellationToken? originalCallerToken = null)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
        {
            var image = ReadPlan(plan.Owner, plan.Selector);
            return image.Closing
                ? ReleaseDeniedNotificationDelete(plan, cancellationToken, originalCallerToken ?? cancellationToken, allowSetupDelete: false)
                : RunDeniedNotificationDeleteRead(plan, Guid.Empty, StatusDeniedNotificationDeleteReadPhase.Baseline,
                    cancellationToken, originalCallerToken ?? cancellationToken);
        }
        return RunReadCore(plan, cancellationToken, originalCallerToken);
    }

    private async ValueTask<Result> RunReadCore(Plan plan, CancellationToken cancellationToken,
        CancellationToken? originalCallerToken = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Check(plan);
        if (!Enter(plan)) return Finish(State.Pending, plan);
        Result? result = null;
        try
        {
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            if (plan.ObjectPlan is not null && ReadPlan(plan.Owner, plan.Selector).Resources.Any(r => r.ActiveDispatch != Guid.Empty))
                return Finish(State.Pending, plan);
            result = await ObserveCore(plan, linked.Token, caller: originalCallerToken ?? cancellationToken).ConfigureAwait(false);
            return result;
        }
        catch (Exception exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), plan);
        }
        finally
        {
            Exit(plan);
            try
            {
                PublishUnknownNotificationUpdateIndependentRead(result?.StatusUnknownIndependentRead);
                PublishUnknownNotificationUpdateCancellationRead(result?.StatusUnknownCancellationRead);
                PublishDeniedNotificationUpdateRead(result?.StatusDeniedUpdateRead);
                PublishUnknownNotificationUpdateRead(result?.StatusUnknownRead);
                PublishNotificationUpdateIndependentRead(result?.StatusUpdateIndependentRead);
                PublishNotificationCreateIndependentRead(result?.StatusCreateIndependentRead);
            }
            catch { result?.Dispose(); throw; }
        }
    }

    internal async ValueTask<Result> ReleaseAsync(string owner, FixtureSelector selector,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null)
    {
        Require(ownedVaultSource is null);
        cancellationToken.ThrowIfCancellationRequested();
        // Close first, including when a native invocation is still borrowing.
        var snapshot = CloseSelectedRoot(owner, selector);
        if (snapshot.Resources.Length == 0) return new()
        {
            State = State.Released,
            Journal = snapshot,
            ObservedAt = time.GetUtcNow()
        };
        var plan = Reconstruct(ReadPlan(owner, selector));
        return await ReleaseCore(plan, cancellationToken, originalCallerToken).ConfigureAwait(false);
    }

    internal ValueTask<Result> ReleaseAsync(string owner, FixtureSelector selector, string notificationName,
        CancellationToken cancellationToken = default, CancellationToken? originalCallerToken = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var plan = Reconstruct(ReadPlan(owner, selector), notificationName);
        CloseSelectedRoot(owner, selector);
        return ReleaseCore(plan, cancellationToken, originalCallerToken);
    }

    private RoleFixtureJournal.Snapshot RecordNotificationUpdateAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusNotificationUpdateIndependentAbsence(this);
        var postimage = preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(notificationUpdateFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, NotificationUpdateFixtureStage.Absence, [token, caller], [read.ActualTask])));
        try
        {
            var committed = journal.RecordStatusNotificationUpdateIndependentAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            ownedVaultSource!.RetainStatusNotificationUpdateIndependentAbsence(plan.ObjectPlan!, absence, committed);
            return committed;
        }
        catch (RoleFixtureJournal.StatusNotificationUpdateIndependentHistoryException) { RevokeNotificationUpdateFixture(plan.Selector); throw; }
        catch
        {
            notificationUpdateFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private RoleFixtureJournal.Snapshot RecordDeniedNotificationUpdateAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusDeniedNotificationUpdateAbsence(this);
        var postimage = preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? preimage : preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(deniedNotificationUpdateFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, DeniedNotificationUpdateFixtureStage.Absence, [token, caller], [read.ActualTask])));
        lock (plans) deniedNotificationUpdateAbsencePending.Add(plan, absence);
        return PersistDeniedNotificationUpdateAbsence(plan, absence);
    }

    private RoleFixtureJournal.Snapshot PersistDeniedNotificationUpdateAbsence(Plan plan, StatusDeniedNotificationUpdateAbsence absence)
    {
        try
        {
            var committed = journal.RecordStatusDeniedNotificationUpdateAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            ownedVaultSource!.RetainStatusDeniedNotificationUpdateAbsence(plan.ObjectPlan!, absence, committed);
            lock (plans) deniedNotificationUpdateAbsencePending.Remove(plan);
            return committed;
        }
        catch (RoleFixtureJournal.StatusDeniedNotificationUpdateHistoryException) { RevokeDeniedNotificationUpdateFixture(plan.Selector); throw; }
        catch (IOException) { throw; }
        catch
        {
            RevokeDeniedNotificationUpdateFixture(plan.Selector);
            deniedNotificationUpdateFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private RoleFixtureJournal.Snapshot RecordUnknownNotificationUpdateAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusUnknownNotificationUpdateAbsence(this);
        var postimage = preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? preimage : preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(unknownNotificationUpdateFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, UnknownNotificationUpdateFixtureStage.Absence, [token, caller], [read.ActualTask])));
        lock (plans) unknownNotificationUpdateAbsencePending.Add(plan, absence);
        return PersistUnknownNotificationUpdateAbsence(plan, absence);
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateAbsence(Plan plan, StatusUnknownNotificationUpdateAbsence absence)
    {
        try
        {
            var committed = journal.RecordStatusUnknownNotificationUpdateAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            ownedVaultSource!.RetainStatusUnknownNotificationUpdateAbsence(plan.ObjectPlan!, absence, committed);
            lock (plans) unknownNotificationUpdateAbsencePending.Remove(plan);
            return committed;
        }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateHistoryException) { RevokeUnknownNotificationUpdateFixture(plan.Selector); throw; }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateFixture(plan.Selector);
            unknownNotificationUpdateFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private RoleFixtureJournal.Snapshot RecordUnknownNotificationUpdateIndependentAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusUnknownNotificationUpdateIndependentAbsence(this);
        var postimage = preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? preimage : preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(unknownNotificationUpdateIndependentFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, UnknownNotificationUpdateIndependentFixtureStage.Absence, [token, caller], [read.ActualTask])));
        lock (plans) unknownNotificationUpdateIndependentAbsencePending.Add(plan, absence);
        return PersistUnknownNotificationUpdateIndependentAbsence(plan, absence);
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateIndependentAbsence(Plan plan, StatusUnknownNotificationUpdateIndependentAbsence absence)
    {
        try
        {
            var committed = journal.RecordStatusUnknownNotificationUpdateIndependentAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            ownedVaultSource!.RetainStatusUnknownNotificationUpdateIndependentAbsence(plan.ObjectPlan!, absence, committed);
            lock (plans) unknownNotificationUpdateIndependentAbsencePending.Remove(plan);
            return committed;
        }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateIndependentHistoryException) { RevokeUnknownNotificationUpdateIndependentFixture(plan.Selector); throw; }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateIndependentFixture(plan.Selector);
            unknownNotificationUpdateIndependentFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private RoleFixtureJournal.Snapshot RecordUnknownNotificationUpdateCancellationAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusUnknownNotificationUpdateCancellationAbsence(this);
        var postimage = preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? preimage : preimage with
        {
            Revision = preimage.Revision + 1,
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(unknownNotificationUpdateCancellationFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, UnknownNotificationUpdateCancellationFixtureStage.Absence, [token, caller], [read.ActualTask])));
        lock (plans) unknownNotificationUpdateCancellationAbsencePending.Add(plan, absence);
        return PersistUnknownNotificationUpdateCancellationAbsence(plan, absence);
    }

    private RoleFixtureJournal.Snapshot PersistUnknownNotificationUpdateCancellationAbsence(Plan plan, StatusUnknownNotificationUpdateCancellationAbsence absence)
    {
        try
        {
            var committed = journal.RecordStatusUnknownNotificationUpdateCancellationAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            ownedVaultSource!.RetainStatusUnknownNotificationUpdateCancellationAbsence(plan.ObjectPlan!, absence, committed);
            lock (plans) unknownNotificationUpdateCancellationAbsencePending.Remove(plan);
            return committed;
        }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateCancellationHistoryException) { RevokeUnknownNotificationUpdateCancellationFixture(plan.Selector); throw; }
        catch (IOException) { throw; }
        catch
        {
            RevokeUnknownNotificationUpdateCancellationFixture(plan.Selector);
            unknownNotificationUpdateCancellationFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private RoleFixtureJournal.Snapshot RecordNotificationCreateIndependentAbsence(Plan plan, Readback read,
        CancellationToken token, CancellationToken caller)
    {
        Require(read is { Present: false, ActualTask.IsFaulted: true, Drained: true, Preimage: not null } &&
            !token.IsCancellationRequested && !caller.IsCancellationRequested);
        var preimage = read.Preimage;
        Require(preimage.Closing && preimage.Idle);
        var absence = new StatusNotificationCreateIndependentAbsence(this);
        var postimage = preimage with
        {
            Revision = preimage.Revision + (preimage.Resources.Single(r => r.Id == plan.ResourceId).Absent ? 0 : 1),
            Resources = preimage.Resources.Select(r => r.Id == plan.ResourceId ? r with { Absent = true } : r).ToArray()
        };
        Require(notificationCreateIndependentFixtureFacts.TryAdd(absence, new(plan, preimage, postimage, plan.ResourceId,
            Guid.Empty, false, false, false, NotificationCreateIndependentFixtureStage.Absence, [token, caller], [read.ActualTask])));
        try
        {
            var committed = journal.RecordStatusNotificationCreateIndependentAbsence(plan.Owner, plan.Selector, plan.LeaseId, absence);
            Require(RoleFixtureJournal.SameStatusNotificationCreateIndependentSnapshot(postimage, committed));
            ownedVaultSource!.RetainStatusNotificationCreateIndependentAbsence(plan.ObjectPlan!, absence, committed);
            return committed;
        }
        catch (RoleFixtureJournal.StatusNotificationCreateIndependentHistoryException) { RevokeNotificationCreateIndependentFixture(plan.Selector); throw; }
        catch
        {
            notificationCreateIndependentFixtureFacts.TryRemove(absence, out _);
            throw;
        }
    }

    private async ValueTask<Result> ReleaseCore(Plan plan, CancellationToken cancellationToken,
        CancellationToken? originalCallerToken = null)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
            return await ReleaseDeniedNotificationDelete(plan, cancellationToken, originalCallerToken ?? cancellationToken,
                allowSetupDelete: true).ConfigureAwait(false);
        string owner = plan.Owner;
        FixtureSelector selector = plan.Selector;
        if (!Enter(plan)) return Finish(State.Pending, plan);
        try
        {
            if (StatusUnknownNotificationUpdateCancellationSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateCancellationFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateCancellationPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateCancellationFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateCancellationAbsence? absence;
                lock (plans) unknownNotificationUpdateCancellationAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateCancellationAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusUnknownNotificationUpdateIndependentSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateIndependentFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateIndependentPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateIndependentFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateIndependentAbsence? absence;
                lock (plans) unknownNotificationUpdateIndependentAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateIndependentAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusDeniedNotificationUpdateSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusDeniedNotificationUpdateFixtureDrain? drain;
                    lock (plans) deniedNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistDeniedNotificationUpdateFixture(drain);
                    retried = true;
                }
                StatusDeniedNotificationUpdateAbsence? absence;
                lock (plans) deniedNotificationUpdateAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistDeniedNotificationUpdateAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusUnknownNotificationUpdateSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateAbsence? absence;
                lock (plans) unknownNotificationUpdateAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            var snapshot = ReadPlan(owner, selector);
            if (snapshot.Resources.Any(r => r.ActiveDispatch != Guid.Empty)) return Finish(State.Pending, plan);
            using var before = await Read(plan, linked.Token).ConfigureAwait(false);
            var row = snapshot.Resources.Single(r => r.Id == plan.ResourceId);
            if (before.Present)
            {
                Require(row.CreateAttempted && before.Owned);
                if (row.SelectedAttempted && selector.Operation == ManagementOperationEffects.Members[0].Operation &&
                    selector.Variant == "operation.DeleteNotification")
                    return Finish(State.Uncertain, plan, true);
                if (!before.Terminal) return Finish(State.Pending, plan, true);
                if (!row.DeleteAttempted)
                {
                    State deleted = await Mutate(plan, delete: true, linked.Token, originalCallerToken ?? cancellationToken).ConfigureAwait(false);
                    if (deleted != State.Ready) return Finish(deleted, plan);
                }
            }
            if (ReadPlan(owner, selector).Resources.Any(r => r.ActiveDispatch != Guid.Empty))
                return Finish(State.Pending, plan);
            // A fresh concrete owned GET 404 is the only absence evidence.
            using var after = await Read(plan, linked.Token).ConfigureAwait(false);
            if (!after.Present)
            {
                if (StatusNotificationCreateIndependentSelector(selector))
                    RecordNotificationCreateIndependentAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else if (StatusUnknownNotificationUpdateCancellationSelector(selector))
                    RecordUnknownNotificationUpdateCancellationAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else if (StatusUnknownNotificationUpdateIndependentSelector(selector))
                    RecordUnknownNotificationUpdateIndependentAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else if (StatusDeniedNotificationUpdateSelector(selector))
                    RecordDeniedNotificationUpdateAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else if (StatusUnknownNotificationUpdateSelector(selector))
                    RecordUnknownNotificationUpdateAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else if ((StatusNotificationUpdateIndependentSelector(selector) || StatusDeniedNotificationUpdateSelector(selector) || StatusUnknownNotificationUpdateSelector(selector) || StatusUnknownNotificationUpdateIndependentSelector(selector) || StatusUnknownNotificationUpdateCancellationSelector(selector)))
                    RecordNotificationUpdateAbsence(plan, after, linked.Token, originalCallerToken ?? cancellationToken);
                else journal.RecordAbsence(owner, selector, plan.ResourceId);
            }
            return Finish(journal.Read(owner, selector).Released ? State.Released :
                plan.ObjectPlan is null ? State.Incomplete : State.Closing, plan, after.Present);
        }
        catch (Exception exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Finish(FailureState(exception), plan);
        }
        finally { Exit(plan); }
    }

    internal ValueTask<Result> SettleAsync(string owner, FixtureSelector selector,
        CancellationToken cancellationToken = default) =>
        SettleCore(Reconstruct(ReadPlan(owner, selector)), cancellationToken);

    internal ValueTask<Result> SettleAsync(string owner, FixtureSelector selector, string notificationName,
        CancellationToken cancellationToken = default) =>
        SettleCore(Reconstruct(ReadPlan(owner, selector), notificationName), cancellationToken);

    private async ValueTask<Result> SettleCore(Plan plan, CancellationToken cancellationToken)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
        {
            RetryDeniedNotificationDeleteFixture(plan);
            return Finish(ReadPlan(plan.Owner, plan.Selector).Idle ? State.Incomplete : State.Pending, plan);
        }
        cancellationToken.ThrowIfCancellationRequested();
        string owner = plan.Owner;
        FixtureSelector selector = plan.Selector;
        Check(plan);
        if (!Enter(plan)) return Finish(State.Pending, plan);
        try
        {
            if (StatusUnknownNotificationUpdateCancellationSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateCancellationFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateCancellationPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateCancellationFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateCancellationAbsence? absence;
                lock (plans) unknownNotificationUpdateCancellationAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateCancellationAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusUnknownNotificationUpdateIndependentSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateIndependentFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateIndependentPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateIndependentFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateIndependentAbsence? absence;
                lock (plans) unknownNotificationUpdateIndependentAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateIndependentAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusDeniedNotificationUpdateSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusDeniedNotificationUpdateFixtureDrain? drain;
                    lock (plans) deniedNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistDeniedNotificationUpdateFixture(drain);
                    retried = true;
                }
                StatusDeniedNotificationUpdateAbsence? absence;
                lock (plans) deniedNotificationUpdateAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistDeniedNotificationUpdateAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            if (StatusUnknownNotificationUpdateSelector(selector))
            {
                bool retried = false;
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateFixture(drain);
                    retried = true;
                }
                StatusUnknownNotificationUpdateAbsence? absence;
                lock (plans) unknownNotificationUpdateAbsencePending.TryGetValue(plan, out absence);
                if (absence is not null)
                {
                    PersistUnknownNotificationUpdateAbsence(plan, absence);
                    retried = true;
                }
                if (retried) return Finish(State.Closing, plan);
            }
            using var deadline = new CancellationTokenSource(limits.Timeout, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            if (StatusNotificationCreateIndependentSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusNotificationCreateIndependentFixtureDrain? drain;
                    lock (plans) notificationCreateIndependentPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistNotificationCreateIndependentFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            if (StatusUnknownNotificationUpdateCancellationSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateCancellationFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateCancellationPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateCancellationFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            if (StatusUnknownNotificationUpdateIndependentSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateIndependentFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdateIndependentPending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateIndependentFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            if (StatusDeniedNotificationUpdateSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusDeniedNotificationUpdateFixtureDrain? drain;
                    lock (plans) deniedNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistDeniedNotificationUpdateFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            if (StatusUnknownNotificationUpdateSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusUnknownNotificationUpdateFixtureDrain? drain;
                    lock (plans) unknownNotificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistUnknownNotificationUpdateFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            if (StatusNotificationUpdateIndependentSelector(selector))
            {
                foreach (var receipt in plan.Receipts)
                {
                    StatusNotificationUpdateIndependentFixtureDrain? drain;
                    lock (plans) notificationUpdatePending.TryGetValue(receipt, out drain);
                    if (drain is null) continue;
                    PersistNotificationUpdateFixture(drain);
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return Finish(ReadPlan(owner, selector).Idle ? State.Incomplete : State.Pending, plan);
            }
            foreach (var receipt in plan.Receipts)
            {
                if (!receipt.Attempted || !receipt.Terminated) continue;
                var row = ReadPlan(owner, selector).Resources.Single(r => r.Id == plan.ResourceId);
                if (row.ActiveDispatch != receipt.Dispatch) continue;
                // Finalization evidence survives an earlier durable append failure.
                if (!row.InvocationTerminated || receipt.RemoteSettled)
                    journal.EndDispatch(owner, selector, plan.ResourceId, receipt.Dispatch, receipt.RemoteSettled);
                if (receipt.RemoteSettled) continue;
                await Status(plan, receipt, linked.Token).ConfigureAwait(false);
                if (receipt.RemoteSettled)
                    journal.SettleDispatch(owner, selector, plan.ResourceId, receipt.Dispatch);
                cancellationToken.ThrowIfCancellationRequested();
            }
            return Finish(ReadPlan(owner, selector).Resources.Any(r => r.ActiveDispatch != Guid.Empty)
                ? State.Pending : State.Incomplete, plan);
        }
        finally { Exit(plan); }
    }

    private async Task<State> Mutate(Plan plan, bool delete, CancellationToken token, CancellationToken caller = default)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
            return await MutateDeniedNotificationDelete(plan, delete, token, caller).ConfigureAwait(false);
        var receipt = new Receipt(delete ? Action.DeleteSubscription : Action.CreateSubscription);
        bool unknownCancellation = StatusUnknownNotificationUpdateCancellationSelector(plan.Selector);
        bool unknownIndependent = StatusUnknownNotificationUpdateIndependentSelector(plan.Selector);
        bool deniedUpdate = StatusDeniedNotificationUpdateSelector(plan.Selector);
        bool unknown = StatusUnknownNotificationUpdateSelector(plan.Selector);
        bool independentCreate = StatusNotificationCreateIndependentSelector(plan.Selector);
        bool independent = (StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || independentCreate;
        var committed = deniedUpdate ? BeginDeniedNotificationUpdateFixture(plan, plan.ResourceId, delete, token, caller) : unknownCancellation ? BeginUnknownNotificationUpdateCancellationFixture(plan, plan.ResourceId, delete, token, caller) : unknownIndependent ? BeginUnknownNotificationUpdateIndependentFixture(plan, plan.ResourceId, delete, token, caller) : unknown ? BeginUnknownNotificationUpdateFixture(plan, plan.ResourceId, delete, token, caller) : independentCreate ? BeginNotificationCreateIndependentFixture(plan, plan.ResourceId, delete, token, caller) :
            independent ? BeginNotificationUpdateFixture(plan, plan.ResourceId, delete, token, caller) : null;
        if (committed is not null) receipt.Dispatch = committed.Resources.Single(r => r.Id == plan.ResourceId).ActiveDispatch;
        lock (plan.History) plan.History.Add(receipt);
        var boundary = new BoundaryTransport(setup.Transport, plan, limits,
            delete ? RequestMethod.Delete : RequestMethod.Put, () =>
            {
                lock (plans)
                {
                    Require(!closed);
                    token.ThrowIfCancellationRequested();
                    if (independent)
                    {
                        Require(deniedUpdate
                            ? RoleFixtureJournal.SameStatusDeniedNotificationUpdateSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector))
                            : unknownCancellation
                            ? RoleFixtureJournal.SameStatusUnknownNotificationUpdateCancellationSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector))
                            : unknownIndependent
                            ? RoleFixtureJournal.SameStatusUnknownNotificationUpdateIndependentSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector))
                            : unknown
                            ? RoleFixtureJournal.SameStatusUnknownNotificationUpdateSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector))
                            : independentCreate
                            ? RoleFixtureJournal.SameStatusNotificationCreateIndependentSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector))
                            : RoleFixtureJournal.SameStatusNotificationUpdateIndependentSnapshot(committed!, ReadPlan(plan.Owner, plan.Selector)));
                        return;
                    }
                    receipt.Dispatch = journal.BeginDispatch(plan.Owner, plan.Selector, plan.ResourceId, delete,
                        snapshot => snapshot.LeaseId == plan.LeaseId && snapshot.Resources.Length == plan.Manifest.Count &&
                            plan.Manifest.All(m => snapshot.Resources.Count(r =>
                                r.Id == m.Id && r.Borrowed == m.Borrowed && r.CleanupOnly == m.CleanupOnly) == 1));
                }
            }, () => Presence(plan), selectedUpdate: independent && committed!.Resources.Single(r => r.Id == plan.ResourceId).SelectedAttempted,
            exclusiveCreation: OwnsExclusiveCreation(plan, ReadPlan(plan.Owner, plan.Selector)));
        receipt.Boundary = boundary;
        bool returned = false;
        try
        {
            var client = Client(setup, boundary);
            if (delete)
            {
                receipt.DeleteTask = client.GetEventSubscriptionResource(new(plan.ResourceId))
                    .DeleteAsync(WaitUntil.Started, token);
                receipt.NativeOperation = await receipt.DeleteTask.ConfigureAwait(false);
            }
            else
            {
                var data = new EventGridSubscriptionData { Destination = Destination(), Filter = Filter() };
                data.Labels.Add(Label(plan));
                receipt.CreateTask = client.GetEventSubscriptions(new(plan.Scope.Vault.ExportResourceId()))
                    .CreateOrUpdateAsync(WaitUntil.Started, plan.Scope.SubscriptionName, data, token);
                receipt.NativeOperation = await receipt.CreateTask.ConfigureAwait(false);
                if (receipt.CreateTask.Result.HasCompleted && receipt.CreateTask.Result.HasValue)
                    ValidateNative(plan, receipt.CreateTask.Result.Value.Data, boundary);
            }
            token.ThrowIfCancellationRequested();
            Require(boundary.Valid && boundary.Status is >= 200 and < 300);
            returned = true;
            // An admitted native response may still be a lazy ARM operation. Give the actual
            // wrapper one status attempt; cached completion is not a wire read.
            if ((boundary.Status is 200 or 201 && boundary.Succeeded || delete && boundary.Status == 204) &&
                !receipt.NativeOperation.HasCompleted)
                await Status(plan, receipt, token).ConfigureAwait(false);
            receipt.RemoteSettled |= !token.IsCancellationRequested && boundary.Valid && !boundary.HasAsync &&
                boundary.Status is 200 or 201 or 204 && receipt.NativeOperation.HasCompleted &&
                (!receipt.StatusAttempted || receipt.StatusValidated) && (delete || boundary.Terminal);
            receipt.Outcome = receipt.RemoteSettled
                ? delete || boundary.Succeeded ? State.Ready : State.Uncertain : State.Pending;
        }
        catch (Exception)
        {
            receipt.Outcome = boundary.Valid && boundary.Status is 401 or 403 ? State.Denied : State.Uncertain;
            receipt.RemoteSettled = !token.IsCancellationRequested && receipt.Outcome == State.Denied;
            if (token.IsCancellationRequested)
            {
                if (deniedUpdate) throw;
                throw new OperationCanceledException(token);
            }
        }
        finally
        {
            receipt.HttpStatus = boundary.Status;
            receipt.Terminated = true;
            if (!returned && !receipt.RemoteSettled) receipt.Outcome = State.Uncertain;
            // Do not clear buffers or owned configuration until actual native
            // create/delete/status tasks (including late transport work) finish.
            boundary.ClearBuffers();
            if (receipt.Attempted)
            {
                if (independent)
                {
                    Task? native = delete ? receipt.DeleteTask : receipt.CreateTask;
                    if (native is { IsCompleted: true } && boundary.FixtureDrainComplete &&
                        !token.IsCancellationRequested && !caller.IsCancellationRequested)
                    {
                        if (unknownCancellation)
                            RetainUnknownNotificationUpdateCancellationFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                        else if (unknownIndependent)
                            RetainUnknownNotificationUpdateIndependentFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                        else if (deniedUpdate)
                            RetainDeniedNotificationUpdateFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                        else if (unknown)
                            RetainUnknownNotificationUpdateFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                        else if (independentCreate)
                            RetainNotificationCreateIndependentFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                        else
                            RetainNotificationUpdateFixtureDrain(plan, receipt, committed!, plan.ResourceId, receipt.Dispatch,
                                receipt.RemoteSettled && receipt.Outcome == State.Ready, token, caller,
                                receipt.StatusTask is null ? [native] : [native, receipt.StatusTask]);
                    }
                    else journal.EndDispatch(plan.Owner, plan.Selector, plan.ResourceId, receipt.Dispatch, nativeSettled: false);
                }
                else journal.EndDispatch(plan.Owner, plan.Selector, plan.ResourceId, receipt.Dispatch, receipt.RemoteSettled);
            }
        }
        return receipt.Outcome;
    }

    private async Task Status(Plan plan, Receipt receipt, CancellationToken token)
    {
        if (receipt.StatusAttempted || receipt.NativeOperation is null ||
            receipt.Boundary is not { CanCheckStatus: true } boundary) return;
        receipt.StatusAttempted = true;
        boundary.BeginStatus();
        bool validated = false;
        bool cachedDelete = false;
        try
        {
            // The first update can initialize only the cached201 response.
            // Permit that initialization plus one actual resource GET, never
            // a second wire status read or a polling loop.
            for (int step = 0; step < 2; step++)
            {
                receipt.StatusTask = receipt.NativeOperation.UpdateStatusAsync(token).AsTask();
                using var response = await receipt.StatusTask.ConfigureAwait(false);
                if (receipt.CreateTask is { IsCompletedSuccessfully: true } task)
                {
                    Require(!task.Result.HasCompleted || task.Result.HasValue);
                    if (task.Result.HasCompleted && task.Result.HasValue)
                        ValidateNative(plan, task.Result.Value.Data, boundary);
                }
                if (boundary.StatusSent || receipt.NativeOperation.HasCompleted) break;
            }
            cachedDelete = receipt.DeleteTask is { IsCompletedSuccessfully: true } &&
                !boundary.StatusSent && !boundary.HasAsync && boundary.Status == 204;
            validated = !((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) ||
                receipt.StatusTask is { IsCompletedSuccessfully: true } && receipt.NativeOperation.HasCompleted &&
                boundary.Valid && (boundary.Succeeded || cachedDelete);
            receipt.StatusValidated = validated;
        }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            // A failed terminal native operation can throw. Only the validated
            // actual status response, not the thrown exception, can settle it.
            validated = !((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) && boundary.Valid && boundary.StatusSent && boundary.Terminal && !boundary.Succeeded &&
                receipt.NativeOperation.HasCompleted;
        }
        finally
        {
            receipt.RemoteSettled = validated && !token.IsCancellationRequested && boundary.Valid &&
                (boundary.StatusSent || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) &&
                (boundary.Terminal || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) && cachedDelete) &&
                receipt.NativeOperation.HasCompleted;
            if (receipt.RemoteSettled) receipt.Outcome = boundary.Succeeded ? State.Ready : State.Uncertain;
            if (!((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) boundary.ClearBuffers();
        }
    }

    private async Task<Result> ObserveCore(Plan plan, CancellationToken token, bool completingPreparation = false, CancellationToken caller = default)
    {
        var readTask = Read(plan, token, caller: caller);
        using var read = await readTask.ConfigureAwait(false);
        if (read.StatusUnknownIndependentRead is { } independentUnknownProof) lock (plans) statusUnknownIndependentOuterTasks.Add(independentUnknownProof, readTask);
        if (read.StatusUnknownCancellationRead is { } cancellationUnknownProof) lock (plans) statusUnknownCancellationOuterTasks.Add(cancellationUnknownProof, readTask);
        if (read.StatusDeniedUpdateRead is { } deniedProof) lock (plans) statusDeniedUpdateOuterTasks.Add(deniedProof, readTask);
        if (read.StatusUnknownRead is { } unknownProof) lock (plans) statusUnknownOuterTasks.Add(unknownProof, readTask);
        var snapshot = ReadPlan(plan.Owner, plan.Selector);
        if (plan.ObjectPlan is not null && snapshot.Closing && !read.Present &&
            snapshot.Resources.All(r => r.ActiveDispatch == Guid.Empty))
            snapshot = StatusDeniedNotificationUpdateSelector(plan.Selector)
                ? RecordDeniedNotificationUpdateAbsence(plan, read, token, caller)
                : StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)
                ? RecordUnknownNotificationUpdateCancellationAbsence(plan, read, token, caller)
                : StatusUnknownNotificationUpdateIndependentSelector(plan.Selector)
                ? RecordUnknownNotificationUpdateIndependentAbsence(plan, read, token, caller)
                : StatusUnknownNotificationUpdateSelector(plan.Selector)
                ? RecordUnknownNotificationUpdateAbsence(plan, read, token, caller)
                : StatusNotificationCreateIndependentSelector(plan.Selector)
                ? RecordNotificationCreateIndependentAbsence(plan, read, token, caller)
                : (StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector))
                ? RecordNotificationUpdateAbsence(plan, read, token, caller)
                : journal.RecordAbsence(plan.Owner, plan.Selector, plan.ResourceId);
        bool componentPrepared;
        lock (plans) componentPrepared = plan.ObjectPlan is null || completingPreparation || prepared.Contains(plan);
        bool ready = !plan.Restored && componentPrepared && (plan.Preparation == Preparation.Absent
            ? !read.Present : snapshot.Resources.Single(r => r.Id == plan.ResourceId).CreateAttempted &&
                read.Present && read.Owned && read.Succeeded &&
                read.Configuration is not null && SameConfiguration(read.Configuration, baseline));
        return new()
        {
            State = snapshot.Resources.Any(r => r.ActiveDispatch != Guid.Empty) ? State.Pending :
                plan.ObjectPlan is not null && snapshot.Released ? State.Released :
                snapshot.Closing ? State.Closing : ready ? State.Ready : State.Incomplete,
            Journal = snapshot,
            Receipts = plan.Receipts,
            Present = read.Present,
            Configuration = read.Configuration is null ? null : Copy(read.Configuration),
            ObservedAt = time.GetUtcNow(),
            StatusDeleteRead = read.StatusDeleteRead,
            StatusDeleteIndependentRead = read.StatusDeleteIndependentRead,
            StatusUpdateIndependentRead = read.StatusUpdateIndependentRead,
            StatusUnknownIndependentRead = read.StatusUnknownIndependentRead,
            StatusUnknownCancellationRead = read.StatusUnknownCancellationRead,
            StatusDeniedUpdateRead = read.StatusDeniedUpdateRead,
            StatusUnknownRead = read.StatusUnknownRead,
            StatusCreateIndependentRead = read.StatusCreateIndependentRead,
            StatusUpdateRead = read.StatusUpdateRead,
            StatusCreateRead = read.StatusCreateRead,
            NativeState = read.StatusDeleteRead is null && read.StatusDeleteIndependentRead is null && read.StatusUpdateRead is null &&
                read.StatusCreateRead is null && read.StatusUpdateIndependentRead is null && read.StatusCreateIndependentRead is null && read.StatusUnknownRead is null && read.StatusUnknownIndependentRead is null && read.StatusUnknownCancellationRead is null && read.StatusDeniedUpdateRead is null ? null : read.NativeState
        };
    }

    private sealed class Readback : IDisposable
    {
        internal Task? ActualTask;
        internal bool Drained;
        internal RoleFixtureJournal.Snapshot? Preimage;
        internal bool Present, Owned, Terminal, Succeeded;
        internal NotificationConfiguration? Configuration;
        internal string? NativeState;
        internal StatusNotificationDeleteReadProof? StatusDeleteRead;
        internal StatusNotificationDeleteIndependentReadProof? StatusDeleteIndependentRead;
        internal StatusNotificationUpdateIndependentReadProof? StatusUpdateIndependentRead;
        internal StatusUnknownNotificationUpdateIndependentReadProof? StatusUnknownIndependentRead;
        internal StatusUnknownNotificationUpdateCancellationReadProof? StatusUnknownCancellationRead;
        internal StatusDeniedNotificationUpdateReadProof? StatusDeniedUpdateRead;
        internal StatusDeniedNotificationDeleteReadProof? StatusDeniedDeleteRead;
        internal StatusUnknownNotificationUpdateReadProof? StatusUnknownRead;
        internal StatusNotificationCreateIndependentReadProof? StatusCreateIndependentRead;
        internal StatusNotificationUpdateReadProof? StatusUpdateRead;
        internal StatusNotificationCreateReadProof? StatusCreateRead;
        public void Dispose() => Configuration?.Dispose();
    }
    private async Task<Readback> Read(Plan plan, CancellationToken token, System.Action? validateSelected = null,
        Guid selectedDispatch = default, CancellationToken caller = default,
        StatusUnknownNotificationUpdateReadPhase? unknownPhase = null,
        StatusUnknownNotificationUpdateIndependentReadPhase? unknownIndependentPhase = null,
        StatusUnknownNotificationUpdateCancellationReadPhase? unknownCancellationPhase = null,
        StatusDeniedNotificationUpdateReadPhase? deniedUpdatePhase = null,
        StatusDeniedNotificationDeleteReadPhase? deniedDeletePhase = null)
    {
        var initial = ReadPlan(plan.Owner, plan.Selector);
        bool deniedDelete = StatusDeniedNotificationDeleteSelector(plan.Selector);
        bool unknownCancellation = StatusUnknownNotificationUpdateCancellationSelector(plan.Selector);
        var cancellationPhase = unknownCancellationPhase ?? (selectedDispatch == Guid.Empty ? StatusUnknownNotificationUpdateCancellationReadPhase.Baseline : StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown);
        if (unknownCancellation && !initial.Closing && prepared.Contains(plan))
            lock (plans) Require(statusUnknownCancellationSlots.Add((plan, cancellationPhase)));
        bool unknownIndependent = StatusUnknownNotificationUpdateIndependentSelector(plan.Selector);
        var independentPhase = unknownIndependentPhase ?? (selectedDispatch == Guid.Empty ? StatusUnknownNotificationUpdateIndependentReadPhase.Baseline : StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown);
        if (unknownIndependent && !initial.Closing && prepared.Contains(plan))
            lock (plans) Require(statusUnknownIndependentSlots.Add((plan, independentPhase)));
        bool deniedUpdate = StatusDeniedNotificationUpdateSelector(plan.Selector);
        var deniedPhase = deniedUpdatePhase ?? (selectedDispatch == Guid.Empty
            ? StatusDeniedNotificationUpdateReadPhase.Baseline : StatusDeniedNotificationUpdateReadPhase.Selected);
        if (deniedUpdate && prepared.Contains(plan) && (!initial.Closing || deniedUpdatePhase == StatusDeniedNotificationUpdateReadPhase.Cleanup))
            lock (plans) Require(statusDeniedUpdateSlots.Add((plan, deniedPhase)));
        bool unknown = StatusUnknownNotificationUpdateSelector(plan.Selector);
        var phase = unknownPhase ?? (selectedDispatch == Guid.Empty ? StatusUnknownNotificationUpdateReadPhase.Baseline : StatusUnknownNotificationUpdateReadPhase.SelectedUnknown);
        if (unknown && !initial.Closing && prepared.Contains(plan))
            lock (plans) Require(statusUnknownSlots.Add((plan, phase)));
        bool exclusive = initial.NotificationAbsentCreate is not null;
        if (exclusive) Require(OwnsExclusiveCreation(plan, initial));
        bool create = StatusNotificationCreateCancellationSelector(plan.Selector);
        bool update = create || (StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)));
        bool independent = StatusNotificationDeleteIndependentSelector(plan.Selector);
        bool strict = update || independent || StatusNotificationDeleteCancellationSelector(plan.Selector);
        bool selectedUpdate = update && !deniedDelete && (selectedDispatch != Guid.Empty ||
            ReadPlan(plan.Owner, plan.Selector).Resources.Single(r => r.Id == plan.ResourceId).SelectedAttempted);
        DateTimeOffset startedAt = strict ? time.GetUtcNow() : default;
        using var boundary = new BoundaryTransport(observer.Transport, plan, limits, RequestMethod.Get,
            beforeSend: validateSelected, present: strict || validateSelected is null ? () => Presence(plan) : null,
            selectedUpdate: selectedUpdate, exclusiveCreation: exclusive,
            unknownPhase: unknown ? phase : null, unknownIndependentPhase: unknownIndependent ? independentPhase : null,
            unknownCancellationPhase: unknownCancellation ? cancellationPhase : null);
        Task<Response<EventSubscriptionResource>>? nativeTask = null;
        Readback? result = null;
        try
        {
            try
            {
                nativeTask = Client(observer, boundary).GetEventSubscriptionResource(new(plan.ResourceId)).GetAsync(token);
                var response = await nativeTask.ConfigureAwait(false);
                using var raw = response.GetRawResponse();
                Require(boundary.Valid && boundary.Status == 200);
                if (strict) Require(boundary.ParserComplete);
                ValidateNative(plan, response.Value.Data, boundary);
                bool owned = !exclusive && response.Value.Data.Labels.Contains(Label(plan), StringComparer.Ordinal);
                if (exclusive)
                {
                    var snapshot = ReadPlan(plan.Owner, plan.Selector);
                    var creation = snapshot.NotificationAbsentCreate!;
                    Require(OwnsExclusiveCreation(plan, snapshot));
                    if (selectedDispatch != Guid.Empty)
                    {
                        lock (plans)
                            Require(!snapshot.Closing && creation.InvocationDispatch == selectedDispatch &&
                                creation.SettledDispatch == Guid.Empty && exclusiveStarts.TryGetValue(plan, out var start) &&
                                start.SelectedDispatch == selectedDispatch);
                    }
                    else
                    {
                        // Empty labels are never generic ownership. Only settled
                        // history plus continuity and a fresh complete digest match
                        // can authorize deletion; a candidate S remains unowned.
                        Require(snapshot.Closing && creation.SettledDispatch != Guid.Empty &&
                            creation.SettledDispatch == creation.InvocationDispatch &&
                            boundary.Configuration is not null &&
                            ConfigurationDigest(boundary.Configuration) == creation.ConfigurationSha256);
                        owned = true;
                    }
                }
                else Require(owned);
                if (strict)
                    Require(response.Value.Data.Labels.Count == (exclusive ? 0 : 1) &&
                        ((unknown && phase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown ||
                            unknownIndependent && independentPhase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown ||
                            unknownCancellation && cancellationPhase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown) ? boundary.NativeState == "Unknown" : boundary.Succeeded) &&
                        boundary.Configuration is not null &&
                        (baselineConfiguration is null || (selectedUpdate
                            ? boundary.Configuration.Endpoint.Reveal() == baseline.Endpoint.Reveal() &&
                                boundary.Configuration.EventTypes.SequenceEqual([VaultNotificationEvent.SecretNewVersionCreated]) &&
                                boundary.Configuration.DeliveryAttributes.Count == 0
                            : SameConfiguration(boundary.Configuration, baseline))));
                result = new()
                {
                    Present = true,
                    Owned = owned,
                    Terminal = boundary.Terminal,
                    Succeeded = boundary.Succeeded,
                    NativeState = boundary.NativeState,
                    Configuration = boundary.Configuration is null ? null : Copy(boundary.Configuration)
                };
            }
            catch (RequestFailedException exception) when (boundary.Valid && boundary.Status == 404 &&
                (!strict || exception.Status == 404 && exception.ErrorCode == "NotFound" && boundary.ParserComplete))
            { result = new(); }
            if (strict) token.ThrowIfCancellationRequested();
            // Storage disposal is part of the proof, not a later diagnostic.
            boundary.Dispose();
            if (((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)))
            {
                Require(nativeTask is { IsCompleted: true } && boundary.ParserComplete);
                result!.ActualTask = nativeTask;
                result.Drained = true;
                result.Preimage = deniedDelete ? FreezeDeniedNotificationDelete(initial) : deniedUpdate ? FreezeDeniedNotificationUpdateFixture(initial) : unknownCancellation ? FreezeUnknownNotificationUpdateCancellationFixture(initial) : unknownIndependent ? FreezeUnknownNotificationUpdateIndependentFixture(initial) : unknown ? FreezeUnknownNotificationUpdateFixture(initial) : StatusNotificationCreateIndependentSelector(plan.Selector)
                    ? FreezeNotificationCreateIndependentFixture(initial) : FreezeNotificationUpdateFixture(initial);
            }
            DateTimeOffset finishedAt = strict ? time.GetUtcNow() : default;
            if (strict) token.ThrowIfCancellationRequested();
            if (deniedDelete && deniedDeletePhase is { } deletePhase)
            {
                Require(!closed && finishedAt >= startedAt && nativeTask is { IsCompleted: true } && boundary.ParserComplete &&
                    result is { Drained: true } &&
                    RoleFixtureJournal.SameStatusDeniedNotificationDeleteSnapshot(initial, ReadPlan(plan.Owner, plan.Selector)));
                if (deletePhase == StatusDeniedNotificationDeleteReadPhase.Baseline)
                    Require(nativeTask.IsCompletedSuccessfully && result is { Present: true, Succeeded: true, Configuration: not null } &&
                        boundary.Status == 200 && selectedDispatch == Guid.Empty && result.NativeState == "Succeeded");
                else if (deletePhase == StatusDeniedNotificationDeleteReadPhase.Selected || !result.Present)
                    Require(nativeTask.IsFaulted && boundary.Status == 404 &&
                        result is { Present: false, Configuration: null, NativeState: null } &&
                        (deletePhase != StatusDeniedNotificationDeleteReadPhase.Selected || selectedDispatch != Guid.Empty));
                if (!result.Present || deletePhase == StatusDeniedNotificationDeleteReadPhase.Baseline)
                    result.StatusDeniedDeleteRead = new(plan, selectedDispatch, deletePhase, nativeTask,
                        boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, boundary.Status!.Value,
                        result.Present, result.NativeState, startedAt, finishedAt);
            }
            if (strict && !deniedDelete && !plan.Restored && plan.ObjectPlan is { Restored: false } &&
                nativeTask is { IsCompleted: true })
            {
                lock (plans)
                {
                    Require(!closed && finishedAt >= startedAt);
                    var snapshot = ReadPlan(plan.Owner, plan.Selector);
                    if (prepared.Contains(plan) && (!snapshot.Closing || deniedUpdate && deniedUpdatePhase == StatusDeniedNotificationUpdateReadPhase.Cleanup || unknown && unknownPhase == StatusUnknownNotificationUpdateReadPhase.ReleaseTerminal ||
                        unknownIndependent && unknownIndependentPhase == StatusUnknownNotificationUpdateIndependentReadPhase.ReleaseTerminal ||
                        unknownCancellation && unknownCancellationPhase == StatusUnknownNotificationUpdateCancellationReadPhase.ReleaseTerminal))
                    {
                        if (create)
                        {
                            Require(RoleFixtureJournal.StatusNotificationCreateRoot(snapshot) &&
                                (exclusive && selectedDispatch == Guid.Empty
                                    ? plan.Preparation == Preparation.Absent &&
                                        snapshot.NotificationAbsentCreate!.InvocationDispatch == Guid.Empty &&
                                        result is { Present: false, Configuration: null } &&
                                        nativeTask.IsFaulted && boundary.Status == 404
                                    : result is { Present: true, Succeeded: true, Configuration: not null } &&
                                        nativeTask.IsCompletedSuccessfully && boundary.Status == 200 &&
                                        (plan.Preparation == Preparation.Present || exclusive && selectedDispatch != Guid.Empty)));
                            var proof = new StatusNotificationCreateReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!,
                                boundary.Status!.Value, result!.Present, result.NativeState, startedAt, finishedAt,
                                boundary.RawLabels);
                            statusCreateReads.Add(proof, result.Configuration is null ? null : Copy(result.Configuration));
                            result.StatusCreateRead = proof;
                        }
                        else if (StatusNotificationCreateIndependentSelector(plan.Selector))
                        {
                            Require(RoleFixtureJournal.StatusNotificationCreateIndependentRoot(snapshot) &&
                                result is { Present: true, Succeeded: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200);
                            var proof = new StatusNotificationCreateIndependentReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt);
                            statusCreateIndependentPending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusCreateIndependentRead = proof;
                        }
                        else if (unknownCancellation)
                        {
                            Require(RoleFixtureJournal.StatusUnknownNotificationUpdateCancellationRoot(snapshot) &&
                                RoleFixtureJournal.SameStatusUnknownNotificationUpdateCancellationSnapshot(initial, snapshot) &&
                                result is { Present: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200 &&
                                result.NativeState == (cancellationPhase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown ? "Unknown" : "Succeeded"));
                            var proof = new StatusUnknownNotificationUpdateCancellationReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt, cancellationPhase);
                            statusUnknownCancellationPending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusUnknownCancellationRead = proof;
                        }
                        else if (unknownIndependent)
                        {
                            Require(RoleFixtureJournal.StatusUnknownNotificationUpdateIndependentRoot(snapshot) &&
                                RoleFixtureJournal.SameStatusUnknownNotificationUpdateIndependentSnapshot(initial, snapshot) &&
                                result is { Present: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200 &&
                                result.NativeState == (independentPhase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown ? "Unknown" : "Succeeded"));
                            var proof = new StatusUnknownNotificationUpdateIndependentReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt, independentPhase);
                            statusUnknownIndependentPending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusUnknownIndependentRead = proof;
                        }
                        else if (deniedUpdate)
                        {
                            Require(RoleFixtureJournal.StatusDeniedNotificationUpdateRoot(snapshot) &&
                                RoleFixtureJournal.SameStatusDeniedNotificationUpdateSnapshot(initial, snapshot) &&
                                result is { Present: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200 &&
                                result.NativeState == "Succeeded");
                            var proof = new StatusDeniedNotificationUpdateReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt, deniedPhase);
                            statusDeniedUpdatePending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusDeniedUpdateRead = proof;
                        }
                        else if (unknown)
                        {
                            Require(RoleFixtureJournal.StatusUnknownNotificationUpdateRoot(snapshot) &&
                                RoleFixtureJournal.SameStatusUnknownNotificationUpdateSnapshot(initial, snapshot) &&
                                result is { Present: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200 &&
                                result.NativeState == (phase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown ? "Unknown" : "Succeeded"));
                            var proof = new StatusUnknownNotificationUpdateReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt, phase);
                            statusUnknownPending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusUnknownRead = proof;
                        }
                        else if ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)))
                        {
                            Require(RoleFixtureJournal.StatusNotificationUpdateIndependentRoot(snapshot) &&
                                result is { Present: true, Succeeded: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200);
                            var proof = new StatusNotificationUpdateIndependentReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt);
                            statusUpdateIndependentPending.Add(proof, (Copy(result.Configuration), [token, caller]));
                            result.StatusUpdateIndependentRead = proof;
                        }
                        else if (update)
                        {
                            Require(RoleFixtureJournal.StatusNotificationUpdateRoot(snapshot) &&
                                result is { Present: true, Succeeded: true, Configuration: not null } &&
                                nativeTask.IsCompletedSuccessfully && boundary.Status == 200);
                            var proof = new StatusNotificationUpdateReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, 200,
                                result.NativeState!, startedAt, finishedAt);
                            statusUpdateReads.Add(proof, Copy(result.Configuration));
                            result.StatusUpdateRead = proof;
                        }
                        else if (independent)
                        {
                            Require(RoleFixtureJournal.StatusNotificationDeleteIndependentRoot(snapshot));
                            var proof = new StatusNotificationDeleteIndependentReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, boundary.Status!.Value,
                                result!.Present, result.NativeState, startedAt, finishedAt);
                            statusDeleteIndependentReads.Add(proof);
                            result.StatusDeleteIndependentRead = proof;
                        }
                        else
                        {
                            Require(RoleFixtureJournal.StatusNotificationDeleteRoot(snapshot));
                            var proof = new StatusNotificationDeleteReadProof(plan, selectedDispatch, nativeTask,
                                boundary.RequestSha256!, boundary.ResponseSha256!, boundary.NativeRequestId!, boundary.Status!.Value,
                                result!.Present, result.NativeState, startedAt, finishedAt);
                            statusDeleteReads.Add(proof);
                            result.StatusDeleteRead = proof;
                        }
                    }
                }
            }
            return result!;
        }
        catch { result?.Dispose(); throw; }

    }

    private void ValidateNative(Plan plan, EventGridSubscriptionData data, BoundaryTransport boundary)
    {
        if (StatusNotificationDeleteIndependentSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)))
            Require(data.Id?.ToString() == plan.ResourceId && data.Name == plan.Scope.SubscriptionName &&
                data.ResourceType.ToString() == ResourceType && data.Topic == plan.Scope.Vault.ExportResourceId());
        Require(Same(data.Id?.ToString(), plan.ResourceId) && Same(data.Name, plan.Scope.SubscriptionName) &&
            Same(data.Topic, plan.Scope.Vault.ExportResourceId()) &&
            (boundary.ExclusiveCreation ? data.Labels.Count == 0 : data.Labels.Contains(Label(plan), StringComparer.Ordinal)) &&
            data.ProvisioningState?.ToString() == boundary.NativeState &&
            data.Destination is WebHookEventSubscriptionDestination);
        if (boundary.RawEvents is { } raw)
            Require(data.Filter is not null && data.Filter.IncludedEventTypes.SequenceEqual(raw));
        if (boundary.Configuration is not { } configuration) return;
        Require(data.Destination is WebHookEventSubscriptionDestination webhook &&
            webhook.Endpoint?.OriginalString == configuration.Endpoint.Reveal() &&
            webhook.DeliveryAttributeMappings.Count == configuration.DeliveryAttributes.Count);
        var destination = (WebHookEventSubscriptionDestination)data.Destination;
        for (int i = 0; i < configuration.DeliveryAttributes.Count; i++)
        {
            var expected = configuration.DeliveryAttributes[i];
            var actual = destination.DeliveryAttributeMappings[i];
            Require(actual.Name == expected.Name && (actual switch
            {
                StaticDeliveryAttributeMapping s => expected.Kind == NotificationAttributeKind.Static &&
                    s.Value == expected.Value.Reveal() && s.IsSecret == expected.IsSecret,
                DynamicDeliveryAttributeMapping d => expected.Kind == NotificationAttributeKind.Dynamic &&
                    d.SourceField == expected.Value.Reveal(),
                _ => false
            }));
        }
    }

    private WebHookEventSubscriptionDestination Destination()
    {
        var value = new WebHookEventSubscriptionDestination { Endpoint = new(baseline.Endpoint.Reveal()) };
        value.DeliveryAttributeMappings.Clear();
        foreach (var a in baseline.DeliveryAttributes)
            value.DeliveryAttributeMappings.Add(a.Kind == NotificationAttributeKind.Static
                ? new StaticDeliveryAttributeMapping { Name = a.Name, Value = a.Value.Reveal(), IsSecret = a.IsSecret }
                : new DynamicDeliveryAttributeMapping { Name = a.Name, SourceField = a.Value.Reveal() });
        return value;
    }
    private EventSubscriptionFilter Filter()
    {
        var filter = new EventSubscriptionFilter();
        foreach (var e in baseline.EventTypes) filter.IncludedEventTypes.Add("Microsoft.KeyVault." + e);
        return filter;
    }
    private static NotificationConfiguration Copy(NotificationConfiguration configuration) =>
        new(configuration.Endpoint.Reveal(), configuration.EventTypes, configuration.DeliveryAttributes);
    private static bool SameConfiguration(NotificationConfiguration a, NotificationConfiguration b) =>
        a.Endpoint.Reveal() == b.Endpoint.Reveal() && a.EventTypes.Order().SequenceEqual(b.EventTypes.Order()) &&
        a.DeliveryAttributes.Count == b.DeliveryAttributes.Count &&
        a.DeliveryAttributes.All(x => b.DeliveryAttributes.Any(y => x.Name == y.Name && x.Kind == y.Kind &&
            x.IsSecret == y.IsSecret && x.Value.Reveal() == y.Value.Reveal()));
    private static string Label(Plan plan) => "secretkit-fixture-" + plan.Selector.Nonce.ToString("N");

    private ArmClient Client(Authority authority, BoundaryTransport boundary)
    {
        var options = new ArmClientOptions { Environment = new(new Uri(Origin), Origin), Transport = boundary };
        options.SetApiVersion(ResourceType, Revision);
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        return new(new AudienceCredential(authority.Credential), null, options);
    }
    private sealed class AudienceCredential(TokenCredential inner) : TokenCredential
    {
        private static void Check(TokenRequestContext context) =>
            Require(context.Scopes.Length == 1 && context.Scopes[0] == Origin + "/.default");
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken)
        {
            Check(context);
            return inner.GetToken(context, cancellationToken);
        }
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken cancellationToken)
        {
            Check(context);
            return inner.GetTokenAsync(context, cancellationToken);
        }
    }
    private RoleFixtureJournal.Snapshot ReadPlan(string owner, FixtureSelector selector)
    {
        RoleFixtureJournal.Snapshot snapshot;
        try { snapshot = journal.Read(owner, selector); }
        catch (RoleFixtureJournal.StatusDeniedNotificationDeleteHistoryException)
        { RevokeDeniedNotificationDelete(selector); throw; }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateCancellationHistoryException)
        { RevokeUnknownNotificationUpdateCancellationFixture(selector); throw; }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateIndependentHistoryException)
        { RevokeUnknownNotificationUpdateIndependentFixture(selector); throw; }
        catch (RoleFixtureJournal.StatusDeniedNotificationUpdateHistoryException)
        { RevokeDeniedNotificationUpdateFixture(selector); throw; }
        catch (RoleFixtureJournal.StatusUnknownNotificationUpdateHistoryException)
        { RevokeUnknownNotificationUpdateFixture(selector); throw; }
        catch (RoleFixtureJournal.StatusNotificationCreateIndependentHistoryException)
        { RevokeNotificationCreateIndependentFixture(selector); throw; }
        catch (RoleFixtureJournal.StatusNotificationUpdateIndependentHistoryException)
        { RevokeNotificationUpdateFixture(selector); throw; }
        Require((!StatusDeniedNotificationDeleteSelector(selector) ||
            !deniedNotificationDeleteRevoked.ContainsKey(selector.Nonce) &&
            ownedVaultSource is not null && ownedVaultSource.MatchesStatusDeniedNotificationDeleteOperation(selector) &&
            RoleFixtureJournal.StatusDeniedNotificationDeleteRoot(snapshot)) &&
            ((!StatusDeniedNotificationDeleteSelector(selector) && ownedVaultSource?.StatusDeniedNotificationDeleteProfile != true) ||
                StatusDeniedNotificationDeleteSelector(selector)) &&
            (!StatusDeniedNotificationUpdateSelector(selector) || !deniedNotificationUpdateRevoked.ContainsKey(selector.Nonce) &&
            RoleFixtureJournal.StatusDeniedNotificationUpdateRoot(snapshot)) && (!StatusUnknownNotificationUpdateCancellationSelector(selector) || !unknownNotificationUpdateCancellationRevoked.ContainsKey(selector.Nonce) &&
            RoleFixtureJournal.StatusUnknownNotificationUpdateCancellationRoot(snapshot)) && (!StatusUnknownNotificationUpdateIndependentSelector(selector) || !unknownNotificationUpdateIndependentRevoked.ContainsKey(selector.Nonce) &&
            RoleFixtureJournal.StatusUnknownNotificationUpdateIndependentRoot(snapshot)) && (!StatusUnknownNotificationUpdateSelector(selector) || !unknownNotificationUpdateRevoked.ContainsKey(selector.Nonce) &&
            RoleFixtureJournal.StatusUnknownNotificationUpdateRoot(snapshot)) && MatchesHost(snapshot) && (!(StatusNotificationUpdateIndependentSelector(selector) || StatusUnknownNotificationUpdateSelector(selector)) ||
            !notificationUpdateRevoked.ContainsKey(selector.Nonce) && (StatusUnknownNotificationUpdateSelector(selector) || RoleFixtureJournal.StatusNotificationUpdateIndependentRoot(snapshot))) &&
            (!StatusNotificationCreateIndependentSelector(selector) || !notificationCreateIndependentRevoked.ContainsKey(selector.Nonce) &&
                RoleFixtureJournal.StatusNotificationCreateIndependentRoot(snapshot)));
        return snapshot;
    }
    private bool MatchesHost(RoleFixtureJournal.Snapshot snapshot)
    {
        if (ownedVaultSource is not null)
            return ownedRoots.TryGetValue(snapshot.Selector.Nonce, out var parent) &&
                parent.VaultId == host.Vault.ExportResourceId() && parent.Owner == snapshot.Owner &&
                parent.Selector == snapshot.Selector && parent.LeaseId == snapshot.LeaseId &&
                parent.Manifest.Count == snapshot.Resources.Length && parent.Manifest.All(m =>
                    snapshot.Resources.Count(r => r.Id == m.Id && r.Borrowed == m.Borrowed && r.CleanupOnly == m.CleanupOnly) == 1);
        string prefix = host.Vault.ExportResourceId() + "/providers/" + ResourceType + "/skn-";
        return snapshot.Resources.Length == 2 && snapshot.Resources.Count(r => r.Borrowed &&
            r.Id == host.Vault.ExportResourceId()) == 1 && snapshot.Resources.Count(r => !r.Borrowed &&
            !r.CleanupOnly && r.Id.StartsWith(prefix, StringComparison.Ordinal) &&
            r.Id[prefix.Length..] is { Length: 32 } suffix && suffix.All(char.IsAsciiHexDigit)) == 1;
    }
    private Plan Reconstruct(RoleFixtureJournal.Snapshot snapshot, string? notificationName = null)
    {
        lock (plans)
        {
            Require(!closed);
            Require((ownedVaultSource is null) == (notificationName is null));
            string id;
            if (ownedVaultSource is not null)
            {
                Require(notificationName is not null);
                Require(ownedRoots.TryGetValue(snapshot.Selector.Nonce, out var parent) &&
                    parent.OwnedNotificationNames.Contains(notificationName, StringComparer.Ordinal));
                id = parent.VaultId + VaultFixtureProvisioner.NotificationPrefix + notificationName;
            }
            else id = snapshot.Resources.Single(r => !r.Borrowed).Id;
            if (plans.TryGetValue((snapshot.Selector.Nonce, id), out var plan))
            {
                Require(plan.Owner == snapshot.Owner && plan.Selector == snapshot.Selector && plan.LeaseId == snapshot.LeaseId);
                return plan;
            }
            Require(ownedVaultSource is null); // Owned children are declared or explicitly restored by the factory.
            var restored = new Plan(source, snapshot.Owner, snapshot.Selector, snapshot.LeaseId,
                new(host.Vault, id[(id.LastIndexOf('/') + 1)..]), Preparation.Absent, restored: true, manifest: snapshot.Resources)
            { Consumed = 1 };
            plans.Add((snapshot.Selector.Nonce, id), restored);
            return restored; // Baseline and task history are deliberately unknown.
        }
    }
    private void Check(Plan plan)
    {
        lock (plans) Require(!closed && plan is not null && ReferenceEquals(plan.Source, source) &&
            (ownedVaultSource?.StatusDeniedNotificationDeleteProfile == true) == StatusDeniedNotificationDeleteSelector(plan.Selector) &&
            (!StatusDeniedNotificationDeleteSelector(plan.Selector) || ownedVaultSource!.MatchesStatusDeniedNotificationDeleteOperation(plan.Selector)) &&
            plans.TryGetValue((plan.Selector.Nonce, plan.ResourceId), out var retained) && ReferenceEquals(retained, plan) &&
            (plan.ObjectPlan is null || ownedVaultSource is not null &&
                ownedRoots.TryGetValue(plan.Selector.Nonce, out var parent) && ReferenceEquals(parent, plan.ObjectPlan)));
    }
    private bool Enter(Plan plan, bool preparation = false)
    {
        // Acquiring a borrower and closing/draining use the same source lock.
        // A pre-close Check followed by an unlocked Wait would admit late work.
        lock (plans)
        {
            Check(plan);
            if (!plan.Gate.Wait(0)) return false;
            try
            {
                if (StatusDeniedNotificationDeleteSelector(plan.Selector))
                    InvalidateDeniedNotificationDeleteAbsence(plan);
                if (plan.ObjectPlan is null) return true;
                Require(ownedVaultSource is not null &&
                    ownedVaultSource.MatchesOwnedPlan(plan.ObjectPlan, ReadPlan(plan.Owner, plan.Selector)));
                if (ownedVaultSource.TryEnterNotification(plan.ObjectPlan, preparation)) return true;
                plan.Gate.Release();
                return false;
            }
            catch { plan.Gate.Release(); throw; }
        }
    }
    private void Exit(Plan plan)
    {
        try
        {
            if (plan.ObjectPlan is not null)
            {
                Require(ownedVaultSource is not null);
                ownedVaultSource.ExitNotification(plan.ObjectPlan);
            }
        }
        finally { plan.Gate.Release(); }
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
        {
            StatusDeniedNotificationDeleteFixtureDrain? drain;
            lock (plans) deniedNotificationDeleteDrains.TryGetValue(plan, out drain);
            if (drain is not null)
            {
                Require(plan.ObjectPlan?.Busy == 0);
                journal.EndStatusDeniedNotificationDeleteFixtureDispatch(plan.Owner, plan.Selector, plan.LeaseId, drain);
                lock (plans) deniedNotificationDeleteDrains.Remove(plan);
            }
        }
    }
    private void InvalidateDeniedNotificationDeleteAbsence(Plan plan)
    {
        foreach (var pair in deniedNotificationDeleteFixtureFacts)
            if (ReferenceEquals(pair.Value.Plan, plan) && pair.Value.Stage == DeniedNotificationDeleteFixtureStage.Absence)
                deniedNotificationDeleteFixtureFacts.TryRemove(pair.Key, out _);
        lock (plans)
        {
            foreach (var proof in deniedNotificationDeleteReads.Keys.Where(p => ReferenceEquals(p.Plan, plan) &&
                p.Phase == StatusDeniedNotificationDeleteReadPhase.Cleanup).ToArray())
                deniedNotificationDeleteReads.Remove(proof);
        }
    }
    private void Presence(Plan plan)
    {
        if (StatusDeniedNotificationDeleteSelector(plan.Selector))
        {
            InvalidateDeniedNotificationDeleteAbsence(plan);
            var image = journal.Read(plan.Owner, plan.Selector);
            if (image.Closing)
            {
                if (image.Resources.Any(r => r.SelectedAttempted))
                    RevokeDeniedNotificationDelete(plan.Selector);
                journal.RecordPresence(plan.Owner, plan.Selector, plan.ResourceId);
            }
            return;
        }
        if (StatusUnknownNotificationUpdateCancellationSelector(plan.Selector))
        {
            foreach (var pair in unknownNotificationUpdateCancellationFixtureFacts)
                if (pair.Value.Plan.Selector == plan.Selector && pair.Value.Stage == UnknownNotificationUpdateCancellationFixtureStage.Absence)
                    unknownNotificationUpdateCancellationFixtureFacts.TryRemove(pair.Key, out _);
            lock (plans) unknownNotificationUpdateCancellationAbsencePending.Remove(plan);
        }
        if (StatusUnknownNotificationUpdateIndependentSelector(plan.Selector))
        {
            foreach (var pair in unknownNotificationUpdateIndependentFixtureFacts)
                if (pair.Value.Plan.Selector == plan.Selector && pair.Value.Stage == UnknownNotificationUpdateIndependentFixtureStage.Absence)
                    unknownNotificationUpdateIndependentFixtureFacts.TryRemove(pair.Key, out _);
            lock (plans) unknownNotificationUpdateIndependentAbsencePending.Remove(plan);
        }
        if (StatusDeniedNotificationUpdateSelector(plan.Selector))
        {
            foreach (var pair in deniedNotificationUpdateFixtureFacts)
                if (pair.Value.Plan.Selector == plan.Selector && pair.Value.Stage == DeniedNotificationUpdateFixtureStage.Absence)
                    deniedNotificationUpdateFixtureFacts.TryRemove(pair.Key, out _);
            lock (plans) deniedNotificationUpdateAbsencePending.Remove(plan);
        }
        if (StatusUnknownNotificationUpdateSelector(plan.Selector))
        {
            foreach (var pair in unknownNotificationUpdateFixtureFacts)
                if (pair.Value.Plan.Selector == plan.Selector && pair.Value.Stage == UnknownNotificationUpdateFixtureStage.Absence)
                    unknownNotificationUpdateFixtureFacts.TryRemove(pair.Key, out _);
            lock (plans) unknownNotificationUpdateAbsencePending.Remove(plan);
        }
        if (journal.Read(plan.Owner, plan.Selector).Closing)
            journal.RecordPresence(plan.Owner, plan.Selector, plan.ResourceId);
    }
    private Result Finish(State state, Plan plan, bool? present = null) => new()
    {
        State = state,
        Journal = journal.Read(plan.Owner, plan.Selector),
        Receipts = plan.Receipts,
        Present = present,
        ObservedAt = time.GetUtcNow()
    };
    public ValueTask DisposeAsync()
    {
        TaskCompletionSource ready;
        Task task;
        lock (plans)
        {
            if (disposal is not null) return new(disposal);
            closed = true;
            ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
            task = disposal = ready.Task;
        }
        _ = DrainAndComplete();
        return new(task);

        async Task DrainAndComplete()
        {
            try
            {
                Plan[] retained;
                lock (plans) retained = plans.Values.ToArray();
                await Drain(retained).ConfigureAwait(false);
                ready.SetResult();
            }
            catch (Exception exception) { ready.SetException(exception); }
        }
    }
    private async Task Drain(Plan[] retained)
    {
        Exception? failure = null;
        // A failed close append must not skip draining already admitted native
        // borrowers, or clear the configuration underneath their SDK tasks.
        foreach (var plan in retained.DistinctBy(p => p.Selector.Nonce))
            try { CloseSelectedRoot(plan.Owner, plan.Selector); }
            catch (Exception exception) { failure ??= exception; }
        foreach (var plan in retained)
        {
            await plan.Gate.WaitAsync().ConfigureAwait(false);
            plan.Gate.Release();
        }
        Task[] notificationDeleteWork;
        lock (plans) notificationDeleteWork = deniedNotificationDeleteWork.ToArray();
        // The public tasks carry their own failures; disposal joins their
        // post-borrower finalizers before zeroing protected source storage.
        await Task.WhenAll(notificationDeleteWork).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        try
        {
            baselineConfiguration?.Dispose();
            foreach (var read in deniedNotificationDeleteReads.Values) read.Configuration?.Dispose();
            foreach (var pending in statusUnknownIndependentPending.Values) pending.Configuration.Dispose();
            foreach (var pending in statusUnknownCancellationPending.Values) pending.Configuration.Dispose();
            foreach (var pending in statusDeniedUpdatePending.Values) pending.Configuration.Dispose();
            foreach (var pending in statusUnknownPending.Values) pending.Configuration.Dispose();
            foreach (var configuration in statusUnknownIndependentReads.Values) configuration.Dispose();
            foreach (var configuration in statusUnknownCancellationReads.Values) configuration.Dispose();
            foreach (var configuration in statusDeniedUpdateReads.Values) configuration.Dispose();
            foreach (var configuration in statusUnknownReads.Values) configuration.Dispose();
            foreach (var pending in statusUpdateIndependentPending.Values) pending.Configuration.Dispose();
            foreach (var pending in statusCreateIndependentPending.Values) pending.Configuration.Dispose();
            foreach (var configuration in statusUpdateIndependentReads.Values) configuration.Dispose();
            foreach (var configuration in statusCreateIndependentReads.Values) configuration.Dispose();
            foreach (var configuration in statusUpdateReads.Values) configuration.Dispose();
            foreach (var configuration in statusCreateReads.Values) configuration?.Dispose();
        }
        finally
        {
            prepared.Clear();
            deniedNotificationDeleteReads.Clear();
            deniedNotificationDeleteSlots.Clear();
            deniedNotificationDeleteAuthorities.Clear();
            deniedNotificationDeleteFixtureFacts.Clear();
            deniedNotificationDeleteAdmissions.Clear();
            deniedNotificationDeleteDrains.Clear();
            deniedNotificationDeleteAbsences.Clear();
            statusUnknownIndependentPending.Clear();
            statusUnknownCancellationPending.Clear();
            statusDeniedUpdatePending.Clear();
            statusUnknownPending.Clear();
            statusUnknownIndependentReads.Clear();
            statusUnknownCancellationReads.Clear();
            statusDeniedUpdateReads.Clear();
            statusUnknownReads.Clear();
            statusUnknownIndependentTokens.Clear();
            statusUnknownCancellationTokens.Clear();
            statusDeniedUpdateTokens.Clear();
            statusUnknownTokens.Clear();
            statusUnknownIndependentOuterTasks.Clear();
            statusUnknownCancellationOuterTasks.Clear();
            statusDeniedUpdateOuterTasks.Clear();
            statusUnknownOuterTasks.Clear();
            statusUnknownIndependentSlots.Clear();
            statusUnknownCancellationSlots.Clear();
            statusDeniedUpdateSlots.Clear();
            statusUnknownSlots.Clear();
            unknownNotificationUpdateIndependentFixtureFacts.Clear();
            unknownNotificationUpdateCancellationFixtureFacts.Clear();
            deniedNotificationUpdateFixtureFacts.Clear();
            unknownNotificationUpdateFixtureFacts.Clear();
            unknownNotificationUpdateIndependentPending.Clear();
            unknownNotificationUpdateCancellationPending.Clear();
            deniedNotificationUpdatePending.Clear();
            unknownNotificationUpdatePending.Clear();
            unknownNotificationUpdateIndependentAbsencePending.Clear();
            unknownNotificationUpdateCancellationAbsencePending.Clear();
            deniedNotificationUpdateAbsencePending.Clear();
            unknownNotificationUpdateAbsencePending.Clear();
            statusDeleteReads.Clear();
            statusDeleteIndependentReads.Clear();
            statusUpdateIndependentPending.Clear();
            statusCreateIndependentPending.Clear();
            statusUpdateIndependentTokens.Clear();
            statusCreateIndependentTokens.Clear();
            statusUpdateIndependentReads.Clear();
            statusCreateIndependentReads.Clear();
            notificationUpdateFixtureFacts.Clear();
            notificationCreateIndependentFixtureFacts.Clear();
            statusUpdateReads.Clear();
            statusCreateReads.Clear();
        }
        if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
    }
    private static State FailureState(Exception exception) =>
        exception is RequestFailedException { Status: 401 or 403 } ? State.Denied : State.Uncertain;
    private static bool Same(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    private static void Require([DoesNotReturnIf(false)] bool value) { if (!value) throw Failure(); }
    private static InvalidOperationException Failure() => new("notification-fixture-boundary");
    public override string ToString() => "[NotificationFixtureProvisioner]";

    // Fixed source-selected resource only. No arbitrary polling URI, redirects,
    // action reads, paging, fallback credentials, retries or mutation replay.
    internal sealed class BoundaryTransport(HttpPipelineTransport inner, Plan plan, Limits limits,
        RequestMethod method, System.Action? beforeSend = null, System.Action? present = null,
        bool selectedUpdate = false, bool exclusiveCreation = false,
        StatusUnknownNotificationUpdateReadPhase? unknownPhase = null,
        StatusUnknownNotificationUpdateIndependentReadPhase? unknownIndependentPhase = null,
        StatusUnknownNotificationUpdateCancellationReadPhase? unknownCancellationPhase = null)
        : HttpPipelineTransport, IDisposable
    {
        internal bool ExclusiveCreation => exclusiveCreation;
        private readonly List<OwnedStream> buffers = [];
        private int sends;
        private bool statusMode;
        private readonly OwnedArmResponse.Storage parserStorage = new();
        private OwnedArmResponse.ParserCustody? parser;
        private readonly List<OwnedArmResponse.ParserCustody> fixtureParsers = [];
        private bool fixtureDisposed, fixtureDisposalFailed, fixtureEmpty;
        // A lazy201 can be ignored by the SDK. Only its actual native
        // status GET may supply the downstream parse, never a readback.
        internal bool FixtureDrainComplete => ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) &&
            fixtureDisposed && !fixtureDisposalFailed && Valid &&
            (fixtureEmpty && fixtureParsers.Count == 0 ||
                fixtureParsers.Count != 0 && fixtureParsers.All(p => p.Complete && !p.Invalid) ||
                method == RequestMethod.Put && StatusSent && fixtureParsers is [var initial, var final] &&
                    !initial.Invalid && final.Complete && !final.Invalid);
        private System.Action? validateReadCompletion;
        internal bool ParserComplete
        {
            get { validateReadCompletion?.Invoke(); return parser is { Complete: true, Invalid: false }; }
        }
        internal string? RequestSha256 { get; private set; }
        internal string? ResponseSha256 { get; private set; }
        internal string? NativeRequestId { get; private set; }
        internal string? RawLabels { get; private set; }
        internal bool Valid { get; private set; }
        internal int? Status { get; private set; }
        internal bool HasAsync { get; private set; }
        internal bool StatusSent { get; private set; }
        internal string? NativeState { get; private set; }
        internal bool Terminal => NativeState is "Succeeded" or "Failed" or "Canceled" or "Cancelled";
        internal bool Succeeded => NativeState == "Succeeded";
        internal string[]? RawEvents { get; private set; }
        internal NotificationConfiguration? Configuration { get; private set; }
        // One actual resource status GET is permitted, never a foreign or
        // unbounded status endpoint. Unsupported native polling remains pending.
        internal bool CanCheckStatus => Valid && (Status is 200 or 201 or 204 || Status == 202 && HasAsync);
        internal void BeginStatus()
        {
            Require(!statusMode);
            statusMode = true;
            // Native lazy initialization can re-read the initial response
            // after its model materialization consumed this owned stream.
            foreach (var buffer in buffers) buffer.Position = 0;
        }
        public override Request CreateRequest() => inner.CreateRequest();
        public override void Process(HttpMessage message) => throw Failure();
        public override async ValueTask ProcessAsync(HttpMessage message)
        {
            message.CancellationToken.ThrowIfCancellationRequested();
            var uri = message.Request.Uri.ToUri();
            Require(uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
                uri.Fragment.Length == 0 && Same(uri.GetLeftPart(UriPartial.Authority), Origin) &&
                Same(uri.AbsolutePath, plan.ResourceId) && uri.Query == "?api-version=" + Revision &&
                message.Request.Method == (statusMode ? RequestMethod.Get : method) &&
                ++sends <= (statusMode ? 2 : 1));
            if (statusMode) { Require(!StatusSent); StatusSent = true; }
            Valid = false;
            Status = null;
            NativeState = null;
            RawEvents = null;
            Configuration?.Dispose();
            Configuration = null;
            if (message.Request.Content is { } content)
            {
                Require(!statusMode && method == RequestMethod.Put);
                Require(content.TryComputeLength(out long size) && size <= limits.MaximumRequestBytes && size >= 0);
                using var writer = new RequestBuffer(limits.MaximumRequestBytes);
                await content.WriteToAsync(writer, message.CancellationToken).ConfigureAwait(false);
                Require(writer.Length == size);
                var frozen = new OwnedStream(writer.Written.Span, leaveOpen: true);
                buffers.Add(frozen);
                message.Request.Content = RequestContent.Create(frozen.Bytes);
                content.Dispose();
            }
            else Require(statusMode || method != RequestMethod.Put);
            Headers(message.Request.Headers.Select(h => (h.Name, h.Value)));
            if (!statusMode) beforeSend?.Invoke();
            if (((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) && method != RequestMethod.Get)
            {
                var fixtureRequest = message.Request;
                var fixtureHeaders = fixtureRequest.Headers.ToArray();
                var fixtureContent = fixtureRequest.Content;
                void CheckFixture()
                {
                    Require(ReferenceEquals(message.Request, fixtureRequest) && fixtureHeaders.SequenceEqual(fixtureRequest.Headers) &&
                        ReferenceEquals(fixtureRequest.Content, fixtureContent) && fixtureRequest.Uri.ToUri().AbsoluteUri == uri.AbsoluteUri &&
                        fixtureRequest.Method == (statusMode ? RequestMethod.Get : method) &&
                        fixtureHeaders.Select(h => h.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == fixtureHeaders.Length &&
                        fixtureRequest.Headers.TryGetValue("Authorization", out var auth) && auth.StartsWith("Bearer ", StringComparison.Ordinal) &&
                        auth.Length > 7 && !fixtureHeaders.Any(h => new[] { "Content-Encoding", "Transfer-Encoding", "Content-Range", "Range" }
                            .Contains(h.Name, StringComparer.OrdinalIgnoreCase)));
                    message.CancellationToken.ThrowIfCancellationRequested();
                }
                CheckFixture();
                message.BufferResponse = false;
                try { await inner.ProcessAsync(message).ConfigureAwait(false); }
                finally { if (message.HasResponse) parserStorage.Own(message.Response); }
                CheckFixture();
                Status = message.Response.Status;
                if (method == RequestMethod.Delete && !statusMode)
                {
                    var response = message.Response;
                    var headers = response.Headers.ToArray();
                    Headers(headers.Select(h => (h.Name, h.Value)));
                    Require(Status is 200 or 204 && headers.Select(h => h.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == headers.Length &&
                        !headers.Any(h => new[] { "Location", "Azure-AsyncOperation", "Operation-Location", "Retry-After", "Content-Encoding", "Transfer-Encoding", "Content-Range" }
                            .Contains(h.Name, StringComparer.OrdinalIgnoreCase)));
                    var lengths = headers.Where(h => h.Name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).ToArray();
                    Require(lengths.Length == 0 || lengths is ["0"]);
                    var stream = response.ContentStream;
                    if (stream is not null)
                    {
                        parserStorage.Own(stream);
                        byte[] one = new byte[1];
                        parserStorage.Own(one);
                        Require(await stream.ReadAsync(one, message.CancellationToken).ConfigureAwait(false) == 0);
                    }
                    CheckFixture();
                    Require(ReferenceEquals(message.Response, response) && ReferenceEquals(response.ContentStream, stream) &&
                        response.Status == Status && headers.SequenceEqual(response.Headers));
                    var empty = new MemoryStream([], writable: false);
                    parserStorage.Own(empty);
                    message.Response = new OwnedArmResponse(response.Status, response.ReasonPhrase, response.ClientRequestId, headers, empty);
                    fixtureEmpty = true;
                }
                else
                {
                    var response = message.Response;
                    var stream = response.ContentStream;
                    var body = await OwnedArmResponse.CaptureAsync(message, limits.MaximumResponseBytes, parserStorage, allowContinuation: !statusMode)
                        .ConfigureAwait(false);
                    CheckFixture();
                    Require(ReferenceEquals(response.ContentStream, stream) && body.Response.Status is 200 or 201 &&
                        body.Bytes.Length <= limits.MaximumRowBytes);
                    foreach (string name in new[] { "Location", "Azure-AsyncOperation", "Operation-Location" })
                        if (body.Response.Headers.TryGetValue(name, out var next))
                        {
                            Require(!statusMode && next == Origin + plan.ResourceId + "?api-version=" + Revision);
                            HasAsync = true;
                        }
                    using var json = JsonDocument.Parse(body.Bytes, new JsonDocumentOptions { MaxDepth = limits.MaximumDepth });
                    Unique(json.RootElement);
                    Parse(json.RootElement);
                    Require(Configuration is not null && Succeeded);
                    parser = OwnedArmResponse.ParserCustody.Install(message, body.Response, body.Bytes, parserStorage,
                        requireRebuffer: false, requireDownstreamRead: true);
                    fixtureParsers.Add(parser);
                }
                Valid = true;
                return;
            }
            bool strict = method == RequestMethod.Get && (StatusNotificationDeleteCancellationSelector(plan.Selector) ||
                StatusNotificationDeleteIndependentSelector(plan.Selector) ||
                (StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) ||
                StatusNotificationCreateCancellationSelector(plan.Selector));
            var originalRequest = message.Request;
            var requestHeaders = strict ? message.Request.Headers.ToArray() : [];
            void CheckRequest()
            {
                if (!strict) return;
                if (((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)))
                    Require(requestHeaders.Select(h => h.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == requestHeaders.Length &&
                        originalRequest.Headers.TryGetValue("Authorization", out var auth) &&
                        auth.StartsWith("Bearer ", StringComparison.Ordinal) && auth.Length > 7 &&
                        !originalRequest.Headers.Contains("Range") && uri.AbsoluteUri == Origin + plan.ResourceId + "?api-version=" + Revision &&
                        (!originalRequest.Headers.TryGetValue("Host", out var host) || host == "management.azure.com"));
                Require(ReferenceEquals(message.Request, originalRequest) &&
                    message.Request.Method == RequestMethod.Get && message.Request.Content is null &&
                    message.Request.Uri.ToUri().AbsoluteUri == uri.AbsoluteUri &&
                    requestHeaders.SequenceEqual(message.Request.Headers) &&
                    !requestHeaders.Any(h => new[] { "Content-Encoding", "Transfer-Encoding", "Content-Range" }
                        .Contains(h.Name, StringComparer.OrdinalIgnoreCase)));
                var lengths = requestHeaders.Where(h => h.Name.Equals("Content-Length",
                    StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).ToArray();
                Require(lengths.Length == 0 || lengths is ["0"]);
            }
            CheckRequest();
            message.BufferResponse = false;
            try { await inner.ProcessAsync(message).ConfigureAwait(false); }
            finally
            {
                if (strict && message.HasResponse)
                {
                    parserStorage.Own(message.Response);
                    if (((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)) && message.Response.Status == 200)
                        present?.Invoke();
                }
            }
            Status = message.Response.Status;
            try
            {
                // Any positive concrete read invalidates previous absence before
                // parsing, even if its payload proves foreign or malformed.
                if (Status == 200) present?.Invoke();
                message.CancellationToken.ThrowIfCancellationRequested();
                if (strict)
                {
                    CheckRequest();
                    var originalResponse = message.Response;
                    int originalStatus = originalResponse.Status;
                    string originalReason = originalResponse.ReasonPhrase, originalClientId = originalResponse.ClientRequestId;
                    var originalHeaders = originalResponse.Headers.ToArray();
                    Stream? originalStream = originalResponse.ContentStream;
                    var body = await OwnedArmResponse.CaptureAsync(message, limits.MaximumResponseBytes,
                        parserStorage).ConfigureAwait(false);
                    CheckRequest();
                    void CheckResponse()
                    {
                        Require(originalResponse.Status == originalStatus &&
                            originalResponse.ReasonPhrase == originalReason &&
                            originalResponse.ClientRequestId == originalClientId &&
                            originalHeaders.SequenceEqual(originalResponse.Headers) &&
                            ReferenceEquals(originalResponse.ContentStream, originalStream));
                    }
                    CheckResponse();
                    Headers(body.Response.Headers.Select(h => (h.Name, h.Value)));
                    Require(Status == body.Response.Status && Status is 200 or 404 &&
                        body.Bytes.Length <= limits.MaximumRowBytes);
                    using var json = JsonDocument.Parse(body.Bytes, new JsonDocumentOptions { MaxDepth = limits.MaximumDepth });
                    Unique(json.RootElement);
                    if (Status == 200)
                    {
                        Parse(json.RootElement);
                        Require(((unknownPhase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown ||
                            unknownIndependentPhase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown ||
                            unknownCancellationPhase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown) ? NativeState == "Unknown" : Succeeded) && Configuration is not null &&
                            Configuration.EventTypes.SequenceEqual([selectedUpdate
                                ? VaultNotificationEvent.SecretNewVersionCreated : VaultNotificationEvent.SecretNearExpiry]) &&
                            Configuration.DeliveryAttributes.Count == 0);
                    }
                    else
                    {
                        var root = json.RootElement;
                        Require(root.ValueKind == JsonValueKind.Object &&
                            root.EnumerateObject().Count() == 1 && root.TryGetProperty("error", out _));
                        var error = root.GetProperty("error");
                        Require(error.ValueKind == JsonValueKind.Object &&
                            error.EnumerateObject().All(p => p.Name is "code" or "message") &&
                            Text(error, "code") == "NotFound");
                        if (error.TryGetProperty("message", out var text))
                            Require(text.ValueKind == JsonValueKind.String && text.GetString() is { Length: <= 4096 });
                    }
                    RequestSha256 = Convert.ToHexString(SHA256.HashData(
                        System.Text.Encoding.UTF8.GetBytes("GET " + uri.AbsoluteUri)));
                    ResponseSha256 = body.Sha256;
                    NativeRequestId = body.NativeRequestId;
                    parser = OwnedArmResponse.ParserCustody.Install(message, body.Response, body.Bytes,
                        parserStorage, requireRebuffer: false, requireDownstreamRead: true);
                    validateReadCompletion = CheckResponse;
                    Valid = true;
                    return;
                }
                Require(Status is >= 200 and < 300 or >= 400 and < 600);
                Headers(message.Response.Headers.Select(h => (h.Name, h.Value)));
                foreach (string name in new[] { "Location", "Azure-AsyncOperation", "Operation-Location" })
                    if (message.Response.Headers.TryGetValues(name, out var links))
                    {
                        HasAsync = true;
                        var values = links.ToArray();
                        Require(values.Length == 1 && values[0] == Origin + plan.ResourceId + "?api-version=" + Revision);
                    }
                if (message.Response.Headers.TryGetValues("Content-Length", out var lengths))
                {
                    var values = lengths.ToArray();
                    Require(values.Length == 1 && long.TryParse(values[0], NumberStyles.None,
                        CultureInfo.InvariantCulture, out long size) && size >= 0 && size <= limits.MaximumResponseBytes);
                }
                using var writer = new RequestBuffer(limits.MaximumResponseBytes);
                byte[] chunk = new byte[4096];
                try
                {
                    using var input = message.Response.ContentStream;
                    if (input is not null)
                    {
                        int count;
                        while ((count = await input.ReadAsync(chunk.AsMemory(), message.CancellationToken).ConfigureAwait(false)) != 0)
                            writer.Write(chunk.AsSpan(0, count));
                    }
                }
                finally { CryptographicOperations.ZeroMemory(chunk); }
                Require(Status != 204 || writer.Length == 0);
                var frozen = new OwnedStream(writer.Written.Span, leaveOpen: true);
                buffers.Add(frozen);
                message.Response.ContentStream = frozen;
                if (writer.Length != 0)
                {
                    using var document = JsonDocument.Parse(frozen.Bytes,
                        new JsonDocumentOptions { MaxDepth = limits.MaximumDepth });
                    Unique(document.RootElement);
                    if (Status is 200 or 201)
                    {
                        Require(writer.Length <= limits.MaximumRowBytes);
                        Parse(document.RootElement);
                    }
                }
                else Require(Status is not (200 or 201));
                Valid = true;
            }
            catch { message.Response.Dispose(); throw; }
        }
        private void Headers(IEnumerable<(string Name, string Value)> headers)
        {
            int count = 0, bytes = 0;
            foreach (var header in headers)
            {
                bytes = checked(bytes + System.Text.Encoding.UTF8.GetByteCount(header.Name) +
                    System.Text.Encoding.UTF8.GetByteCount(header.Value));
                Require(++count <= limits.MaximumHeaders && bytes <= limits.MaximumHeaderBytes);
            }
        }
        private void Parse(JsonElement root)
        {
            if ((StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) ||
                StatusNotificationCreateCancellationSelector(plan.Selector) ||
                StatusNotificationDeleteIndependentSelector(plan.Selector))
                Require(root.ValueKind == JsonValueKind.Object &&
                    root.EnumerateObject().All(p => p.Name is "id" or "name" or "type" or "properties"));
            Require(Same(Text(root, "id"), plan.ResourceId) && Same(Text(root, "name"), plan.Scope.SubscriptionName) &&
                Text(root, "type") == ResourceType);
            var p = root.GetProperty("properties");
            if (StatusNotificationDeleteIndependentSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector)))
                Require(Text(root, "id") == plan.ResourceId && Text(root, "name") == plan.Scope.SubscriptionName &&
                    Text(p, "topic") == plan.Scope.Vault.ExportResourceId());
            Require(Same(Text(p, "topic"), plan.Scope.Vault.ExportResourceId()) &&
                !root.TryGetProperty("nextLink", out _) && !p.TryGetProperty("error", out _) &&
                !p.TryGetProperty("errors", out _));
            NativeState = Text(p, "provisioningState");
            Require(NativeState is "Succeeded" or "Creating" or "Updating" or "Deleting" or
                "AwaitingManualAction" or "Failed" or "Canceled" or "Cancelled" ||
                StatusUnknownNotificationUpdateSelector(plan.Selector) && unknownPhase == StatusUnknownNotificationUpdateReadPhase.SelectedUnknown && NativeState == "Unknown" ||
                StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) && unknownIndependentPhase == StatusUnknownNotificationUpdateIndependentReadPhase.SelectedUnknown && NativeState == "Unknown" ||
                StatusUnknownNotificationUpdateCancellationSelector(plan.Selector) && unknownCancellationPhase == StatusUnknownNotificationUpdateCancellationReadPhase.SelectedUnknown && NativeState == "Unknown");
            if (exclusiveCreation)
            {
                Require(!p.TryGetProperty("labels", out var emptyLabels) ||
                    emptyLabels.ValueKind == JsonValueKind.Array && emptyLabels.GetArrayLength() == 0);
                RawLabels = p.TryGetProperty("labels", out _) ? "empty-array" : "absent";
            }
            else
            {
                var labels = p.GetProperty("labels");
                Require(labels.ValueKind == JsonValueKind.Array && labels.GetArrayLength() == 1 &&
                    labels[0].GetString() == Label(plan));
            }
            var destination = p.GetProperty("destination");
            Require(Text(destination, "endpointType") == "WebHook");
            if ((StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) ||
                StatusNotificationCreateCancellationSelector(plan.Selector) ||
                StatusNotificationDeleteIndependentSelector(plan.Selector))
                Require(destination.EnumerateObject().All(p => p.Name is "endpointType" or "properties"));
            var settings = destination.GetProperty("properties");
            var filter = p.GetProperty("filter");
            if (!filter.TryGetProperty("includedEventTypes", out var events) ||
                events.ValueKind != JsonValueKind.Array) return;
            Require(events.GetArrayLength() is >= 1 and <= 3);
            RawEvents = events.EnumerateArray().Select(e => e.GetString() ?? throw Failure()).ToArray();
            // Raw native strings are compared with native strings. Enum parsing
            // accepts exactly the three supported symbolic names, never numeric.
            VaultNotificationEvent[] supported = RawEvents.Select(e => e switch
            {
                "Microsoft.KeyVault.SecretNewVersionCreated" => VaultNotificationEvent.SecretNewVersionCreated,
                "Microsoft.KeyVault.SecretNearExpiry" => VaultNotificationEvent.SecretNearExpiry,
                "Microsoft.KeyVault.SecretExpired" => VaultNotificationEvent.SecretExpired,
                _ => throw Failure()
            }).ToArray();
            Require(supported.Distinct().Count() == supported.Length);
            if (!settings.TryGetProperty("endpointUrl", out var endpoint) || endpoint.ValueKind != JsonValueKind.String ||
                Masked(endpoint.GetString()) || !settings.TryGetProperty("deliveryAttributeMappings", out var attributes) ||
                attributes.ValueKind != JsonValueKind.Array) return;
            Require(attributes.GetArrayLength() <= 10);
            // Extra filtering/destination settings cannot be silently projected
            // into an apparently exact supported configuration.
            if (settings.EnumerateObject().Any(q => q.Name is not ("endpointUrl" or "endpointBaseUrl" or "deliveryAttributeMappings")) ||
                filter.EnumerateObject().Any(q => q.Name != "includedEventTypes" &&
                    !(q.Name == "advancedFilters" && q.Value.ValueKind == JsonValueKind.Array && q.Value.GetArrayLength() == 0)) ||
                p.EnumerateObject().Any(q => q.Name is not ("topic" or "provisioningState" or "labels" or "destination" or "filter")))
                return;
            List<NotificationDeliveryAttribute> rows = [];
            try
            {
                foreach (var row in attributes.EnumerateArray())
                {
                    string kind = Text(row, "type");
                    var properties = row.GetProperty("properties");
                    string field = kind == "Static" ? "value" : "sourceField";
                    Require(kind is "Static" or "Dynamic");
                    if (row.EnumerateObject().Any(q => q.Name is not ("name" or "type" or "properties")) ||
                        properties.EnumerateObject().Any(q => q.Name != field && (kind != "Static" || q.Name != "isSecret")))
                        return;
                    if (!properties.TryGetProperty(field, out var value) || value.ValueKind != JsonValueKind.String ||
                        Masked(value.GetString())) return;
                    bool secret = false;
                    if (kind == "Static")
                    {
                        if (!properties.TryGetProperty("isSecret", out var flag) ||
                            flag.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return;
                        secret = flag.GetBoolean();
                    }
                    else if (properties.TryGetProperty("isSecret", out _)) return;
                    rows.Add(new(Text(row, "name"), kind == "Static" ? NotificationAttributeKind.Static :
                        NotificationAttributeKind.Dynamic, value.GetString()!, secret));
                }
                Configuration = new(endpoint.GetString()!, supported, rows);
                if ((StatusNotificationUpdateCancellationSelector(plan.Selector) || ((StatusNotificationUpdateIndependentSelector(plan.Selector) || StatusDeniedNotificationUpdateSelector(plan.Selector) || StatusDeniedNotificationDeleteSelector(plan.Selector) || StatusUnknownNotificationUpdateSelector(plan.Selector) || StatusUnknownNotificationUpdateIndependentSelector(plan.Selector) || StatusUnknownNotificationUpdateCancellationSelector(plan.Selector)) || StatusNotificationCreateIndependentSelector(plan.Selector))) ||
                    StatusNotificationCreateCancellationSelector(plan.Selector) ||
                    StatusNotificationDeleteIndependentSelector(plan.Selector))
                {
                    var full = new Uri(Configuration.Endpoint.Reveal(), UriKind.Absolute);
                    Require(full.Scheme == "https" && full.UserInfo.Length == 0 && full.Fragment.Length == 0);
                    if (settings.TryGetProperty("endpointBaseUrl", out var endpointBase))
                        Require(endpointBase.ValueKind == JsonValueKind.String &&
                            endpointBase.GetString() == full.GetLeftPart(UriPartial.Path));
                }
            }
            finally { foreach (var row in rows) row.Dispose(); }
        }
        private static bool Masked(string? text) => string.IsNullOrEmpty(text) ||
            text.Contains('*') || text is "[REDACTED]" or "<redacted>";
        private static string Text(JsonElement element, string name) =>
            element.GetProperty(name).GetString() is { Length: > 0 and <= 4096 } value ? value : throw Failure();
        private static void Unique(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var property in element.EnumerateObject()) { Require(names.Add(property.Name)); Unique(property.Value); }
            }
            else if (element.ValueKind == JsonValueKind.Array)
                foreach (var item in element.EnumerateArray()) Unique(item);
        }
        internal void ClearBuffers()
        {
            try { parserStorage.Dispose(); fixtureDisposed = true; }
            catch { fixtureDisposalFailed = true; throw; }
            finally
            {
                foreach (var buffer in buffers) buffer.Clear();
                buffers.Clear();
                Configuration?.Dispose();
                Configuration = null;
            }
        }
        public void Dispose() => ClearBuffers();
    }

    // Native Response.Content uses MemoryStream's whole-buffer contract when
    // materializing a cached response more than once. This storage has already
    // been bounded and drained; it is not the asynchronous ingress barrier.
    internal sealed class OwnedStream : MemoryStream
    {
        private readonly byte[] bytes;
        private readonly bool leaveOpen;
        private bool disposed;
        internal OwnedStream(ReadOnlySpan<byte> data, bool leaveOpen = false) : this(data.ToArray(), leaveOpen) { }
        private OwnedStream(byte[] data, bool leaveOpen) : base(data, 0, data.Length, writable: false, publiclyVisible: true)
        {
            bytes = data;
            this.leaveOpen = leaveOpen;
        }
        internal ReadOnlyMemory<byte> Bytes => bytes;
        protected override void Dispose(bool disposing)
        {
            if (disposing && !leaveOpen) Clear();
        }
        internal void Clear()
        {
            if (!disposed)
            {
                disposed = true;
                CryptographicOperations.ZeroMemory(bytes);
                base.Dispose(true);
            }
        }
    }
    internal sealed class RequestBuffer(int maximum) : Stream
    {
        private readonly byte[] bytes = new byte[maximum];
        private int length;
        internal ReadOnlyMemory<byte> Written => bytes.AsMemory(0, length);
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => length;
        public override long Position { get => length; set => throw Failure(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw Failure();
        public override long Seek(long offset, SeekOrigin origin) => throw Failure();
        public override void SetLength(long value) => throw Failure();
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Require(buffer.Length <= maximum - length);
            buffer.CopyTo(bytes.AsSpan(length));
            length += buffer.Length;
        }
        public override void WriteByte(byte value)
        {
            Require(length < maximum);
            bytes[length++] = value;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
            base.Dispose(disposing);
        }
    }
}
