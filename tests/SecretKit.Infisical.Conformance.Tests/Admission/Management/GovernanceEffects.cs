using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal interface IAuditEventObserver
{
    ValueTask<OwnedAuditScope> ProvisionAsync(string ownedName, bool projectScope,
        IInfisicalTokenSource setup, IInfisicalTokenSource administrative, IInfisicalTokenSource observer,
        CancellationToken token);
    // Subscribe to the actual producer event before triggering under runtime authority.
    ValueTask<TriggeredAuditEvent> TriggerAsync(OwnedAuditScope scope, AuditEventClass eventClass,
        string correlation, IInfisicalTokenSource runtime, CancellationToken token);
    ValueTask<AuditEventFacts> ObserveAsync(OwnedAuditScope scope, TriggeredAuditEvent triggered,
        IInfisicalTokenSource observer, CancellationToken token);
    ValueTask<AuditCleanupFacts> RemoveOwnedAsync(OwnedAuditScope scope, IInfisicalTokenSource setup, CancellationToken token);
}

internal sealed record OwnedAuditScope([property: JsonIgnore] string OrganizationId,
    [property: JsonIgnore] string? ProjectId, [property: JsonIgnore] string OwnedName)
{
    public override string ToString() => "[OwnedAuditScope]";
}

internal sealed record TriggeredAuditEvent([property: JsonIgnore] string Id, [property: JsonIgnore] string Correlation,
    [property: JsonIgnore] string OrganizationId, [property: JsonIgnore] string? ProjectId,
    AuditEventClass EventClass, [property: JsonIgnore] string EventType, DateTimeOffset From, DateTimeOffset Until,
    [property: JsonIgnore] string Actor, [property: JsonIgnore] string ActorType, [property: JsonIgnore] string Environment,
    [property: JsonIgnore] string SecretKey, [property: JsonIgnore] string SecretPath,
    [property: JsonIgnore] string EventMetadata, [property: JsonIgnore] string UserAgentType)
{
    public override string ToString() => "[TriggeredAuditEvent]";
}

internal sealed record AuditEventFacts([property: JsonIgnore] string Correlation, int ProducedEvents,
    [property: JsonIgnore] IReadOnlyList<string> PersistedEventIds,
    IReadOnlyList<AuditEventClass> EnabledClasses)
{
    public override string ToString() => "[AuditEventFacts]";
}

internal sealed record AuditCleanupFacts([property: JsonIgnore] OwnedAuditScope Scope, int RemainingOrganizations, int RemainingProjects)
{
    public override string ToString() => "[AuditCleanupFacts]";
}

internal interface IShareRecipientObserver
{
    ValueTask<SecretOutcome<SharedSecretMetadata>> FindOwnedAsync(string organizationId, string name,
        IInfisicalTokenSource observer, CancellationToken token);
    ValueTask<ShareAccessFacts> ObserveViewsAsync(string shareId, IInfisicalTokenSource observer, CancellationToken token);
    // Access once with the actual recipient, then test a denied recipient and the exact expiry boundary.
    // Expiry uses a subscribed provider clock/state event, not a sleep or poll.
    ValueTask<ShareDeliveryFacts> DeliverAsync(string organizationId, string shareId, SecretMaterial? password,
        IInfisicalTokenSource runtime, IInfisicalTokenSource denied, CancellationToken token);
}

internal sealed record ShareAccessFacts([property: JsonIgnore] string ShareId, int ConsumedViews)
{
    public override string ToString() => "[ShareAccessFacts]";
}

// Optional independent original-request journal. Arming precedes the SDK send.
// Fence observes/drains only that original; it never accesses or deletes a share.
internal interface IShareOriginalObserver : IShareRecipientObserver
{
    ValueTask<ShareCreationArm> ArmCreationAsync(ShareCreation intent, CancellationToken token);
    ValueTask<ShareCreationFence> FenceCreationAsync(ShareCreation intent, CancellationToken token);
    ValueTask ArmAsync(ShareOriginal original, CancellationToken token);
    ValueTask<ShareOriginalFence> FenceAsync(ShareOriginal original, CancellationToken token);
}

internal sealed record ShareCreation([property: JsonIgnore] NativeCaseDefinition Case,
    [property: JsonIgnore] string Nonce, [property: JsonIgnore] string Organization, [property: JsonIgnore] string OwnedName,
    NativeIdentityRole Role, [property: JsonIgnore] string InputHash)
{
    public override string ToString() => "[ShareCreation]";
}

internal sealed record ShareCreationArm([property: JsonIgnore] ShareCreation Intent,
    [property: JsonIgnore] System.Collections.Immutable.ImmutableHashSet<string> ExistingIds)
{
    public override string ToString() => "[ShareCreationArm]";
}

internal sealed record ShareCreationFence([property: JsonIgnore] ShareCreation Intent, int Requests,
    int TerminalRequests, int Commits, [property: JsonIgnore] string? CommittedId, bool ExcludesLateWork)
{
    internal bool AccountsFor(ShareCreationArm arm, DispatchEvidence disposition) =>
        Intent == arm.Intent && ExcludesLateWork && Requests is 0 or 1 && TerminalRequests == Requests &&
        Commits >= 0 && Commits <= Requests && (Commits == 0 ? CommittedId is null :
            !string.IsNullOrWhiteSpace(CommittedId) && !CommittedId.Any(char.IsControl) &&
            !arm.ExistingIds.Contains(CommittedId)) && (disposition switch
            {
                DispatchEvidence.NotDispatched => Requests == 0,
                DispatchEvidence.Rejected or DispatchEvidence.Conflict => Requests == 1 && Commits == 0,
                DispatchEvidence.Applied => Commits == 1,
                DispatchEvidence.PossiblyDispatched or DispatchEvidence.Pending => Requests == 1,
                _ => false
            });
    public override string ToString() => "[ShareCreationFence]";
}

internal sealed record ShareOriginal([property: JsonIgnore] NativeCaseDefinition Case,
    [property: JsonIgnore] string Nonce, [property: JsonIgnore] string Organization,
    [property: JsonIgnore] string ShareId, [property: JsonIgnore] string OwnedName)
{
    public override string ToString() => "[ShareOriginal]";
}

internal sealed record ShareOriginalFence([property: JsonIgnore] ShareOriginal Original, int Requests,
    int TerminalRequests, int Applied, bool ExcludesLateWork)
{
    internal bool AccountsFor(ShareOriginal original, DispatchEvidence disposition) =>
        Original == original && ExcludesLateWork && Requests is 0 or 1 && TerminalRequests == Requests &&
        Applied >= 0 && Applied <= Requests && (disposition switch
        {
            DispatchEvidence.NotDispatched => Requests == 0,
            DispatchEvidence.Rejected or DispatchEvidence.Conflict => Requests == 1 && Applied == 0,
            DispatchEvidence.Applied => Applied == 1,
            DispatchEvidence.PossiblyDispatched or DispatchEvidence.Pending => Requests == 1,
            _ => false
        });
    public override string ToString() => "[ShareOriginalFence]";
}

internal sealed record ShareViewLimitFacts(
    [property: JsonRequired] int MaximumViews,
    [property: JsonRequired] int ViewsBeforeExhaustedAccess,
    [property: JsonRequired] int ViewsAfterExhaustedAccess,
    [property: JsonRequired] DateTimeOffset ExhaustedObservationTime,
    [property: JsonRequired] SecretErrorCategory? ExhaustedStatus,
    [property: JsonRequired] bool MaterialReturned)
{
    internal static bool MatchesDelivery(int? maximumViews, int viewsAfter, DateTimeOffset expiresAt,
        ShareViewLimitFacts? exhaustion) =>
        maximumViews is { } maximum
            ? maximum > 0 && viewsAfter <= maximum && exhaustion is { } measured &&
                measured.MaximumViews == maximum && measured.ViewsBeforeExhaustedAccess == maximum &&
                measured.ViewsAfterExhaustedAccess == maximum && !measured.MaterialReturned &&
                measured.ExhaustedObservationTime != default && measured.ExhaustedObservationTime < expiresAt &&
                measured.ExhaustedStatus is SecretErrorCategory.Denied or SecretErrorCategory.Absent
            : exhaustion is null;
}

internal sealed class ShareDeliveryFacts(string shareId, SecretErrorCategory? recipientStatus, SecretErrorCategory? deniedStatus,
    int viewsBefore, int viewsAfter, DateTimeOffset expiresAt, DateTimeOffset expiredObservationTime,
    SecretErrorCategory? expiredStatus, SecretMaterial? material, ShareAudience audience, int? maximumViews,
    bool? allowExternalEmails, IReadOnlyList<string>? authorizedEmails, ShareViewLimitFacts? viewLimit = null) : IDisposable
{
    [JsonIgnore] public string ShareId { get; } = shareId;
    public SecretErrorCategory? RecipientStatus { get; } = recipientStatus;
    public SecretErrorCategory? DeniedStatus { get; } = deniedStatus;
    public int ViewsBefore { get; } = viewsBefore;
    public int ViewsAfter { get; } = viewsAfter;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;
    public DateTimeOffset ExpiredObservationTime { get; } = expiredObservationTime;
    public SecretErrorCategory? ExpiredStatus { get; } = expiredStatus;
    [JsonIgnore] public SecretMaterial? Material { get; } = material;
    public ShareAudience Audience { get; } = audience;
    public int? MaximumViews { get; } = maximumViews;
    public bool? AllowExternalEmails { get; } = allowExternalEmails;
    [JsonIgnore] public IReadOnlyList<string>? AuthorizedEmails { get; } = authorizedEmails;
    public ShareViewLimitFacts? ViewLimit { get; } = viewLimit;
    public void Dispose() => Material?.Dispose();
    public override string ToString() => "[ShareDeliveryFacts]";
}

internal static class GovernanceEffects
{
    internal static string? UnavailableReason(NativeCaseDefinition d) =>
        d.Key.Variant == "rows.partial-invalid" ? "owned-invalid-audit-row-contract" : null;

    internal static ValueTask ExecuteAsync(ProjectFamilyContext c, GovernanceObservers observers, CancellationToken token) =>
        c.Definition.Key.Operation.Split('.')[2] == "SharingOperations" ?
            SharingAsync(c, observers.Share ?? InfisicalShareObserver.FromInputs(c.Environment) ??
                throw new NativeCaseFailureException("missing-input"), token) :
            AuditAsync(c, observers.Audit ?? InfisicalAuditObserver.FromInputs(c.Environment) ??
                throw new NativeCaseFailureException("missing-input"), token);

    private static async ValueTask AuditAsync(ProjectFamilyContext c, IAuditEventObserver observer, CancellationToken token)
    {
        bool setting = c.Operation.StartsWith("Set", StringComparison.Ordinal);
        bool project = c.Operation.Contains("Project", StringComparison.Ordinal) ||
            c.Operation == "ReadAudit" && c.Variant is not ("projectId.omitted" or "selector.organization");
        AuditEventClass eventClass = c.Variant switch
        {
            "eventClass.Management" => AuditEventClass.Management,
            "eventClass.Authentication" => AuditEventClass.Authentication,
            "eventClass.Authorization" => AuditEventClass.Authorization,
            "eventClass.DataAccess" => AuditEventClass.DataAccess,
            _ => setting ? AuditEventClass.Authentication : AuditEventClass.Management
        };
        if (setting && eventClass is AuditEventClass.Management or AuditEventClass.DataAccess)
        {
            bool rejected = false;
            try
            {
                AuditClassSetting[] invalid = [new(eventClass, true), new(AuditEventClass.Authorization, false)];
                using var request = project ?
                    GovernanceOperations.SetProjectAuditSettings(c.OrganizationId, Guid.NewGuid().ToString("D"), invalid) :
                    GovernanceOperations.SetOrganizationAuditSettings(c.OrganizationId, invalid);
            }
            catch (ArgumentException error) when (error.ParamName == "settings") { rejected = true; }
            c.Probe.Contract(rejected, NativeFailure.ContractMismatch);
            // This variant is a local input rejection, not an observed native policy effect.
            c.Probe.Effect(NativeObservation.Matched);
            return;
        }
        string name = ProjectFamilyContext.FreshName();
        OwnedAuditScope? acknowledged = null;
        c.Cleanup(async ct =>
        {
            if (acknowledged is not { } owned) return false;
            AuditCleanupFacts facts = await observer.RemoveOwnedAsync(owned, c.Environment.Tokens(NativeIdentityRole.Setup), ct);
            return facts.Scope == owned && facts.RemainingOrganizations == 0 && facts.RemainingProjects == 0;
        });
        OwnedAuditScope scope = await observer.ProvisionAsync(name, project,
            c.Environment.Tokens(NativeIdentityRole.Setup), c.Environment.Tokens(NativeIdentityRole.Administrative),
            c.Environment.Tokens(NativeIdentityRole.Observer), token);
        c.Probe.Contract(scope.OwnedName == name && !string.IsNullOrWhiteSpace(scope.OrganizationId) &&
            (project ? !string.IsNullOrWhiteSpace(scope.ProjectId) : scope.ProjectId is null), NativeFailure.MissingPrerequisite);
        acknowledged = scope;
        bool permanent = eventClass is AuditEventClass.Management or AuditEventClass.DataAccess;
        bool enabled = c.Variant != "isEnabled.false";
        Func<ManagementRequest<AuditSettings>> get = () => scope.ProjectId is null ?
            GovernanceOperations.GetOrganizationAuditSettings(scope.OrganizationId) :
            GovernanceOperations.GetProjectAuditSettings(scope.OrganizationId, scope.ProjectId);
        Func<bool, ManagementRequest<AuditSettings>> set = state => scope.ProjectId is null ?
            GovernanceOperations.SetOrganizationAuditSettings(scope.OrganizationId,
                [new(AuditEventClass.Authentication, eventClass == AuditEventClass.Authentication && state),
                    new(AuditEventClass.Authorization, eventClass == AuditEventClass.Authorization && state)]) :
            GovernanceOperations.SetProjectAuditSettings(scope.OrganizationId, scope.ProjectId,
                [new(AuditEventClass.Authentication, eventClass == AuditEventClass.Authentication && state),
                    new(AuditEventClass.Authorization, eventClass == AuditEventClass.Authorization && state)]);
        // Force an opposite baseline for writes so no-effect denial/cancellation is observable.
        if (!permanent)
            await c.NeedAsync(() => set(setting ? !enabled : true), NativeIdentityRole.Setup, token);
        bool Match(AuditSettings value, bool expected) =>
            value.Classes.Count(s => s.EventClass == eventClass && s.IsEnabled == expected) == 1;
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            bool expected = setting ? applied ? enabled : !enabled : true;
            AuditSettings settings = await c.NeedAsync(get, NativeIdentityRole.Observer, ct);
            if (!Match(settings, expected)) return false;
            TriggeredAuditEvent triggered = await observer.TriggerAsync(scope, eventClass,
                ProjectFamilyContext.FreshName(), c.Environment.Tokens(NativeIdentityRole.Runtime), ct);
            if (!TriggerMatches(scope, triggered, eventClass)) return false;
            AuditEventFacts facts = await observer.ObserveAsync(scope, triggered,
                c.Environment.Tokens(NativeIdentityRole.Observer), ct);
            return facts.Correlation == triggered.Correlation && facts.ProducedEvents == 1 &&
                facts.EnabledClasses.Contains(eventClass) == expected &&
                facts.PersistedEventIds.Count(id => id == triggered.Id) == (expected ? 1 : 0);
        }
        if (c.Operation != "ReadAudit")
        {
            await c.CaseAsync(setting ? () => set(enabled) : get, value => Match(value, setting ? enabled : true), Observe, token);
            return;
        }
        TriggeredAuditEvent selected = await observer.TriggerAsync(scope, eventClass, ProjectFamilyContext.FreshName(),
            c.Environment.Tokens(NativeIdentityRole.Runtime), token);
        c.Probe.Contract(TriggerMatches(scope, selected, eventClass), NativeFailure.MissingPrerequisite);
        AuditSelectors? selectors = Selectors(c.Variant, selected);
        var excluded = selected with
        {
            Actor = Guid.NewGuid().ToString(),
            ActorType = selected.ActorType == "user" ? "identity" : "user",
            Environment = ProjectFamilyContext.FreshName(),
            SecretKey = ProjectFamilyContext.FreshName(),
            SecretPath = "/" + ProjectFamilyContext.FreshName(),
            EventMetadata = ProjectFamilyContext.FreshName(),
            UserAgentType = selected.UserAgentType == "cli" ? "web" : "cli",
            EventClass = selected.EventClass == AuditEventClass.Management ? AuditEventClass.Authentication : AuditEventClass.Management,
            EventType = selected.EventType == "get-secret" ? "create-secret" : "get-secret"
        };
        AuditSelectors? negativeSelectors = Selectors(c.Variant, excluded);
        bool hasNegativeSelector = negativeSelectors is not null &&
            (negativeSelectors.Actor is not null || negativeSelectors.ActorType is not null ||
                negativeSelectors.Environment is not null || negativeSelectors.EventClass is not null ||
                negativeSelectors.EventMetadata is not null || negativeSelectors.EventType is not null ||
                negativeSelectors.SecretKey is not null || negativeSelectors.SecretPath is not null ||
                negativeSelectors.UserAgentType is not null) &&
            c.Variant is not ("eventClass.array.empty" or "eventType.array.empty");
        bool MatchPage(ManagementPage<AuditRow> page)
        {
            if (!page.IsComplete ||
                page.Items.Where((row, index) => row.Ordinal != index || !row.Outcome.IsSuccess).Any())
                return false;
            var selectedRows = page.Items.Select(row => row.Outcome.Value)
                .Where(row => row.Id == selected.Id).Take(2).ToArray();
            if (selectedRows is not [var entry]) return false;
            return entry.EventClass == selected.EventClass && entry.EventType == selected.EventType &&
                entry.ProjectId == scope.ProjectId && entry.ActorType == selected.ActorType &&
                (!entry.UserAgentType.IsPresent || entry.UserAgentType.IsNull ||
                    entry.UserAgentType.Value == selected.UserAgentType) &&
                AuditTimeMatches(entry.CreatedAt, selected.From, selected.Until);
        }
        Func<ManagementRequest<ManagementPage<AuditRow>>> positive = () => GovernanceOperations.ReadAudit(
            scope.OrganizationId, selected.From, selected.Until, scope.ProjectId, selectors: selectors);
        await c.CaseAsync(positive, MatchPage, async (applied, ct) =>
            {
                var observerPage = await c.ExecuteAsync(positive, NativeIdentityRole.Observer, ct);
                if (!observerPage.IsSuccess || !MatchPage(observerPage.Value)) return false;
                foreach (var role in applied ? new[] { NativeIdentityRole.Administrative, NativeIdentityRole.Observer } :
                    new[] { NativeIdentityRole.Observer })
                {
                    if (hasNegativeSelector)
                    {
                        var filtered = await c.ExecuteAsync(() => GovernanceOperations.ReadAudit(scope.OrganizationId,
                            selected.From, selected.Until, scope.ProjectId, selectors: negativeSelectors), role, ct);
                        if (!filtered.IsSuccess || !filtered.Value.IsComplete ||
                            filtered.Value.Items.Any(r => !r.Outcome.IsSuccess || r.Outcome.Value.Id == selected.Id))
                            return false;
                    }
                    // Leave a gap so the negative does not depend on provider endpoint inclusion.
                    var outsideWindow = await c.ExecuteAsync(() => GovernanceOperations.ReadAudit(scope.OrganizationId,
                        selected.Until.AddMinutes(1), selected.Until.AddMinutes(2), scope.ProjectId, selectors: selectors), role, ct);
                    if (!outsideWindow.IsSuccess || !outsideWindow.Value.IsComplete ||
                        outsideWindow.Value.Items.Any(r => !r.Outcome.IsSuccess || r.Outcome.Value.Id == selected.Id))
                        return false;
                }
                AuditEventFacts facts = await observer.ObserveAsync(scope, selected,
                    c.Environment.Tokens(NativeIdentityRole.Observer), ct);
                return facts.Correlation == selected.Correlation && facts.ProducedEvents == 1 &&
                    facts.PersistedEventIds.Count(id => id == selected.Id) == 1 &&
                    facts.EnabledClasses.Contains(eventClass);
            }, token);
    }

    internal static bool AuditTimeMatches(string? timestamp, DateTimeOffset from, DateTimeOffset until) =>
        TryReadInstant(timestamp, out var createdAt) && createdAt >= from && createdAt <= until;

    private static bool TryReadInstant(string? timestamp, out DateTimeOffset instant)
    {
        instant = default;
        return InfisicalLifecycleObservers.HasExplicitZone(timestamp) &&
            JsonSerializer.SerializeToElement(timestamp).TryGetDateTimeOffset(out instant);
    }

    private static bool TriggerMatches(OwnedAuditScope scope, TriggeredAuditEvent triggered, AuditEventClass eventClass) =>
        triggered.OrganizationId == scope.OrganizationId && triggered.ProjectId == scope.ProjectId &&
        triggered.EventClass == eventClass && !string.IsNullOrWhiteSpace(triggered.Id) &&
        !string.IsNullOrWhiteSpace(triggered.Correlation) && IsCatalogType(triggered.EventType) &&
        triggered.Until > triggered.From;

    private static bool IsCatalogType(string eventType)
    {
        try { _ = AuditEventFilter.Types([eventType]); return true; }
        catch (ArgumentException) { return false; }
    }

    private static AuditSelectors? Selectors(string v, TriggeredAuditEvent e) => v == "selectors.omitted" ? null :
        new(actor: v == "actor.value" ? e.Actor : null, actorType: v == "actorType.selected" ? new AuditActorType(e.ActorType) : null,
            environment: v == "environment.value" ? e.Environment : null,
            eventClass: v == "eventClass.array.empty" ? AuditEventFilter.Classes([]) :
                v == "eventClass.array.values" ? AuditEventFilter.Classes([e.EventClass]) :
                v == "eventClass.scalar" || v.StartsWith("eventClass.", StringComparison.Ordinal) ?
                    AuditEventFilter.Class(ClassName(e.EventClass)) : null,
            eventMetadata: v == "eventMetadata.value" ? e.EventMetadata : null,
            eventType: v == "eventType.scalar" ? AuditEventFilter.Type(e.EventType) :
                v == "eventType.array.empty" ? AuditEventFilter.Types([]) :
                v == "eventType.array.catalog-values" ? AuditEventFilter.Types([e.EventType]) : null,
            secretKey: v == "secretKey.value" ? e.SecretKey : null, secretPath: v == "secretPath.value" ? e.SecretPath : null,
            userAgentType: v == "userAgentType.selected" ? new AuditUserAgentType(e.UserAgentType) : null);

    private static string ClassName(AuditEventClass value) => value switch
    {
        AuditEventClass.Management => "management",
        AuditEventClass.Authentication => "authentication",
        AuditEventClass.Authorization => "authorization",
        _ => "data-access"
    };

    private static async ValueTask SharingAsync(ProjectFamilyContext c, IShareRecipientObserver observer, CancellationToken token)
    {
        var journal = observer as IShareOriginalObserver ?? throw new NativeCaseFailureException("observer-unavailable");
        bool selectedMutation = c.Operation is "AccessShare" or "DeleteShare";
        string name = ProjectFamilyContext.FreshName(), v = c.Variant;
        using SecretMaterial material = SecretMaterial.FromText(ProjectFamilyContext.FreshName());
        // An Anyone branch uses an explicit proof so the negative recipient has a real denied counterexample.
        using SecretMaterial? password = v is "password.value" or "audience.Anyone" ?
            SecretMaterial.FromText(ProjectFamilyContext.FreshName()) : null;
        ShareAudience audience = v == "audience.Anyone" ? ShareAudience.Anyone : ShareAudience.Organization;
        int? views = v == "maximumViews.value" ? 3 : null;
        bool? external = v == "allowExternalEmails.true" ? true : v == "allowExternalEmails.false" ? false : null;
        string[]? emails = v switch
        {
            "authorizedEmails.empty" => [],
            "authorizedEmails.value" => [c.Required("recipientEmail")],
            "authorizedEmails.values" => [c.Required("recipientEmail"), c.Required("secondRecipientEmail")],
            _ => null
        };
        string? id = null;
        Func<ManagementRequest<CreatedShare>> create = () => SharingOperations.CreateShare(c.OrganizationId, name,
            material, 5, audience, views, password, external, emails);
        bool selectedCreate = c.Operation == "CreateShare";
        var role = !selectedCreate ? NativeIdentityRole.Setup : c.Definition.Key.Case == "denied-authority" ?
            NativeIdentityRole.Denied : NativeIdentityRole.Administrative;
        ShareCreation creation;
        using (var request = create())
            creation = new(c.Definition, Guid.NewGuid().ToString("N"), c.OrganizationId, name, role, request.Target.SecondaryId!);
        ShareCreationArm? arm = null;
        ManagementReceipt? createReceipt = null;
        string? acknowledgedId = null;
        ShareCreationFence? created = null;
        async ValueTask<string?> SettleCreation(CancellationToken ct)
        {
            var facts = created ?? await journal.FenceCreationAsync(creation, ct);
            if (arm is null || createReceipt is null || !facts.AccountsFor(arm, createReceipt.Evidence))
                throw new NativeCaseFailureException("observer-unavailable");
            // A terminal commit is fixed even if it contradicts the SDK reply.
            created = facts;
            if (acknowledgedId is not null && acknowledgedId != facts.CommittedId)
                throw new NativeCaseFailureException("effect-mismatch");
            return facts.CommittedId;
        }
        ShareOriginal? original = null;
        ManagementReceipt? receipt = null;
        ShareOriginalFence? terminal = null;
        async ValueTask<ShareOriginalFence> Settle(CancellationToken ct)
        {
            if (original is null || receipt is null) throw new NativeCaseFailureException("contract-mismatch");
            var facts = terminal ?? await journal.FenceAsync(original, ct);
            if (!facts.AccountsFor(original, receipt.Evidence)) throw new NativeCaseFailureException("observer-unavailable");
            return terminal = facts;
        }
        async ValueTask Complete(DispatchEvidence evidence, CancellationToken ct)
        {
            if (receipt?.Evidence != evidence) throw new NativeCaseFailureException("contract-mismatch");
            var facts = await Settle(ct);
            bool applied = c.Definition.Key.Case is "selected-contract" or "independent-effect" or "lost-response-no-replay";
            c.Probe.Contract(facts.Applied == (applied ? 1 : 0), NativeFailure.EffectMismatch);
        }
        // The recipient channel's lookup is corroborated by complete SDK inventory and an exact read when an ID is known.
        async ValueTask<bool> ShareAbsent(string? shareId, CancellationToken ct)
        {
            if (shareId is not null && !AbsenceWitness.Concealed(await c.ExecuteAsync(
                () => SharingOperations.GetShare(c.OrganizationId, shareId), NativeIdentityRole.Observer, ct))) return false;
            return AbsenceWitness.Omits(await c.ExecuteAsync(() => SharingOperations.ListShares(c.OrganizationId),
                NativeIdentityRole.Observer, ct), new AbsenceTarget<SharedSecretMetadata>(shareId, name, s => s.Id, s => s.Name));
        }
        c.Cleanup(async ct =>
        {
            string? originalId = await SettleCreation(ct);
            bool alreadyDeleted = receipt is not null && (await Settle(ct)).Applied == 1 && c.Operation == "DeleteShare";
            SecretOutcome<SharedSecretMetadata> found = await observer.FindOwnedAsync(c.OrganizationId, name,
                c.Environment.Tokens(NativeIdentityRole.Observer), ct);
            if (found.Error?.Category == SecretErrorCategory.Absent) return await ShareAbsent(originalId, ct);
            if (alreadyDeleted || originalId is null || !found.IsSuccess || found.Value.Id != originalId || !MatchesScope(found.Value))
                return false;
            var inventory = await c.ExecuteAsync(() => SharingOperations.ListShares(c.OrganizationId),
                NativeIdentityRole.Observer, ct);
            if (!inventory.IsSuccess || !inventory.Value.IsComplete)
                return false;
            var candidates = inventory.Value.Items.Where(s => s.Id == originalId || s.Name == name).ToArray();
            if (candidates.Length != 1 || candidates[0].Id != originalId || !MatchesScope(candidates[0]))
                return false;
            SecretOutcome<SharedSecretMetadata> removed = await c.ExecuteAsync(
                () => SharingOperations.DeleteShare(c.OrganizationId, originalId), NativeIdentityRole.Setup, ct);
            SecretOutcome<SharedSecretMetadata> absent = await observer.FindOwnedAsync(c.OrganizationId, name,
                c.Environment.Tokens(NativeIdentityRole.Observer), ct);
            return removed.IsSuccess && (removed.Value.Name is null || removed.Value.Name == name) &&
                absent.Error?.Category == SecretErrorCategory.Absent && await ShareAbsent(originalId, ct);
        });
        var armed = await journal.ArmCreationAsync(creation, token);
        c.Probe.Contract(armed.Intent == creation && armed.ExistingIds is not null, NativeFailure.ObserverUnavailable);
        arm = armed;
        if (!selectedCreate)
        {
            using CreatedShare seed = await c.NeedAsync(create, role, token, captured => createReceipt = captured);
            acknowledgedId = seed.Metadata.Id;
            c.Probe.Contract(createReceipt?.Evidence == DispatchEvidence.Applied && MatchesScope(seed.Metadata), NativeFailure.ContractMismatch);
            id = await SettleCreation(token);
        }
        ShareAccessFacts? baseline = id is null ? null :
            await observer.ObserveViewsAsync(id, c.Environment.Tokens(NativeIdentityRole.Observer), token);
        if (selectedMutation)
        {
            original = new(c.Definition, Guid.NewGuid().ToString("N"), c.OrganizationId, id!, name);
            await journal.ArmAsync(original, token);
        }
        bool MatchesScope(SharedSecretMetadata m) => m.Name == name &&
            m.OrganizationId.IsPresent && !m.OrganizationId.IsNull && m.OrganizationId.Value == c.OrganizationId;
        bool Match(SharedSecretMetadata m) => MatchesScope(m) && (id is null || m.Id == id) &&
            m.AccessType == (audience == ShareAudience.Organization ? "organization" : "anyone") &&
            (views is null || m.ExpiresAfterViews.IsPresent && !m.ExpiresAfterViews.IsNull && m.ExpiresAfterViews.Value == views) &&
            (external is null || m.AllowExternalEmails.IsPresent && !m.AllowExternalEmails.IsNull && m.AllowExternalEmails.Value == external);
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            SecretOutcome<SharedSecretMetadata> found = await observer.FindOwnedAsync(c.OrganizationId, name,
                c.Environment.Tokens(NativeIdentityRole.Observer), ct);
            bool absent = c.Operation == "CreateShare" && !applied || c.Operation == "DeleteShare" && applied;
            if (absent) return found.Error?.Category == SecretErrorCategory.Absent && await ShareAbsent(id, ct);
            if (!found.IsSuccess || !Match(found.Value) || !TryReadInstant(found.Value.ExpiresAt, out var expiresAt))
                return false;
            int? immediateViews = null;
            if (c.Operation == "AccessShare")
            {
                ShareAccessFacts after = await observer.ObserveViewsAsync(found.Value.Id,
                    c.Environment.Tokens(NativeIdentityRole.Observer), ct);
                if (baseline is null || after.ShareId != id || baseline.ShareId != id ||
                    baseline.ConsumedViews < 0 ||
                    (long)after.ConsumedViews != (long)baseline.ConsumedViews + (applied ? 1 : 0)) return false;
                immediateViews = after.ConsumedViews;
            }
            using ShareDeliveryFacts delivered = await observer.DeliverAsync(c.OrganizationId, found.Value.Id, password,
                c.Environment.Tokens(NativeIdentityRole.Runtime), c.Environment.Tokens(NativeIdentityRole.Denied), ct);
            return delivered.ShareId == found.Value.Id && delivered.RecipientStatus == null &&
                delivered.DeniedStatus == SecretErrorCategory.Denied && delivered.Material is not null &&
                ProxiedServiceAdministrationEffects.SameMaterial(delivered.Material, material) &&
                delivered.ViewsBefore >= 0 && (long)delivered.ViewsAfter == (long)delivered.ViewsBefore + 1 &&
                (immediateViews is null || delivered.ViewsBefore == immediateViews) &&
                delivered.Audience == audience &&
                delivered.ExpiresAt == expiresAt &&
                ShareViewLimitFacts.MatchesDelivery(delivered.MaximumViews, delivered.ViewsAfter,
                    expiresAt, delivered.ViewLimit) &&
                (found.Value.ExpiresAfterViews is not { IsPresent: true, IsNull: false } cap ||
                    delivered.MaximumViews == cap.Value) &&
                (delivered.ViewLimit is not { } limit ||
                    TryReadInstant(found.Value.CreatedAt.Value, out var createdAt) && createdAt != default &&
                    limit.ExhaustedObservationTime >= createdAt) &&
                (external is null || delivered.AllowExternalEmails == external) &&
                (emails is null || delivered.AuthorizedEmails is not null && delivered.AuthorizedEmails.SequenceEqual(emails)) &&
                (views is not null || delivered.ExpiredObservationTime >= delivered.ExpiresAt &&
                    delivered.ExpiredStatus is SecretErrorCategory.Denied or SecretErrorCategory.Absent);
        }
        switch (c.Operation)
        {
            case "CreateShare":
                await c.CaseAsync(create, share =>
                {
                    acknowledgedId = share.Metadata.Id;
                    return Match(share.Metadata);
                }, Observe, token, async (evidence, ct) =>
                {
                    c.Probe.Contract(createReceipt?.Evidence == evidence, NativeFailure.ContractMismatch);
                    id = await SettleCreation(ct);
                    bool applied = c.Definition.Key.Case is "selected-contract" or "independent-effect" or "lost-response-no-replay";
                    c.Probe.Contract((id is not null) == applied, NativeFailure.EffectMismatch);
                }, captured => createReceipt = captured); break;
            case "AccessShare":
                await c.CaseAsync(() => SharingOperations.AccessShare(c.OrganizationId, id!, password),
                    value => Match(value.Metadata) && ProxiedServiceAdministrationEffects.SameMaterial(value.Material, material),
                    Observe, token, Complete, captured => receipt = captured); break;
            case "GetShare":
                await c.CaseAsync(() => SharingOperations.GetShare(c.OrganizationId, id!), Match, Observe, token); break;
            case "DeleteShare":
                await c.CaseAsync(() => SharingOperations.DeleteShare(c.OrganizationId, id!), Match, Observe,
                    token, Complete, captured => receipt = captured); break;
            case "ListShares":
                await c.CaseAsync(() => SharingOperations.ListShares(c.OrganizationId),
                    page => page.IsComplete && page.Items.Count(Match) == 1, Observe, token); break;
            default: throw new NativeCaseFailureException("contract-mismatch");
        }
    }
}
