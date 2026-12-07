using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class IdentityPrivilegeChangesEffects
{
    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        bool create = c.Operation.StartsWith("Create", StringComparison.Ordinal);
        bool update = c.Operation.StartsWith("Update", StringComparison.Ordinal);
        var scenario = await PermissionPrivilegeScenario.CreateAsync(c, !create, update, token);
        Func<ManagementRequest<IdentityPrivilegeSummary>> request = c.Operation switch
        {
            "CreateProjectPrivilege" => () => IdentityPrivilegeChangeOperations.CreateProjectPrivilege(
                scenario.Selection, scenario.ProjectChange),
            "UpdateProjectPrivilege" => () => IdentityPrivilegeChangeOperations.UpdateProjectPrivilege(
                scenario.Selection, scenario.Id, scenario.ProjectChange),
            "GetProjectPrivilegeBySlug" => () => IdentityPrivilegeChangeOperations.GetProjectPrivilegeBySlug(
                scenario.Selection, scenario.Slug),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        await c.CaseAsync(request, value => create ? scenario.MatchCreate(value) : scenario.Match(value), (applied, ct) =>
            scenario.ObserveAsync(!create || applied, update ? applied : !create || applied, ct), token,
            captureReceipt: create ? scenario.Owned.Capture : null);
    }
}

internal sealed class PermissionPrivilegeScenario
{
    private readonly ProjectFamilyContext context;
    private readonly PermissionWitness witness;
    private bool baselineGranted;
    internal LegacyPrivilegeSelection Selection { get; }
    internal OwnedProjectPrivilege Owned { get; }
    internal string Slug => Owned.Slug;
    internal string Id => Owned.AcknowledgedId ?? throw new NativeCaseFailureException("missing-prerequisite");
    internal ProjectPrivilegeChange ProjectChange { get; }

    private PermissionPrivilegeScenario(ProjectFamilyContext c, PermissionWitness witness,
        LegacyPrivilegeSelection selection, string slug)
    {
        context = c;
        this.witness = witness;
        Selection = selection;
        Owned = new(c, selection, slug);
        ProjectChange = new(PermissionWitness.Policy(c.Variant), PrivilegeLifetime.Permanent(), slug);
    }

    internal static async ValueTask<PermissionPrivilegeScenario> CreateAsync(ProjectFamilyContext c,
        bool seed, bool emptySeed, CancellationToken token)
    {
        await c.EnsureProjectAsync(token);
        string principal = c.Required("runtimeIdentityId");
        MembershipSummary membership = await c.NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(
            c.OrganizationId, c.ProjectId, principal, new MembershipRoleSelection(roles: [new("no-access")])),
            NativeIdentityRole.Setup, token);
        ProjectIdentityMembershipSummary selected = await c.NeedAsync(() =>
            MembershipOperations.GetProjectIdentityMembership(c.OrganizationId, c.ProjectId, principal),
            NativeIdentityRole.Observer, token);
        c.Probe.Contract(selected.Id == membership.Id && selected.IdentityId == principal &&
            selected.Roles.All(r => r.Role == "no-access"), NativeFailure.MissingPrerequisite);
        var witness = await PermissionWitness.CreateAsync(c, token);
        c.Probe.Contract(await witness.ObserveAsync(false, token), NativeFailure.MissingPrerequisite);
        var scenario = new PermissionPrivilegeScenario(c, witness,
            new(c.OrganizationId, c.ProjectId, c.ProjectSlug, principal, membership.Id),
            ProjectFamilyContext.FreshName());
        scenario.baselineGranted = seed && emptySeed && c.Variant == "permissions.empty";
        if (seed)
        {
            IdentityPrivilegeSummary before = await c.NeedAsync(() =>
                IdentityPrivilegeChangeOperations.CreateProjectPrivilege(scenario.Selection,
                    scenario.baselineGranted ? new(PermissionWitness.Policy("condition.literal"),
                        PrivilegeLifetime.Permanent(), scenario.Slug) :
                    emptySeed ? new([], PrivilegeLifetime.Permanent(), scenario.Slug) : scenario.ProjectChange),
                NativeIdentityRole.Setup, token, scenario.Owned.Capture);
            c.Probe.Contract(scenario.Owned.Acknowledge(before), NativeFailure.MissingPrerequisite);
            c.Probe.Contract(await scenario.ObserveAsync(true, !emptySeed, token), NativeFailure.MissingPrerequisite);
        }
        return scenario;
    }

    internal bool MatchCreate(IdentityPrivilegeSummary value) => Owned.Acknowledge(value) && MatchesPolicy(value);

    internal bool Match(IdentityPrivilegeSummary value) => Owned.MatchesCoordinate(value, Id) && MatchesPolicy(value);

    private bool MatchesPolicy(IdentityPrivilegeSummary value) => value.IsTemporary != true &&
        PermissionMetadata(value.Permissions, context.Variant);

    internal static bool PermissionMetadata(IReadOnlyList<RolePermissionSummary>? permissions, string variant)
    {
        if (permissions is null) return false;
        if (variant == "permissions.empty") return permissions.Count == 0;
        string action = variant switch
        {
            "permission.Secrets.describeSecret" => "describeSecret",
            "permission.Secrets.readValue" => "readValue",
            _ => "read"
        };
        int expected = variant == "inverted.true" ? 2 : 1;
        return permissions.Count == expected && permissions.All(p =>
            p.Subject is { IsScalar: true } && p.Subject.Values.SequenceEqual(["secrets"]) &&
            p.Action.Values.SequenceEqual([action])) &&
            (expected != 1 || permissions[0].Action.IsScalar ==
                (variant is not ("permissions.array" or "permissions.action.array"))) &&
            (expected != 2 || permissions.Any(p => p.Inverted == true));
    }

    internal async ValueTask<bool> ObserveAsync(bool present, bool changed, CancellationToken token)
    {
        var inventory = await Owned.Inventory(token);
        if (!OwnedProjectPrivilege.Complete(inventory)) return false;
        if (!present)
            return await Owned.AbsentAsync(inventory, token) && await witness.ObserveAsync(false, token);
        string? acknowledgedId = Owned.AcknowledgedId;
        var found = inventory.Value.Items.Where(row => row.Id == acknowledgedId || row.Slug == Slug).ToArray();
        if (found.Length != 1 || !Owned.MatchesCoordinate(found[0], acknowledgedId ?? found[0].Id)) return false;
        // A lost-response effect can be observed without granting ownership to the inventory row.
        string observedId = found[0].Id;
        var observed = await Owned.Read(observedId, token);
        bool metadata = observed.IsSuccess && Owned.MatchesCoordinate(observed.Value, observedId) &&
            (changed ? MatchesPolicy(observed.Value) :
                PermissionMetadata(observed.Value.Permissions, baselineGranted ? "permission.scalar-crud" : "permissions.empty"));
        return metadata && await witness.ObserveAsync(changed ? context.Variant != "permissions.empty" : baselineGranted, token);
    }
}
