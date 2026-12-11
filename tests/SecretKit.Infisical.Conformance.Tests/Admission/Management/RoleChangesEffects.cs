using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class RoleChangesEffects
{
    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        bool organization = c.Operation.Contains("Organization", StringComparison.Ordinal);
        bool create = c.Operation.StartsWith("Create", StringComparison.Ordinal);
        var scenario = await PermissionRoleScenario.CreateAsync(c, organization, !create, true, token);
        Func<ManagementRequest<RoleSummary>> request = c.Operation switch
        {
            "CreateOrganizationRole" => () => RoleChangeOperations.CreateOrganizationRole(
                c.OrganizationId, scenario.OrganizationChange),
            "UpdateOrganizationRole" => () => RoleChangeOperations.UpdateOrganizationRole(
                c.OrganizationId, scenario.Id, scenario.OrganizationChange),
            "CreateProjectRole" => () => RoleChangeOperations.CreateProjectRole(
                c.OrganizationId, c.ProjectId, scenario.ProjectChange),
            "UpdateProjectRole" => () => RoleChangeOperations.UpdateProjectRole(
                c.OrganizationId, c.ProjectId, scenario.Id, scenario.ProjectChange),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        await c.CaseAsync(request, role => (!create || scenario.Acknowledge(role)) && scenario.Match(role),
            (applied, ct) => scenario.ObserveAsync(create ? applied : true, applied, ct), token,
            captureReceipt: create ? scenario.CaptureCreate : null);
    }
}

internal sealed class PermissionRoleScenario
{
    private readonly ProjectFamilyContext context;
    private readonly bool organization;
    private PermissionWitness? witness;
    private GroupMetadata? group;
    private bool assigned;
    private bool baselineGranted;
    private bool roleClear = true;
    private ManagementReceipt? createReceipt;
    internal string Id { get; private set; } = "";
    internal string Slug { get; } = ProjectFamilyContext.FreshName();
    internal string Name { get; } = ProjectFamilyContext.FreshName();
    internal OrganizationRoleChange OrganizationChange { get; }
    internal ProjectRoleChange ProjectChange { get; }
    private readonly RoleDescription? description;

    private PermissionRoleScenario(ProjectFamilyContext c, bool organization)
    {
        context = c;
        this.organization = organization;
        description = c.Variant switch
        {
            "description.null" => new(null),
            "description.empty" => new(""),
            "description.value" => new("permission-witness"),
            _ => null
        };
        OrganizationRolePermission[] permissions = c.Variant == "permissions.empty" ? [] :
            [c.Variant == "permissions.action.array" ?
                OrganizationRolePermission.WithActions(OrganizationRoleSubject.Groups, new[] { OrganizationRoleAction.Read }) :
                new(OrganizationRoleSubject.Groups, OrganizationRoleAction.Read)];
        OrganizationChange = new(Name, Slug, description, permissions);
        ProjectChange = new(Name, Slug, description, PermissionWitness.Policy(c.Variant));
    }

    internal static async ValueTask<PermissionRoleScenario> CreateAsync(ProjectFamilyContext c,
        bool organization, bool seed, bool emptySeed, CancellationToken token)
    {
        var scenario = new PermissionRoleScenario(c, organization);
        if (!organization)
        {
            await c.EnsureProjectAsync(token, mayRemove: () => scenario.roleClear);
            await c.NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(c.OrganizationId, c.ProjectId,
                c.Required("runtimeIdentityId"), new MembershipRoleSelection(roles: [new("no-access")])),
                NativeIdentityRole.Setup, token);
            var witness = await PermissionWitness.CreateAsync(c, token);
            c.Probe.Contract(await witness.ObserveAsync(false, token), NativeFailure.MissingPrerequisite);
            scenario.witness = witness;
        }
        scenario.baselineGranted = seed && emptySeed && c.Variant == "permissions.empty";
        c.Cleanup(scenario.CleanupAsync);
        if (organization)
        {
            scenario.group = await ScopedAccessEffects.SeedGroupAsync(c, token);
            await c.NeedAsync(() => ScopedAccessOperations.AddGroupIdentity(c.OrganizationId,
                scenario.group.Id, c.Required("runtimeIdentityId")), NativeIdentityRole.Setup, token);
            c.Probe.Contract(await scenario.ReadGroupAsync(false, token), NativeFailure.MissingPrerequisite);
        }
        if (seed)
        {
            RoleSummary role = await c.NeedAsync(() => organization ?
                RoleChangeOperations.CreateOrganizationRole(c.OrganizationId,
                    scenario.baselineGranted ? new(scenario.Name, scenario.Slug, new("seed"),
                        [new(OrganizationRoleSubject.Groups, OrganizationRoleAction.Read)]) :
                    emptySeed ? new(scenario.Name, scenario.Slug, new("seed"), []) : scenario.OrganizationChange) :
                RoleChangeOperations.CreateProjectRole(c.OrganizationId, c.ProjectId,
                    scenario.baselineGranted ? new(scenario.Name, scenario.Slug, new("seed"),
                        PermissionWitness.Policy("condition.literal")) :
                    emptySeed ? new(scenario.Name, scenario.Slug, new("seed"), []) : scenario.ProjectChange),
                 NativeIdentityRole.Setup, token, scenario.CaptureCreate);
            c.Probe.Contract(scenario.Acknowledge(role) &&
                await scenario.ObserveAsync(true, !emptySeed, token), NativeFailure.MissingPrerequisite);
        }
        return scenario;
    }

    internal void CaptureCreate(ManagementReceipt receipt)
    {
        roleClear = false;
        createReceipt = receipt;
    }

    internal bool Acknowledge(RoleSummary role)
    {
        if (createReceipt?.Evidence != DispatchEvidence.Applied || role.Name != Name ||
            role.Slug != Slug || string.IsNullOrWhiteSpace(role.Id)) return false;
        Id = role.Id;
        return true;
    }

    private bool DefinitivelyNotCreated =>
        createReceipt?.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched;

    internal bool Match(RoleSummary role) => role.Slug == Slug && role.Name == Name &&
        (Id.Length == 0 || role.Id == Id) &&
        (description is null ? role.Description == (context.Operation.StartsWith("Update", StringComparison.Ordinal) ?
            "seed" : null) : role.Description == description.Value) &&
        (organization ? OrganizationMetadata(role.Permissions, context.Variant) :
            PermissionPrivilegeScenario.PermissionMetadata(role.Permissions, context.Variant));

    private static bool OrganizationMetadata(IReadOnlyList<RolePermissionSummary>? permissions, string variant) =>
        variant == "permissions.empty" ? permissions is { Count: 0 } :
        permissions is { Count: 1 } &&
        permissions[0].Subject is { IsScalar: true } subject && subject.Values.SequenceEqual(["groups"]) &&
        permissions[0].Action.Values.SequenceEqual(["read"]) &&
        permissions[0].Action.IsScalar == (variant != "permissions.action.array");

    private async ValueTask AssignAsync(CancellationToken token)
    {
        if (assigned) return;
        if (organization)
        {
            SecretOutcome<MembershipSummary> existing = await context.ExecuteAsync(() =>
                MembershipOperations.GetOrganizationGroup(context.OrganizationId, group!.Id),
                NativeIdentityRole.Observer, token);
            context.Probe.Contract(existing.IsSuccess || await context.AbsentAsync(existing,
                () => MembershipOperations.ListOrganizationGroups(context.OrganizationId),
                new AbsenceTarget<MembershipSummary>(null, group!.Id, m => m.Id, m => m.PrincipalId), token),
                NativeFailure.MissingPrerequisite);
            await context.NeedAsync(() => existing.IsSuccess ?
                MembershipOperations.UpdateOrganizationGroupRoles(context.OrganizationId, group!.Id, [new(Slug)]) :
                MembershipOperations.AddOrganizationGroup(context.OrganizationId, group!.Id, [new(Slug)]),
                NativeIdentityRole.Setup, token);
        }
        else
            await context.NeedAsync(() => MembershipOperations.UpdateProjectIdentityRoles(
                context.OrganizationId, context.ProjectId, context.Required("runtimeIdentityId"), [new(Slug)]),
                NativeIdentityRole.Setup, token);
        assigned = true;
    }

    internal async ValueTask<bool> ObserveAsync(bool present, bool changed, CancellationToken token)
    {
        if (present && Id.Length == 0) throw new NativeCaseFailureException("observer-unavailable");
        var observed = await ReadBySlugAsync(token);
        if (!present)
            return await ConfirmAbsentAsync(observed, token) && (organization ?
                await ReadGroupAsync(false, token) : await witness!.ObserveAsync(false, token));
        if (!await CorroboratesAsync(observed, token)) return false;
        bool metadata = changed ? Match(observed.Value) :
            observed.Value.Slug == Slug && observed.Value.Name == Name &&
            (organization ? OrganizationMetadata(observed.Value.Permissions, baselineGranted ? "permission.scalar-crud" : "permissions.empty") :
                PermissionPrivilegeScenario.PermissionMetadata(observed.Value.Permissions, baselineGranted ? "permission.scalar-crud" : "permissions.empty")) &&
            observed.Value.Description == "seed";
        if (!metadata) return false;
        await AssignAsync(token);
        bool access = changed ? context.Variant != "permissions.empty" : baselineGranted;
        return organization ? await ReadGroupAsync(access, token) : await witness!.ObserveAsync(access, token);
    }

    private async ValueTask<bool> ReadGroupAsync(bool access, CancellationToken token)
    {
        SecretOutcome<GroupMetadata> allowed = await context.ExecuteAsync(() =>
            ScopedAccessOperations.GetGroup(context.OrganizationId, group!.Id), NativeIdentityRole.Runtime, token);
        SecretOutcome<GroupMetadata> denied = await context.ExecuteAsync(() =>
            ScopedAccessOperations.GetGroup(context.OrganizationId, group!.Id), NativeIdentityRole.Denied, token);
        bool matched = (access ? allowed.IsSuccess && allowed.Value.Id == group!.Id &&
            allowed.Value.Name == group.Name : allowed.Error?.Category == SecretErrorCategory.Denied) &&
            denied.Error?.Category == SecretErrorCategory.Denied;
        if (matched && access)
        {
            context.Environment.ConfirmPrerequisite(context.Definition.Key.Scope,
                "intended-principal-permission-observer", NativeObservation.Matched);
            context.Environment.ConfirmPrerequisite(context.Definition.Key.Scope, "permission-policy-entitlement", NativeObservation.Matched);
        }
        return matched;
    }

    private async ValueTask<bool> CleanupAsync(CancellationToken token)
    {
        if (roleClear) return true;
        if (Id.Length == 0 && !DefinitivelyNotCreated) return false;
        var found = await ReadBySlugAsync(token);
        if (AbsenceWitness.Concealed(found)) return roleClear = await ConfirmAbsentAsync(found, token);
        if (!await CorroboratesAsync(found, token)) return false;
        if (!organization && assigned)
            await context.NeedAsync(() => MembershipOperations.UpdateProjectIdentityRoles(context.OrganizationId,
                context.ProjectId, context.Required("runtimeIdentityId"), [new("no-access")]),
                NativeIdentityRole.Setup, token);
        SecretOutcome<RoleSummary> deleted = await context.ExecuteAsync(() => organization ?
            ScopedAccessOperations.DeleteOrganizationRole(context.OrganizationId, Id) :
            ProjectOperations.DeleteProjectRole(context.OrganizationId, context.ProjectId, Id),
            NativeIdentityRole.Setup, token);
        return roleClear = deleted.IsSuccess && await ConfirmAbsentAsync(await ReadBySlugAsync(token), token);
    }

    private ValueTask<SecretOutcome<RoleSummary>> ReadBySlugAsync(CancellationToken token) =>
        context.ExecuteAsync(() => organization ?
            ScopedAccessOperations.GetOrganizationRoleBySlug(context.OrganizationId, Slug) :
            ProjectOperations.GetProjectRoleBySlug(context.OrganizationId, context.ProjectId, Slug),
            NativeIdentityRole.Observer, token);

    private ValueTask<SecretOutcome<RoleSummary>> ReadByIdAsync(CancellationToken token) =>
        context.ExecuteAsync(() => organization ?
            ScopedAccessOperations.GetOrganizationRole(context.OrganizationId, Id) :
            ProjectOperations.GetProjectRole(context.OrganizationId, context.ProjectId, Id),
            NativeIdentityRole.Observer, token);

    private async ValueTask<bool> CorroboratesAsync(SecretOutcome<RoleSummary> named, CancellationToken token)
    {
        bool MatchesIdentity(RoleSummary role) => role.Id == Id && role.Name == Name && role.Slug == Slug;
        if (Id.Length == 0 || !named.IsSuccess || !MatchesIdentity(named.Value)) return false;
        var exact = await ReadByIdAsync(token);
        return exact.IsSuccess && MatchesIdentity(exact.Value);
    }

    private async ValueTask<bool> ConfirmAbsentAsync(SecretOutcome<RoleSummary> named, CancellationToken token)
    {
        if (!AbsenceWitness.Concealed(named) || Id.Length == 0 && !DefinitivelyNotCreated) return false;
        var exact = Id.Length == 0 ? named : await ReadByIdAsync(token);
        return await context.AbsentAsync(exact, () => organization ?
            ScopedAccessOperations.ListOrganizationRoles(context.OrganizationId) :
            ProjectOperations.ListProjectRoles(context.OrganizationId, context.ProjectId),
            new AbsenceTarget<RoleSummary>(Id.Length == 0 ? null : Id, Slug, r => r.Id, r => r.Slug), token);
    }
}
