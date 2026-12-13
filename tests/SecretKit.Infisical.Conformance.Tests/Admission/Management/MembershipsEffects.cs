using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class MembershipsEffects
{
    internal static bool ExactPermanentRole(IReadOnlyList<ProjectMembershipRole> roles, string expected,
        string? customId = null, string? customSlug = null) =>
        roles is [{ IsTemporary: false } role] && role.Role == expected &&
        TemporalMembershipEffects.ProjectedText(role.CustomRoleId) == customId &&
        TemporalMembershipEffects.ProjectedText(role.CustomRoleSlug) == customSlug &&
        TemporalMembershipEffects.ProjectedText(role.Mode) is null &&
        TemporalMembershipEffects.ProjectedText(role.Range) is null &&
        TemporalMembershipEffects.ProjectedText(role.StartsAt) is null &&
        TemporalMembershipEffects.ProjectedText(role.EndsAt) is null;

    internal static string? UnavailableReason(NativeCaseDefinition definition)
    {
        if (definition.Key.Variant == "roles.omitted" && definition.Key.Operation.EndsWith(".Roles", StringComparison.Ordinal))
            return "default-membership-role-policy-unestablished";
        return null;
    }

    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        if (c.Operation.Contains("Organization", StringComparison.Ordinal))
        {
            await OrganizationAsync(c, token);
            return;
        }
        await c.EnsureProjectAsync(token);
        string org = c.OrganizationId, project = c.ProjectId, runtime = c.Required("runtimeIdentityId");
        bool group = c.Operation.Contains("Group", StringComparison.Ordinal);
        GroupMetadata? ownedGroup = group ? await SeedGroupAsync(c, token) : null;
        string principal = ownedGroup?.Id ?? runtime;
        if (group)
            await c.NeedAsync(() => ScopedAccessOperations.AddGroupIdentity(org, principal, runtime),
                NativeIdentityRole.Setup, token);
        bool add = c.Operation.StartsWith("Add", StringComparison.Ordinal);
        bool update = c.Operation.StartsWith("Update", StringComparison.Ordinal);
        bool remove = c.Operation.StartsWith("Remove", StringComparison.Ordinal);
        bool empty = c.Variant == "roles.empty";
        string initialRole = update ? "no-access" : "viewer";
        MembershipSummary? before = null;
        if (!add)
            before = await c.NeedAsync(() => group ?
                MembershipOperations.AddProjectGroupWithRoleSelection(org, project, principal,
                    new MembershipRoleSelection(roles: [new(initialRole)])) :
                MembershipOperations.AddProjectIdentityWithRoleSelection(org, project, principal,
                    new MembershipRoleSelection(roles: [new(initialRole)])), NativeIdentityRole.Setup, token);
        var canary = await ProjectCanary.CreateAsync(c, project, "witness", token);
        c.Probe.Contract(await canary.ReadAsync(NativeIdentityRole.Runtime, !add && !update, token) &&
            await canary.ReadAsync(NativeIdentityRole.Denied, false, token), NativeFailure.MissingPrerequisite);
        MembershipRole[] roles = empty ? [] : [new("viewer",
            omitPermanentDiscriminator: c.Variant == "roles.permanent-discriminator-omitted")];
        var selection = c.Variant switch
        {
            "role.scalar" or "roles.omitted" => new MembershipRoleSelection(role: "viewer"),
            "role-and-roles.supplied" => new MembershipRoleSelection("viewer", roles),
            _ => new MembershipRoleSelection(roles: roles)
        };
        string? membershipId = before?.Id;
        bool Match(MembershipSummary m) => m.PrincipalId == principal && (membershipId is null || m.Id == membershipId);
        bool GroupRoles(MembershipSummary m, bool applied) => m.Group?.Id == principal &&
            m.Roles is { IsPresent: true, IsNull: false } && Roles(m.Roles.Value, applied);
        bool Roles(IReadOnlyList<ProjectMembershipRole> values, bool applied) => applied && empty ? values.Count == 0 :
            ExactPermanentRole(values, applied ? "viewer" : initialRole);
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            bool present = applied ? !remove : !add;
            bool access = applied ? !remove && !empty : !add && !update;
            bool state;
            if (group)
            {
                SecretOutcome<MembershipSummary> observed = await c.ExecuteAsync(
                    () => MembershipOperations.GetProjectGroup(org, project, principal), NativeIdentityRole.Observer, ct);
                state = present ? observed.IsSuccess && Match(observed.Value) && GroupRoles(observed.Value, applied) :
                    await c.AbsentAsync(observed, () => MembershipOperations.ListProjectGroups(org, project),
                        new AbsenceTarget<MembershipSummary>(before?.Id, principal, m => m.Id, m => m.PrincipalId), ct);
            }
            else
            {
                SecretOutcome<ProjectIdentityMembershipSummary> observed = await c.ExecuteAsync(
                    () => MembershipOperations.GetProjectIdentityMembership(org, project, principal), NativeIdentityRole.Observer, ct);
                state = present ? observed.IsSuccess && observed.Value.IdentityId == principal &&
                    (membershipId is null || observed.Value.Id == membershipId) &&
                    Roles(observed.Value.Roles, applied) :
                    await c.AbsentAsync(observed,
                        () => ProjectMembershipOperations.ListProjectIdentityMemberships(org, project, limit: 100),
                        new AbsenceTarget<ProjectIdentityMembershipSummary>(before?.Id, principal, m => m.Id, m => m.IdentityId), ct);
            }
            bool matched = state && await canary.ReadAsync(NativeIdentityRole.Runtime, access, ct) &&
                await canary.ReadAsync(NativeIdentityRole.Denied, false, ct);
            if (matched) c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope, "membership-principal-observer", NativeObservation.Matched);
            return matched;
        }
        if (c.Operation == "GetProjectIdentityMembership")
        {
            await c.CaseAsync(() => MembershipOperations.GetProjectIdentityMembership(org, project, principal),
                m => m.Id == before!.Id && m.IdentityId == principal && ExactPermanentRole(m.Roles, "viewer"),
                Observe, token);
        }
        else if (c.Operation == "ListProjectGroups")
        {
            await c.CaseAsync(() => MembershipOperations.ListProjectGroups(org, project),
                p => p.IsComplete && p.Items.Select(m => m.Id).Distinct().Count() == p.Items.Count &&
                    p.Items.Count(m => m.PrincipalId == principal) == 1 &&
                    p.Items.Any(m => Match(m) && GroupRoles(m, true)), Observe, token);
        }
        else if (c.Operation == "UpdateProjectGroupRoles")
        {
            await c.CaseAsync(() => MembershipOperations.UpdateProjectGroupRoles(org, project, principal, before!.Id, roles),
                p => p.IsComplete && p.Items is [{ Role: "viewer", IsTemporary: false } row] &&
                    row.MembershipId == before!.Id && TemporalMembershipEffects.ProjectedText(row.CustomRoleId) is null,
                Observe, token);
        }
        else
        {
            bool listOverload = c.Definition.Key.Operation.EndsWith(".Roles", StringComparison.Ordinal);
            Func<ManagementRequest<MembershipSummary>> request = c.Operation switch
            {
                "AddProjectGroup" when listOverload => () => MembershipOperations.AddProjectGroup(org, project, principal, roles),
                "AddProjectGroup" => () => MembershipOperations.AddProjectGroupWithRoleSelection(org, project, principal, selection),
                "AddProjectIdentity" when listOverload => () => MembershipOperations.AddProjectIdentity(org, project, principal, roles),
                "AddProjectIdentity" => () => MembershipOperations.AddProjectIdentityWithRoleSelection(org, project, principal, selection),
                "GetProjectGroup" => () => MembershipOperations.GetProjectGroup(org, project, principal),
                "RemoveProjectGroup" => () => MembershipOperations.RemoveProjectGroup(org, project, principal),
                "RemoveProjectIdentity" => () => MembershipOperations.RemoveProjectIdentity(org, project, principal),
                "UpdateProjectIdentityRoles" => () => MembershipOperations.UpdateProjectIdentityRoles(org, project, principal, roles),
                _ => throw new NativeCaseFailureException("contract-mismatch")
            };
            await c.CaseAsync(request, m =>
            {
                if (!Match(m) || group && !remove && !GroupRoles(m, true)) return false;
                membershipId ??= m.Id;
                return true;
            }, Observe, token);
        }
    }

    private static async ValueTask OrganizationAsync(ProjectFamilyContext c, CancellationToken token)
    {
        var owner = await OrganizationGroupOwner.CreateAsync(c, token);
        string org = c.OrganizationId;
        var custom = await owner.SeedRoleAsync(token);
        string roleName = custom.Slug, roleId = custom.Id;
        GroupMetadata group = await owner.SeedAsync(token);
        bool add = c.Operation == "AddOrganizationGroup", update = c.Operation == "UpdateOrganizationGroupRoles";
        bool remove = c.Operation == "RemoveOrganizationGroup";
        // Parent ownership is separate from the sub-organization assignment.
        SecretOutcome<MembershipSummary> existing = await c.ExecuteAsync(
            () => MembershipOperations.GetOrganizationGroup(org, group.Id), NativeIdentityRole.Observer, token);
        ValueTask<bool> MembershipAbsent(SecretOutcome<MembershipSummary> exact, string? membershipId, CancellationToken ct) =>
            c.AbsentAsync(exact, () => MembershipOperations.ListOrganizationGroups(org),
                new AbsenceTarget<MembershipSummary>(membershipId, group.Id, m => m.Id, m => m.PrincipalId), ct);
        c.Probe.Contract(await MembershipAbsent(existing, null, token), NativeFailure.MissingPrerequisite);
        var target = owner.OwnTarget(group);
        MembershipSummary? before = null;
        if (!add)
        {
            before = await c.NeedAsync(() => MembershipOperations.AddOrganizationGroup(org, group.Id,
                [new(update ? "no-access" : roleName)]), NativeIdentityRole.Setup, token, target.CaptureCreate);
            c.Probe.Contract(target.Creation?.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
            target.Id = before.Id;
            c.Probe.Contract(before.Id != owner.MembershipId(group) &&
                OrganizationGroupOwner.Parent(before, group.Id, owner.OrganizationId), NativeFailure.MissingPrerequisite);
        }
        SecretOutcome<GroupMetadata> priorAccess = await c.ExecuteAsync(
            () => ScopedAccessOperations.GetGroup(owner.OrganizationId, group.Id), NativeIdentityRole.Runtime, token);
        c.Probe.Contract(!add && !update ? priorAccess.IsSuccess && priorAccess.Value.Id == group.Id :
            priorAccess.Error?.Category == SecretErrorCategory.Denied, NativeFailure.MissingPrerequisite);
        MembershipRole[] roles = [new(roleName, omitPermanentDiscriminator: c.Variant == "roles.permanent-discriminator-omitted")];
        bool Match(MembershipSummary m) => OrganizationGroupOwner.Parent(m, group.Id, owner.OrganizationId) &&
            m.Id != owner.MembershipId(group) && (target.Id is null || m.Id == target.Id);
        bool Role(MembershipSummary m, bool access) => m.Roles.IsPresent && !m.Roles.IsNull &&
            (access ? ExactPermanentRole(m.Roles.Value, expected: "custom", customId: roleId, customSlug: roleName) :
                ExactPermanentRole(m.Roles.Value, "no-access"));
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            bool present = applied ? !remove : !add, access = applied ? !remove : !add && !update;
            SecretOutcome<MembershipSummary> membership = await c.ExecuteAsync(
                () => MembershipOperations.GetOrganizationGroup(org, group.Id), NativeIdentityRole.Observer, ct);
            SecretOutcome<GroupMetadata> allowed = await c.ExecuteAsync(
                () => ScopedAccessOperations.GetGroup(owner.OrganizationId, group.Id), NativeIdentityRole.Runtime, ct);
            SecretOutcome<GroupMetadata> denied = await c.ExecuteAsync(
                () => ScopedAccessOperations.GetGroup(owner.OrganizationId, group.Id), NativeIdentityRole.Denied, ct);
            bool matched = (present ? membership.IsSuccess && Match(membership.Value) && Role(membership.Value, access) :
                    await MembershipAbsent(membership, target.Id, ct)) &&
                (access ? allowed.IsSuccess && allowed.Value.Id == group.Id : allowed.Error?.Category == SecretErrorCategory.Denied) &&
                denied.Error?.Category == SecretErrorCategory.Denied && await owner.ObserveAsync(group, ct);
            if (matched) c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope, "membership-principal-observer", NativeObservation.Matched);
            return matched;
        }
        if (c.Operation == "ListOrganizationGroups")
        {
            GroupMetadata second = await owner.SeedAsync(token, "zz" + ProjectFamilyContext.FreshName(), linkRuntime: false);
            var secondTarget = owner.OwnTarget(second);
            var secondMembership = await c.NeedAsync(() => MembershipOperations.AddOrganizationGroup(org, second.Id,
                [new("viewer")]), NativeIdentityRole.Setup, token, secondTarget.CaptureCreate);
            c.Probe.Contract(secondTarget.Creation?.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
            secondTarget.Id = secondMembership.Id;
            c.Probe.Contract(secondTarget.Id != owner.MembershipId(second) &&
                OrganizationGroupOwner.Parent(secondMembership, second.Id, owner.OrganizationId), NativeFailure.MissingPrerequisite);
            OrganizationGroupOrder? column = c.Variant switch
            {
                "orderBy.Name" => OrganizationGroupOrder.Name,
                "orderBy.Slug" => OrganizationGroupOrder.Slug,
                "orderBy.Role" => OrganizationGroupOrder.Role,
                "order.Ascending" or "order.Descending" => OrganizationGroupOrder.Name,
                _ => null
            };
            ManagementListOrder? order = c.Variant switch
            {
                "order.Ascending" => ManagementListOrder.Ascending,
                "order.Descending" => ManagementListOrder.Descending,
                "orderBy.Name" or "orderBy.Slug" or "orderBy.Role" => ManagementListOrder.Ascending,
                _ => null
            };
            string? search = c.Variant == "search.value" ? group.Name : null;
            bool MatchPage(ManagementPage<MembershipSummary> page)
            {
                if (!page.IsComplete || page.Items.Select(m => m.Id).Distinct().Count() != page.Items.Count ||
                    page.Items.Count(m => m.PrincipalId == group.Id) != 1 ||
                    !page.Items.Any(m => Match(m) && Role(m, true))) return false;
                if (search is not null)
                    return page.Items.All(m => m.PrincipalId != second.Id && m.Group is not null &&
                        ProjectsEffects.Field(m.Group.Name, group.Name));
                if (page.Items.Count(m => m.PrincipalId == second.Id) != 1 ||
                    !page.Items.Any(m => m.Id == secondTarget.Id &&
                        OrganizationGroupOwner.Parent(m, second.Id, owner.OrganizationId) &&
                        m.Roles is { IsPresent: true, IsNull: false } && ExactPermanentRole(m.Roles.Value, "viewer")))
                    return false;
                if (column is null || order is null) return true;
                int firstIndex = page.Items.ToList().FindIndex(m => m.PrincipalId == group.Id);
                int secondIndex = page.Items.ToList().FindIndex(m => m.PrincipalId == second.Id);
                // Owned names/slugs and assigned role slugs are distinct ASCII values.
                string firstValue = column == OrganizationGroupOrder.Role ? roleName : group.Name;
                string secondValue = column == OrganizationGroupOrder.Role ? "viewer" : second.Name;
                bool firstBefore = string.CompareOrdinal(firstValue, secondValue) < 0;
                if (order == ManagementListOrder.Descending) firstBefore = !firstBefore;
                return firstBefore ? firstIndex < secondIndex : firstIndex > secondIndex;
            }
            await c.CaseAsync(() => MembershipOperations.ListOrganizationGroups(org, orderBy: column, order: order, search: search),
                MatchPage, async (applied, ct) =>
                {
                    var page = await c.ExecuteAsync(() => MembershipOperations.ListOrganizationGroups(org,
                        orderBy: column, order: order, search: search), NativeIdentityRole.Observer, ct);
                    return page.IsSuccess && MatchPage(page.Value) && await Observe(applied, ct);
                }, token);
        }
        else
        {
            Func<ManagementRequest<MembershipSummary>> request = c.Operation switch
            {
                "AddOrganizationGroup" => () => MembershipOperations.AddOrganizationGroup(org, group.Id, roles),
                "UpdateOrganizationGroupRoles" => () => MembershipOperations.UpdateOrganizationGroupRoles(org, group.Id, roles),
                "RemoveOrganizationGroup" => () => MembershipOperations.RemoveOrganizationGroup(org, group.Id),
                "GetOrganizationGroup" => () => MembershipOperations.GetOrganizationGroup(org, group.Id),
                _ => throw new NativeCaseFailureException("contract-mismatch")
            };
            await c.CaseAsync(request, m =>
            {
                bool matches = m.PrincipalId == group.Id && (target.Id is null || m.Id == target.Id) &&
                    (remove || Match(m) && Role(m, true));
                if (matches && !remove) target.Id ??= m.Id;
                return matches;
            }, Observe, token, captureReceipt: add ? target.CaptureCreate : remove ? target.CaptureRemoval : null);
        }
    }

    internal static async ValueTask<GroupMetadata> SeedGroupAsync(ProjectFamilyContext c, CancellationToken token,
        string? selectedName = null)
    {
        string name = selectedName ?? ProjectFamilyContext.FreshName();
        string? acknowledgedId = null;
        ManagementReceipt? receipt = null;
        bool Matches(GroupMetadata group) =>
            group.OrganizationId == c.OrganizationId && group.Name == name && group.Slug == name;
        bool Identifies(GroupMetadata group) =>
            group.Id == acknowledgedId || group.Name == name || group.Slug == name;
        ValueTask<SecretOutcome<ManagementPage<GroupMetadata>>> Inventory(CancellationToken ct) =>
            c.ExecuteAsync(() => ScopedAccessOperations.ListGroups(c.OrganizationId), NativeIdentityRole.Observer, ct);
        ValueTask<SecretOutcome<GroupMetadata>> Read(string id, CancellationToken ct) =>
            c.ExecuteAsync(() => ScopedAccessOperations.GetGroup(c.OrganizationId, id), NativeIdentityRole.Observer, ct);
        bool Complete(SecretOutcome<ManagementPage<GroupMetadata>> inventory) =>
            inventory.IsSuccess && inventory.Value.IsComplete &&
            inventory.Value.Items.All(g => g.OrganizationId == c.OrganizationId) &&
            inventory.Value.Items.Select(g => g.Id).Distinct(StringComparer.Ordinal).Count() == inventory.Value.Items.Count;

        c.Cleanup(async ct =>
        {
            if (acknowledgedId is null && receipt?.Evidence is not (DispatchEvidence.Rejected or DispatchEvidence.NotDispatched))
                return false;
            var groups = await Inventory(ct);
            if (!Complete(groups)) return false;
            GroupMetadata[] found = groups.Value.Items.Where(Identifies).ToArray();
            if (acknowledgedId is not { } id) return found.Length == 0;
            var exact = await Read(id, ct);
            if (found.Length == 0) return AbsenceWitness.Concealed(exact);
            if (found.Length != 1 || found[0].Id != id || !Matches(found[0]) ||
                !exact.IsSuccess || exact.Value.Id != id || !Matches(exact.Value)) return false;
            var deleted = await c.ExecuteAsync(
                () => ScopedAccessOperations.DeleteGroup(c.OrganizationId, id), NativeIdentityRole.Setup, ct);
            if (!deleted.IsSuccess || !AbsenceWitness.Concealed(await Read(id, ct))) return false;
            var after = await Inventory(ct);
            return Complete(after) && !after.Value.Items.Any(Identifies);
        });
        var created = await c.NeedAsync(() => ScopedAccessOperations.CreateGroup(c.OrganizationId, name, name, "no-access"),
            NativeIdentityRole.Setup, token, value => receipt = value);
        c.Probe.Contract(Matches(created) && !string.IsNullOrWhiteSpace(created.Id), NativeFailure.MissingPrerequisite);
        acknowledgedId = created.Id;
        return created;
    }
}
