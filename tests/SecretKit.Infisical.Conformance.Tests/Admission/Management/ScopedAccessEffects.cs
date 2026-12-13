using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class ScopedAccessEffects
{
    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        if (c.Operation.Contains("OrganizationRole", StringComparison.Ordinal))
        {
            var role = await PermissionRoleScenario.CreateAsync(c, true, true, false, token);
            if (c.Operation == "ListOrganizationRoles")
                await c.CaseAsync(() => ScopedAccessOperations.ListOrganizationRoles(c.OrganizationId),
                    page => Complete(page, r => r.Id) && page.Items.Count(r => r.Id == role.Id && r.Slug == role.Slug &&
                        r.Name == role.Name && r.Permissions is null) == 1,
                    (_, ct) => role.ObserveAsync(true, true, ct), token);
            else
            {
                Func<ManagementRequest<RoleSummary>> factory = c.Operation switch
                {
                    "GetOrganizationRole" => () => ScopedAccessOperations.GetOrganizationRole(c.OrganizationId, role.Id),
                    "GetOrganizationRoleBySlug" => () => ScopedAccessOperations.GetOrganizationRoleBySlug(c.OrganizationId, role.Slug),
                    "DeleteOrganizationRole" => () => ScopedAccessOperations.DeleteOrganizationRole(c.OrganizationId, role.Id),
                    _ => throw new NativeCaseFailureException("contract-mismatch")
                };
                await c.CaseAsync(factory, role.Match, (applied, ct) =>
                    role.ObserveAsync(!(applied && c.Operation == "DeleteOrganizationRole"), true, ct), token);
            }
            return;
        }
        await GroupsAsync(c, token);
    }

    private sealed class GroupOwnership
    {
        private readonly ProjectFamilyContext context;
        private readonly string name;
        private readonly string? requestedSlug;
        private string? slug;
        private string? nextName;
        private string? nextSlug;
        private ManagementReceipt? receipt;
        internal string Id { get; private set; } = "";
        internal bool CleanupConfirmedAbsence { get; private set; }

        internal GroupOwnership(ProjectFamilyContext context, string name, string? slug)
        {
            (this.context, this.name, requestedSlug, this.slug) = (context, name, slug, slug);
            context.Cleanup(CleanupAsync);
        }

        internal void Capture(ManagementReceipt value) => receipt = value;

        internal bool Acknowledge(GroupMetadata group)
        {
            if (receipt?.Evidence != DispatchEvidence.Applied || group.OrganizationId != context.OrganizationId ||
                group.Name != name || (requestedSlug is not null && group.Slug != requestedSlug) ||
                string.IsNullOrWhiteSpace(group.Slug) || string.IsNullOrWhiteSpace(group.Id)) return false;
            Id = group.Id;
            slug = group.Slug;
            return true;
        }

        internal void RenameTo(string? changedName, string? changedSlug) =>
            (nextName, nextSlug) = (changedName, changedSlug);

        private bool Related(GroupMetadata group) => group.Id == Id || group.Name == name ||
            group.Name == nextName || group.Slug == slug || group.Slug == nextSlug;

        internal bool Matches(GroupMetadata group, bool renamed) =>
            Id.Length != 0 && group.Id == Id && group.OrganizationId == context.OrganizationId &&
            group.Name == (renamed ? nextName ?? name : name) && group.Slug == (renamed ? nextSlug ?? slug : slug);

        private ValueTask<SecretOutcome<ManagementPage<GroupMetadata>>> InventoryAsync(CancellationToken token) =>
            context.ExecuteAsync(() => ScopedAccessOperations.ListGroups(context.OrganizationId), NativeIdentityRole.Observer, token);

        private ValueTask<SecretOutcome<GroupMetadata>> ExactAsync(CancellationToken token) =>
            context.ExecuteAsync(() => ScopedAccessOperations.GetGroup(context.OrganizationId, Id), NativeIdentityRole.Observer, token);

        internal async ValueTask<GroupMetadata?> CorroborateAsync(bool renamed, CancellationToken token)
        {
            if (Id.Length == 0) return null;
            var inventory = await InventoryAsync(token);
            if (!inventory.IsSuccess || !Complete(inventory.Value, g => g.Id)) return null;
            GroupMetadata[] related = inventory.Value.Items.Where(Related).ToArray();
            if (related.Length != 1 || !Matches(related[0], renamed)) return null;
            var exact = await ExactAsync(token);
            return exact.IsSuccess && Matches(exact.Value, renamed) ? exact.Value : null;
        }

        internal async ValueTask<bool> AbsentAsync(CancellationToken token)
        {
            if (Id.Length != 0)
            {
                if (!AbsenceWitness.Concealed(await ExactAsync(token))) return false;
            }
            else if (receipt?.Evidence is not (DispatchEvidence.Rejected or DispatchEvidence.NotDispatched))
                return false;
            var inventory = await InventoryAsync(token);
            return inventory.IsSuccess && Complete(inventory.Value, g => g.Id) && !inventory.Value.Items.Any(Related);
        }

        private async ValueTask<bool> CleanupAsync(CancellationToken token)
        {
            if (receipt is null) return true;
            if (await AbsentAsync(token)) return CleanupConfirmedAbsence = true;
            if (Id.Length == 0) return false;
            if (await CorroborateAsync(false, token) is null &&
                ((nextName is null && nextSlug is null) || await CorroborateAsync(true, token) is null)) return false;
            var removed = await context.ExecuteAsync(() => ScopedAccessOperations.DeleteGroup(context.OrganizationId, Id),
                NativeIdentityRole.Setup, token);
            return CleanupConfirmedAbsence = removed.IsSuccess && await AbsentAsync(token);
        }
    }

    internal static async ValueTask<GroupMetadata> SeedGroupAsync(ProjectFamilyContext c, CancellationToken token)
    {
        string name = ProjectFamilyContext.FreshName();
        return await CreateSetupGroupAsync(c, new(c, name, name), name, name, token);
    }

    private static async ValueTask<GroupMetadata> CreateSetupGroupAsync(ProjectFamilyContext c, GroupOwnership group,
        string name, string slug, CancellationToken token)
    {
        var created = await c.NeedAsync(() => ScopedAccessOperations.CreateGroup(c.OrganizationId, name, slug, "no-access"),
            NativeIdentityRole.Setup, token, group.Capture);
        c.Probe.Contract(group.Acknowledge(created) && await group.CorroborateAsync(false, token) is not null,
            NativeFailure.MissingPrerequisite);
        return created;
    }

    internal static async ValueTask<RoleSummary> SeedRoleAsync(ProjectFamilyContext c,
        Func<CancellationToken, ValueTask<bool>> canRemove, CancellationToken token)
    {
        string slug = ProjectFamilyContext.FreshName();
        string? acknowledgedId = null;
        ManagementReceipt? receipt = null;
        bool Matches(RoleSummary role) => role.Id == acknowledgedId && role.Name == slug && role.Slug == slug;
        ValueTask<SecretOutcome<RoleSummary>> BySlug(CancellationToken ct) => c.ExecuteAsync(
            () => ScopedAccessOperations.GetOrganizationRoleBySlug(c.OrganizationId, slug), NativeIdentityRole.Observer, ct);
        ValueTask<SecretOutcome<RoleSummary>> ById(string id, CancellationToken ct) => c.ExecuteAsync(
            () => ScopedAccessOperations.GetOrganizationRole(c.OrganizationId, id), NativeIdentityRole.Observer, ct);
        async ValueTask<bool> Absent(SecretOutcome<RoleSummary> named, CancellationToken ct)
        {
            if (!AbsenceWitness.Concealed(named) ||
                (acknowledgedId is { } id && !AbsenceWitness.Concealed(await ById(id, ct)))) return false;
            var inventory = await c.ExecuteAsync(() => ScopedAccessOperations.ListOrganizationRoles(c.OrganizationId),
                NativeIdentityRole.Observer, ct);
            return inventory.IsSuccess && Complete(inventory.Value, r => r.Id) &&
                inventory.Value.Items.All(r => r.Id != acknowledgedId && r.Slug != slug);
        }
        c.Cleanup(async ct =>
        {
            if (acknowledgedId is null && receipt?.Evidence is not (DispatchEvidence.Rejected or DispatchEvidence.NotDispatched))
                return false;
            if (!await canRemove(ct)) return false;
            var named = await BySlug(ct);
            if (AbsenceWitness.Concealed(named)) return await Absent(named, ct);
            if (acknowledgedId is not { } id || !named.IsSuccess || !Matches(named.Value)) return false;
            var exact = await ById(id, ct);
            if (!exact.IsSuccess || !Matches(exact.Value)) return false;
            SecretOutcome<RoleSummary> removed = await c.ExecuteAsync(
                () => ScopedAccessOperations.DeleteOrganizationRole(c.OrganizationId, id), NativeIdentityRole.Setup, ct);
            return removed.IsSuccess && await Absent(await BySlug(ct), ct);
        });
        RoleSummary created = await c.NeedAsync(() => RoleChangeOperations.CreateOrganizationRole(c.OrganizationId,
            new(slug, slug, permissions: [new(OrganizationRoleSubject.Groups, OrganizationRoleAction.Read)])),
            NativeIdentityRole.Setup, token, value => receipt = value);
        c.Probe.Contract(receipt?.Evidence == DispatchEvidence.Applied && !string.IsNullOrWhiteSpace(created.Id) &&
            created.Name == slug && created.Slug == slug, NativeFailure.MissingPrerequisite);
        acknowledgedId = created.Id;
        var named = await BySlug(token);
        var exact = await ById(created.Id, token);
        c.Probe.Contract(named.IsSuccess && Matches(named.Value) && exact.IsSuccess && Matches(exact.Value),
            NativeFailure.MissingPrerequisite);
        c.Probe.Contract(exact.Value.Permissions is { Count: 1 } permissions &&
            permissions[0].Subject is { IsScalar: true } subject && subject.Values.SequenceEqual(["groups"]) &&
            permissions[0].Action is { IsScalar: true } action && action.Values.SequenceEqual(["read"]) &&
            permissions[0].Inverted != true && (!permissions[0].Conditions.IsPresent || permissions[0].Conditions.IsNull),
            NativeFailure.MissingPrerequisite);
        return created;
    }

    private static async ValueTask GroupsAsync(ProjectFamilyContext c, CancellationToken token)
    {
        await c.EnsureProjectAsync(token);
        string org = c.OrganizationId, runtime = c.Required("runtimeIdentityId");
        bool create = c.Operation == "CreateGroup", remove = c.Operation == "DeleteGroup";
        bool add = c.Operation is "AddGroupIdentity" or "AddGroupUser";
        bool detach = c.Operation is "RemoveGroupIdentity" or "RemoveGroupUser";
        bool user = c.Operation.Contains("User", StringComparison.Ordinal);
        if (user)
            c.Probe.Contract(c.Required("runtimeUserId") == runtime, NativeFailure.MissingInput);
        string? username = user ? c.Required("runtimeUsername") : null;
        if (user) await EligibleUserAsync(c, runtime, username!, token);
        ManagementReceipt? roleAssignment = null;
        GroupOwnership? roleBearingGroup = null;
        string? readRole = c.Variant == "role.value" ? (await SeedRoleAsync(c, async ct =>
            roleAssignment is null || roleAssignment.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched ||
            (roleBearingGroup is { CleanupConfirmedAbsence: true } && await roleBearingGroup.AbsentAsync(ct)), token)).Slug : null;
        string name = ProjectFamilyContext.FreshName(), slug = ProjectFamilyContext.FreshName();
        string nextName = ProjectFamilyContext.FreshName(), nextSlug = ProjectFamilyContext.FreshName();
        var group = new GroupOwnership(c, name, create && c.Variant == "slug.omitted" ? null : slug);
        roleBearingGroup = group;
        if (!create) await CreateSetupGroupAsync(c, group, name, slug, token);
        string id = group.Id;
        bool member = false, projectAssigned = false;
        var inside = await ProjectCanary.CreateAsync(c, c.ProjectId, "witness", token);
        string outsideSlug = ProjectFamilyContext.FreshName();
        string outsideProject = await c.CreateOwnedSetupProjectAsync(outsideSlug, token);
        await c.AddObserversAsync(outsideProject, token);
        var outside = await ProjectCanary.CreateAsync(c, outsideProject, "witness", token);
        async ValueTask AttachAsync(CancellationToken ct)
        {
            if (!member)
            {
                if (user)
                    await c.NeedAsync(() => ScopedAccessOperations.AddGroupUser(org, id, username!), NativeIdentityRole.Setup, ct);
                else
                    await c.NeedAsync(() => ScopedAccessOperations.AddGroupIdentity(org, id, runtime), NativeIdentityRole.Setup, ct);
                member = true;
            }
            if (!projectAssigned)
            {
                await c.NeedAsync(() => MembershipOperations.AddProjectGroupWithRoleSelection(org, c.ProjectId, id,
                    new MembershipRoleSelection(roles: [new("viewer")])), NativeIdentityRole.Setup, ct);
                projectAssigned = true;
            }
        }
        if (!create)
        {
            await c.NeedAsync(() => MembershipOperations.AddProjectGroupWithRoleSelection(org, c.ProjectId, id,
                new MembershipRoleSelection(roles: [new("viewer")])), NativeIdentityRole.Setup, token);
            projectAssigned = true;
            if (!add) await AttachAsync(token);
        }
        c.Probe.Contract(await inside.ReadAsync(NativeIdentityRole.Runtime, !create && !add, token) &&
            await outside.ReadAsync(NativeIdentityRole.Runtime, false, token) &&
            await inside.ReadAsync(NativeIdentityRole.Denied, false, token), NativeFailure.MissingPrerequisite);

        string? changedName = c.Operation == "UpdateGroup" && c.Variant != "name.omitted" ? nextName : null;
        string? changedSlug = c.Operation == "UpdateGroup" && c.Variant != "slug.omitted" ? nextSlug : null;
        group.RenameTo(changedName, changedSlug);
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            bool present = create ? applied : !(remove && applied);
            bool access = present && !(add && !applied || detach && applied);
            if (!present)
            {
                if (!await group.AbsentAsync(ct)) return false;
            }
            else
            {
                if (group.Id.Length == 0) throw new NativeCaseFailureException("observer-unavailable");
                GroupMetadata? exact = await group.CorroborateAsync(applied && c.Operation == "UpdateGroup", ct);
                if (exact is null) return false;
                if (readRole is null || !applied)
                {
                    if (exact.Role != "no-access" || !exact.CustomRoleSlug.IsPresent ||
                        !exact.CustomRoleSlug.IsNull) return false;
                }
                else if (!exact.CustomRoleSlug.IsPresent || exact.CustomRoleSlug.IsNull ||
                    exact.CustomRoleSlug.Value != readRole) return false;
                if (create)
                {
                    id = group.Id;
                    await AttachAsync(ct);
                }
                if (user)
                {
                    SecretOutcome<ManagementPage<GroupUser>> users = await c.ExecuteAsync(() =>
                        ScopedAccessOperations.ListGroupUsers(org, id, username: username),
                        NativeIdentityRole.Observer, ct);
                    if (!users.IsSuccess || !users.Value.IsComplete ||
                        !users.Value.Items.Any(u => u.Id == runtime && u.Username == username && u.IsMember == access)) return false;
                }
                else
                {
                    SecretOutcome<ManagementPage<GroupIdentity>> identities = await c.ExecuteAsync(() =>
                        ScopedAccessOperations.ListGroupIdentities(org, id), NativeIdentityRole.Observer, ct);
                    if (!identities.IsSuccess || !identities.Value.IsComplete ||
                        !identities.Value.Items.Any(i => i.Id == runtime && i.IsMember == access)) return false;
                }
                if (readRole is not null)
                {
                    SecretOutcome<GroupMetadata> protectedRead = await c.ExecuteAsync(
                        () => ScopedAccessOperations.GetGroup(org, id), NativeIdentityRole.Runtime, ct);
                    SecretOutcome<GroupMetadata> deniedRead = await c.ExecuteAsync(
                        () => ScopedAccessOperations.GetGroup(org, id), NativeIdentityRole.Denied, ct);
                    if ((applied ? !protectedRead.IsSuccess || protectedRead.Value.Id != id :
                        protectedRead.Error?.Category != SecretErrorCategory.Denied) || deniedRead.Error?.Category != SecretErrorCategory.Denied) return false;
                }
            }
            bool matched = await inside.ReadAsync(NativeIdentityRole.Runtime, access, ct) &&
                await outside.ReadAsync(NativeIdentityRole.Runtime, false, ct) &&
                await inside.ReadAsync(NativeIdentityRole.Denied, false, ct) &&
                await inside.ReadAsync(NativeIdentityRole.Observer, true, ct);
            if (matched) c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope,
                "intended-principal-permission-observer", NativeObservation.Matched);
            return matched;
        }

        string? search = c.Variant == "search.value" ? user ? username : name : null;
        ManagementListOrder order = c.Variant == "order.Descending" ? ManagementListOrder.Descending : ManagementListOrder.Ascending;
        switch (c.Operation)
        {
            case "ListGroupIdentities":
                GroupIdentityFilter? identities = c.Variant switch
                {
                    "filter.Assigned" => GroupIdentityFilter.Assigned,
                    "filter.Unassigned" => GroupIdentityFilter.Unassigned,
                    _ => null
                };
                // Search is the selected machine identity's independently read name, not the group name.
                string identityName = (await c.NeedAsync(() => IdentityOperations.GetOrganizationIdentity(org, runtime),
                    NativeIdentityRole.Observer, token)).Name;
                IdentitySummary unassigned = await SeedIdentityAsync(c, token);
                c.Probe.Contract(!unassigned.Name.Contains(identityName, StringComparison.OrdinalIgnoreCase),
                    NativeFailure.ObserverUnavailable);
                var identityWitness = await c.NeedAsync(() => ScopedAccessOperations.ListGroupIdentities(org, id),
                    NativeIdentityRole.Observer, token);
                c.Probe.Contract(Complete(identityWitness, i => i.Id) &&
                    identityWitness.Items.Count(i => i.Id == runtime && i.Name == identityName && i.IsMember) == 1 &&
                    identityWitness.Items.Count(i => i.Id == unassigned.Id && i.Name == unassigned.Name && !i.IsMember) == 1,
                    NativeFailure.ObserverUnavailable);
                bool IdentitySelected(string identityId) => identities != GroupIdentityFilter.Unassigned && identityId == runtime ||
                    identities != GroupIdentityFilter.Assigned && c.Variant != "search.value" && identityId == unassigned.Id;
                await c.CaseAsync(() => ScopedAccessOperations.ListGroupIdentities(org, id, filter: identities,
                    search: c.Variant == "search.value" ? identityName : null),
                    page => Complete(page, i => i.Id) &&
                        new[] { runtime, unassigned.Id }.All(key => page.Items.Count(i => i.Id == key) == (IdentitySelected(key) ? 1 : 0)) &&
                        page.Items.All(i => (i.Id != runtime || i.Name == identityName && i.IsMember) &&
                            (i.Id != unassigned.Id || i.Name == unassigned.Name && !i.IsMember) &&
                            (identities is null || i.IsMember == (identities == GroupIdentityFilter.Assigned)) &&
                            (c.Variant != "search.value" || i.Name.Contains(identityName, StringComparison.OrdinalIgnoreCase))),
                    Observe, token);
                break;
            case "ListGroupUsers":
                GroupUserFilter? users = c.Variant switch
                {
                    "filter.Members" => GroupUserFilter.Members,
                    "filter.NonMembers" => GroupUserFilter.NonMembers,
                    _ => null
                };
                string unassignedUserId = c.Required("scopedAccessUnassignedUserId");
                string unassignedUsername = c.Required("scopedAccessUnassignedUsername");
                c.Probe.Contract(unassignedUserId != runtime && unassignedUsername != username, NativeFailure.MissingInput);
                await EligibleUserAsync(c, unassignedUserId, unassignedUsername, token);
                c.Probe.Contract(!unassignedUsername.Contains(username!, StringComparison.OrdinalIgnoreCase),
                    NativeFailure.ObserverUnavailable);
                var userWitness = await c.NeedAsync(() => ScopedAccessOperations.ListGroupUsers(org, id),
                    NativeIdentityRole.Observer, token);
                c.Probe.Contract(Complete(userWitness, u => u.Id) &&
                    userWitness.Items.Count(u => u.Id == runtime && u.Username == username && u.IsMember == true) == 1 &&
                    userWitness.Items.Count(u => u.Id == unassignedUserId && u.Username == unassignedUsername && u.IsMember == false) == 1,
                    NativeFailure.ObserverUnavailable);
                bool UserSelected(string userId) => users != GroupUserFilter.NonMembers && userId == runtime ||
                    users != GroupUserFilter.Members && c.Variant is not ("search.value" or "username.value") && userId == unassignedUserId;
                await c.CaseAsync(() => ScopedAccessOperations.ListGroupUsers(org, id, filter: users,
                    search: search, username: c.Variant == "username.value" ? username : null),
                    page => Complete(page, u => u.Id) &&
                        new[] { runtime, unassignedUserId }.All(key => page.Items.Count(u => u.Id == key) == (UserSelected(key) ? 1 : 0)) &&
                        page.Items.All(u => (u.Id != runtime || u.Username == username && u.IsMember == true) &&
                            (u.Id != unassignedUserId || u.Username == unassignedUsername && u.IsMember == false) &&
                            (users is null || u.IsMember == (users == GroupUserFilter.Members)) &&
                            (search is null || u.Username.Contains(search, StringComparison.OrdinalIgnoreCase)) &&
                            (c.Variant != "username.value" || u.Username == username)),
                    Observe, token);
                break;
            case "ListGroupMembers":
                string memberName = (await c.NeedAsync(() =>
                    IdentityOperations.GetOrganizationIdentity(org, runtime), NativeIdentityRole.Observer, token)).Name;
                string memberUserId = c.Required("scopedAccessUserId"), memberUsername = c.Required("scopedAccessUsername");
                c.Probe.Contract(memberUserId != runtime, NativeFailure.MissingInput);
                await EligibleUserAsync(c, memberUserId, memberUsername, token);
                c.Probe.Contract(!memberUsername.Contains(memberName, StringComparison.OrdinalIgnoreCase) &&
                    memberUsername != memberName, NativeFailure.ObserverUnavailable);
                GroupUser attached = await c.NeedAsync(() => ScopedAccessOperations.AddGroupUser(org, id, memberUsername),
                    NativeIdentityRole.Setup, token);
                c.Probe.Contract(attached.Id == memberUserId, NativeFailure.ObserverUnavailable);
                var memberUsers = await c.NeedAsync(() => ScopedAccessOperations.ListGroupUsers(org, id),
                    NativeIdentityRole.Observer, token);
                c.Probe.Contract(Complete(memberUsers, u => u.Id) &&
                    memberUsers.Items.Count(u => u.Id == memberUserId && u.Username == memberUsername && u.IsMember == true) == 1,
                    NativeFailure.ObserverUnavailable);
                GroupMemberFilter filter = c.Variant switch
                {
                    "members.Users" => GroupMemberFilter.Users,
                    "members.MachineIdentities" => GroupMemberFilter.MachineIdentities,
                    _ => GroupMemberFilter.All
                };
                var expectedMembers = new[] { (Id: runtime, Name: memberName, Kind: GroupMemberKind.MachineIdentity),
                    (Id: memberUserId, Name: memberUsername, Kind: GroupMemberKind.User) }
                    .Where(m => (filter == GroupMemberFilter.All ||
                        m.Kind == (filter == GroupMemberFilter.Users ? GroupMemberKind.User : GroupMemberKind.MachineIdentity)) &&
                        (c.Variant != "search.value" || m.Name.Contains(memberName, StringComparison.OrdinalIgnoreCase)));
                var orderedMembers = (order == ManagementListOrder.Ascending ?
                    expectedMembers.OrderBy(m => m.Name, StringComparer.Ordinal) :
                    expectedMembers.OrderByDescending(m => m.Name, StringComparer.Ordinal)).ToArray();
                await c.CaseAsync(() => ScopedAccessOperations.ListGroupMembers(org, id,
                    search: c.Variant == "search.value" ? memberName : null, order: order,
                    members: filter, memberTypes: c.Variant == "memberTypes.value" ?
                        [GroupMemberFilter.Users, GroupMemberFilter.MachineIdentities] : null),
                    page => Complete(page, m => m.Id) &&
                        page.Items.Select(m => (m.Kind, m.PrincipalId)).Distinct().Count() == page.Items.Count &&
                        page.Items.Where(m => m.PrincipalId == runtime || m.PrincipalId == memberUserId)
                            .Select(m => (m.PrincipalId, m.Name, m.Kind)).SequenceEqual(orderedMembers) &&
                        page.Items.All(m => m.JoinedAt is not null &&
                            (c.Variant != "search.value" || m.Name.Contains(memberName, StringComparison.OrdinalIgnoreCase))) &&
                        (filter == GroupMemberFilter.All || page.Items.All(m =>
                            m.Kind == (filter == GroupMemberFilter.Users ? GroupMemberKind.User : GroupMemberKind.MachineIdentity))) &&
                        Ordered(page.Items.Select(m => m.Name), order),
                    Observe, token);
                break;
            case "ListGroupProjects":
                string contrastSlug = ProjectFamilyContext.FreshName();
                string contrastProject = await c.CreateOwnedSetupProjectAsync(contrastSlug, token);
                await c.NeedAsync(() => MembershipOperations.AddProjectGroupWithRoleSelection(org, contrastProject, id,
                    new MembershipRoleSelection(roles: [new("viewer")])), NativeIdentityRole.Setup, token);
                GroupProjectSelection selection = c.Variant switch
                {
                    "selection.Unassigned" => GroupProjectSelection.Unassigned,
                    "selection.OrganizationAll" => GroupProjectSelection.OrganizationAll,
                    _ => GroupProjectSelection.Assigned
                };
                var knownProjects = new[] { (Id: c.ProjectId, Name: c.ProjectSlug, Assigned: true),
                    (Id: outsideProject, Name: outsideSlug, Assigned: false),
                    (Id: contrastProject, Name: contrastSlug, Assigned: true) };
                var expectedProjects = knownProjects.Where(p =>
                    (selection == GroupProjectSelection.OrganizationAll || p.Assigned == (selection == GroupProjectSelection.Assigned)) &&
                    (c.Variant != "search.value" || p.Name.Contains(c.ProjectSlug, StringComparison.OrdinalIgnoreCase)));
                var orderedProjects = (order == ManagementListOrder.Ascending ?
                    expectedProjects.OrderBy(p => p.Name, StringComparer.Ordinal) :
                    expectedProjects.OrderByDescending(p => p.Name, StringComparer.Ordinal)).ToArray();
                await c.CaseAsync(() => ScopedAccessOperations.ListGroupProjects(org, id, selection,
                    search: c.Variant == "search.value" ? c.ProjectSlug : null, order: order),
                    page => Complete(page, p => p.Id) &&
                        page.Items.Where(p => knownProjects.Any(k => k.Id == p.Id))
                            .Select(p => (p.Id, p.Name, p.JoinedAt is not null)).SequenceEqual(orderedProjects) &&
                        page.Items.All(p => (!knownProjects.Any(k => k.Id == p.Id) || p.Slug == p.Name && p.Type == "secret-manager") &&
                            (selection == GroupProjectSelection.OrganizationAll || (p.JoinedAt is not null) == (selection == GroupProjectSelection.Assigned)) &&
                            (c.Variant != "search.value" || p.Name.Contains(c.ProjectSlug, StringComparison.OrdinalIgnoreCase))) &&
                        Ordered(page.Items.Select(p => p.Name), order), Observe, token);
                break;
            case "ListGroups":
                GroupMetadata otherGroup = await SeedGroupAsync(c, token);
                await c.CaseAsync(() => ScopedAccessOperations.ListGroups(org),
                    page => Complete(page, g => g.Id) && page.Items.Count(g => g.Id == id && g.Name == name && g.Slug == slug) == 1 &&
                        page.Items.Count(g => g.Id == otherGroup.Id && g.Name == otherGroup.Name && g.Slug == otherGroup.Slug) == 1, Observe, token);
                break;
            case "AvailableGroups":
                GroupMetadata availableGroup = await SeedGroupAsync(c, token);
                await c.CaseAsync(() => ScopedAccessOperations.AvailableGroups(org),
                    page => Complete(page, g => g.Id) && page.Items.Count(g => g.Id == id && g.Name == name && g.Slug == slug) == 1 &&
                        page.Items.Count(g => g.Id == availableGroup.Id && g.Name == availableGroup.Name && g.Slug == availableGroup.Slug) == 1, Observe, token);
                break;
            case "AvailableIdentities":
                await AvailableIdentityAsync(c, Observe, token);
                break;
            case "AddGroupIdentity":
            case "RemoveGroupIdentity":
                await c.CaseAsync(() => add ? ScopedAccessOperations.AddGroupIdentity(org, id, runtime) :
                    ScopedAccessOperations.RemoveGroupIdentity(org, id, runtime),
                    value => !string.IsNullOrWhiteSpace(value.Id), Observe, token);
                break;
            case "AddGroupUser":
            case "RemoveGroupUser":
                await c.CaseAsync(() => add ? ScopedAccessOperations.AddGroupUser(org, id, username!) :
                    ScopedAccessOperations.RemoveGroupUser(org, id, username!),
                    value => value.Id == runtime && value.Username == username, Observe, token);
                break;
            default:
                Func<ManagementRequest<GroupMetadata>> request = c.Operation switch
                {
                    "CreateGroup" => () => ScopedAccessOperations.CreateGroup(org, name,
                        c.Variant == "slug.omitted" ? null : slug, readRole ?? "no-access"),
                    "UpdateGroup" => () => ScopedAccessOperations.UpdateGroup(org, id, changedName, changedSlug, readRole),
                    "GetGroup" => () => ScopedAccessOperations.GetGroup(org, id),
                    "DeleteGroup" => () => ScopedAccessOperations.DeleteGroup(org, id),
                    _ => throw new NativeCaseFailureException("contract-mismatch")
                };
                bool assignsRole = readRole is not null && (create || c.Operation == "UpdateGroup");
                await c.CaseAsync(request, g => create ? group.Acknowledge(g) :
                    group.Matches(g, c.Operation == "UpdateGroup"), Observe, token,
                    captureReceipt: create || assignsRole ? receipt =>
                    {
                        if (create) group.Capture(receipt);
                        if (assignsRole) roleAssignment = receipt;
                    }
                : null);
                break;
        }
    }

    private static bool Complete<T>(ManagementPage<T> page, Func<T, string> key) where T : notnull =>
        page.IsComplete && page.Items.Select(key).Distinct(StringComparer.Ordinal).Count() == page.Items.Count;

    private static bool Ordered(IEnumerable<string> names, ManagementListOrder order)
    {
        string[] actual = names.ToArray();
        return actual.SequenceEqual(order == ManagementListOrder.Ascending ?
            actual.Order(StringComparer.Ordinal) : actual.OrderDescending(StringComparer.Ordinal));
    }

    private static async ValueTask EligibleUserAsync(ProjectFamilyContext c, string id, string username, CancellationToken token)
    {
        // Inputs select an existing user, never authority or a fabricated provisioning path.
        // Only the native organization membership read supplies eligibility evidence.
        var result = await c.ExecuteAsync(() => OrganizationMembershipOperations.ListOrganizationMemberships(c.OrganizationId),
            NativeIdentityRole.Observer, token);
        c.Probe.Contract(result.IsSuccess && Complete(result.Value, m => m.Id) &&
            result.Value.Items.Count(m => m.User?.Id == id) == 1 &&
            result.Value.Items.Count(m => m.User?.Id == id && m.User.Username == username &&
                m.Status == "accepted" && m.IsActive == true) == 1, NativeFailure.ObserverUnavailable);
    }

    private static async ValueTask<IdentitySummary> SeedIdentityAsync(ProjectFamilyContext c, CancellationToken token)
    {
        string name = ProjectFamilyContext.FreshName();
        var owned = new OwnedIdentityCleanup(c, null, name, directDeleteWithUniqueInventory: true);
        IdentitySummary identity = await c.NeedAsync(() => IdentityOperations.CreateOrganizationIdentity(
            c.OrganizationId, name, "no-access"), NativeIdentityRole.Setup, token, owned.Capture);
        c.Probe.Contract(owned.Acknowledge(identity), NativeFailure.MissingPrerequisite);
        IdentitySummary read = await c.NeedAsync(() => IdentityOperations.GetOrganizationIdentity(c.OrganizationId, identity.Id),
            NativeIdentityRole.Observer, token);
        c.Probe.Contract(read.Id == identity.Id && read.Name == name && IdentitiesEffects.MatchesProject(read.ProjectId, null) &&
            read.OrganizationId is { IsPresent: true, IsNull: false } org && org.Value == c.OrganizationId &&
            read.Membership is { IsPresent: true, IsNull: false } membership &&
            membership.Value.Role is { IsPresent: true, IsNull: false, Value: "no-access" },
            NativeFailure.ObserverUnavailable);
        return read;
    }

    private static async ValueTask AvailableIdentityAsync(ProjectFamilyContext c,
        Func<bool, CancellationToken, ValueTask<bool>> observe, CancellationToken token)
    {
        IdentitySummary identity = await SeedIdentityAsync(c, token);
        IdentitySummary other = await SeedIdentityAsync(c, token);
        string name = identity.Name;
        await c.CaseAsync(() => ScopedAccessOperations.AvailableIdentities(c.OrganizationId,
            identityName: c.Variant == "identityName.value" ? name : null),
            page => Complete(page, i => i.Id) && page.Items.Count(i => i.Id == identity.Id && i.Name == name) == 1 &&
                page.Items.Count(i => i.Id == other.Id) == (c.Variant == "identityName.value" ? 0 : 1) &&
                page.Items.All(i => i.Id != other.Id || i.Name == other.Name) &&
                (c.Variant != "identityName.value" || page.Items.All(i => i.Name.Contains(name, StringComparison.Ordinal))),
            async (applied, ct) =>
            {
                SecretOutcome<IdentitySummary> exact = await c.ExecuteAsync(() =>
                    IdentityOperations.GetOrganizationIdentity(c.OrganizationId, identity.Id), NativeIdentityRole.Observer, ct);
                return exact.IsSuccess && exact.Value.Name == name && await observe(applied, ct);
            }, token);
    }
}
