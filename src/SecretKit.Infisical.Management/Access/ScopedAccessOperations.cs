using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Constructs disposable native access-administration requests and independent approval targets.</summary>
public static class ScopedAccessOperations
{
    /// <summary>Builds count-validated mixed-member inventory; scalar and array member filters remain distinct.</summary>
    public static ManagementRequest<ManagementPage<GroupMemberMetadata>> ListGroupMembers(
        string organizationId, string groupId, int offset = 0, int limit = 100,
        string? search = null, ManagementListOrder order = ManagementListOrder.Ascending,
        GroupMemberFilter members = GroupMemberFilter.All, IReadOnlyList<GroupMemberFilter>? memberTypes = null)
    {
        GroupMemberFilter[]? copy = memberTypes?.Take(101).ToArray();
        string query = GroupMemberQuery(offset, limit, search, order, members, copy);
        string[]? filters = copy?.Select(MemberType).ToArray() ??
            (members == GroupMemberFilter.All ? null : [MemberType(members)]);
        return ManagementRequest<ManagementPage<GroupMemberMetadata>>.Create<ListGroupMembersEvidence>(
            "infisical.get.v1.groups.by.id.members", _ => ManagementWire.ListGroupMembers(groupId, offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture), "name", order == ManagementListOrder.Ascending ? "asc" : "desc", search, filters), HttpMethod.Get,
            "/api/v1/groups/" + ManagementJson.Escape(groupId) + "/members?" + query,
            InventorySelectorWire.Intent(organizationId, null, query, copy is null ? null : true, groupId), null,
            (wire, _) => wire.Rows.Page(static row => new GroupMemberMetadata(row), offset: offset, limit: limit), mutation: false, repeatedQueryKeys: ["memberTypeFilter"], reader: new ListGroupMembersEvidence.Reader(offset, limit));
    }

    private static string MemberType(GroupMemberFilter value) => value switch
    {
        GroupMemberFilter.Users => "users",
        GroupMemberFilter.MachineIdentities => "machineIdentities",
        _ => throw new ArgumentException("An array item must select a native member type.")
    };

    /// <summary>Builds independent approval for exact group, paging, search, order and member-filter shape.</summary>
    public static ManagementTarget GroupMemberListTarget(string organizationId, string groupId,
        int offset = 0, int limit = 100, string? search = null,
        ManagementListOrder order = ManagementListOrder.Ascending,
        GroupMemberFilter members = GroupMemberFilter.All, IReadOnlyList<GroupMemberFilter>? memberTypes = null) =>
        InventorySelectorWire.Intent(organizationId, null,
            GroupMemberQuery(offset, limit, search, order, members, memberTypes), memberTypes is null ? null : true, groupId);

    private static string GroupMemberQuery(int offset, int limit, string? search, ManagementListOrder order,
        GroupMemberFilter members, IReadOnlyList<GroupMemberFilter>? memberTypes)
    {
        string? filter = members switch
        {
            GroupMemberFilter.All => null,
            GroupMemberFilter.Users => "users",
            GroupMemberFilter.MachineIdentities => "machineIdentities",
            _ => throw new ArgumentOutOfRangeException(nameof(members))
        };
        string query = GroupInventoryQuery(offset, limit, search, order);
        if (filter is not null) query += "&memberTypeFilter=" + filter;
        if (memberTypes is not null)
        {
            GroupMemberFilter[] copy = memberTypes.Take(101).ToArray();
            if (members != GroupMemberFilter.All || copy.Length > 100)
                throw new ArgumentException("Invalid mixed-member filter selection.");
            foreach (GroupMemberFilter item in copy)
                query += "&memberTypeFilter=" + (item switch
                {
                    GroupMemberFilter.Users => "users",
                    GroupMemberFilter.MachineIdentities => "machineIdentities",
                    _ => throw new ArgumentException("An array item must select a native member type.")
                });
        }
        return query;
    }

    /// <summary>Builds count-validated group-project inventory with an explicit assignment selection.</summary>
    public static ManagementRequest<ManagementPage<GroupProjectMetadata>> ListGroupProjects(
        string organizationId, string groupId, GroupProjectSelection selection,
        int offset = 0, int limit = 100, string? search = null,
        ManagementListOrder order = ManagementListOrder.Ascending)
    {
        string query = GroupProjectQuery(selection, offset, limit, search, order);
        string? filter = selection switch
        {
            GroupProjectSelection.Assigned => "assignedProjects",
            GroupProjectSelection.Unassigned => "unassignedProjects",
            _ => null
        };
        return ManagementRequest<ManagementPage<GroupProjectMetadata>>.Create<ListGroupProjectsEvidence>(
            "infisical.get.v1.groups.by.id.projects", _ => ManagementWire.ListGroupProjects(groupId, offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture), "name", order == ManagementListOrder.Ascending ? "asc" : "desc", search, filter), HttpMethod.Get,
            "/api/v1/groups/" + ManagementJson.Escape(groupId) + "/projects?" + query,
            InventorySelectorWire.Intent(organizationId, null, query, resourceId: groupId), null,
            (wire, _) => wire.Rows.Page(static row => new GroupProjectMetadata(row), offset: offset, limit: limit), mutation: false, reader: new ListGroupProjectsEvidence.Reader(offset, limit));
    }

    /// <summary>Builds independent approval for exact project-assignment filter and all inventory selectors.</summary>
    public static ManagementTarget GroupProjectListTarget(string organizationId, string groupId,
        GroupProjectSelection selection, int offset = 0, int limit = 100, string? search = null,
        ManagementListOrder order = ManagementListOrder.Ascending) =>
        InventorySelectorWire.Intent(organizationId, null,
            GroupProjectQuery(selection, offset, limit, search, order), resourceId: groupId);

    private static string GroupProjectQuery(GroupProjectSelection selection, int offset, int limit,
        string? search, ManagementListOrder order)
    {
        string? filter = selection switch
        {
            GroupProjectSelection.Assigned => "assignedProjects",
            GroupProjectSelection.Unassigned => "unassignedProjects",
            GroupProjectSelection.OrganizationAll => null,
            _ => throw new ArgumentOutOfRangeException(nameof(selection))
        };
        string query = GroupInventoryQuery(offset, limit, search, order);
        if (filter is not null) query += "&filter=" + filter;
        return query;
    }

    private static string GroupInventoryQuery(int offset, int limit, string? search, ManagementListOrder order)
    {
        string direction = order switch
        {
            ManagementListOrder.Ascending => "asc",
            ManagementListOrder.Descending => "desc",
            _ => throw new ArgumentOutOfRangeException(nameof(order))
        };
        string query = ManagementJson.Paging(offset, limit) + "&orderBy=name&orderDirection=" + direction;
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        return query;
    }

    /// <summary>Builds bounded unpaged organization-group inventory.</summary>
    public static ManagementRequest<ManagementPage<GroupMetadata>> ListGroups(string organizationId) =>
        ManagementRequest<ManagementPage<GroupMetadata>>.Create<ListGroupsEvidence>(
            "infisical.get.v1.groups", static _ => ManagementWire.ListGroups(), HttpMethod.Get,
            "/api/v1/groups", new(organizationId), null,
            (wire, _) => wire.Rows.Page(static row => new GroupMetadata(row.Id, row.OrgId, row.Name, row.Slug, row.CreatedAt, row.UpdatedAt, row.Role, row.RoleId), org: organizationId), mutation: false);

    /// <summary>Builds exact group inspection requiring returned custom-role slug presence.</summary>
    public static ManagementRequest<GroupMetadata> GetGroup(string organizationId, string groupId) =>
        ManagementRequest<GroupMetadata>.Create<GetGroupByIdEvidence>(
            "infisical.get.v1.groups.by.id", _ => ManagementWire.GetGroupById(groupId), HttpMethod.Get,
            "/api/v1/groups/" + ManagementJson.Escape(groupId), new(organizationId, resourceId: groupId), null,
            (wire, _) => wire.Rows.Single(static row => new GroupMetadata(row.Id, row.OrgId, row.Name, row.Slug, row.CreatedAt, row.UpdatedAt, row.Role, row.RoleId,
                row.CustomRoleSlug is null ? ProjectField<string>.Null() : ProjectField<string>.Present(CloudAuthJson.Text(row.CustomRoleSlug))), organizationId, groupId), mutation: false);

    /// <summary>Builds group creation; null optional slug and role remain omitted.</summary>
    public static ManagementRequest<GroupMetadata> CreateGroup(string organizationId, string name,
        string? slug = null, string? role = null)
    {
        ValidateGroupFields(name, slug, role);
        return ManagementRequest<GroupMetadata>.Create<CreateGroupEvidence>(
            "infisical.post.v1.groups", body => ManagementWire.CreateGroup(body!), HttpMethod.Post,
            "/api/v1/groups", GroupCreationTarget(organizationId, name, slug, role), writer => WriteGroup(writer, name, slug, role),
            (wire, _) => wire.Rows.Single(static row => new GroupMetadata(row.Id, row.OrgId, row.Name, row.Slug, row.CreatedAt, row.UpdatedAt), organizationId));
    }

    /// <summary>Builds group update; null fields omit changes and an entirely empty change is invalid.</summary>
    public static ManagementRequest<GroupMetadata> UpdateGroup(string organizationId, string groupId,
        string? name = null, string? slug = null, string? role = null)
    {
        if (name is null && slug is null && role is null)
        {
            throw new ArgumentException("A group change is required.");
        }
        ValidateGroupFields(name, slug, role);
        return ManagementRequest<GroupMetadata>.Create<UpdateGroupEvidence>(
            "infisical.patch.v1.groups.by.id", body => ManagementWire.UpdateGroup(groupId, body!), HttpMethod.Patch,
            "/api/v1/groups/" + ManagementJson.Escape(groupId), GroupUpdateTarget(organizationId, groupId, name, slug, role), writer => WriteGroup(writer, name, slug, role),
            (wire, _) => wire.Rows.Single(static row => new GroupMetadata(row.Id, row.OrgId, row.Name, row.Slug, row.CreatedAt, row.UpdatedAt), organizationId, groupId));
    }

    /// <summary>Builds independent group-creation approval from trusted name, optional slug and role.</summary>
    public static ManagementTarget GroupCreationTarget(string organizationId, string name,
        string? slug = null, string? role = null)
    {
        ArgumentNullException.ThrowIfNull(name);
        ValidateGroupFields(name, slug, role);
        return GroupIntent(organizationId, slug ?? name, name, slug, role);
    }

    /// <summary>Builds independent group-update approval binding the exact group and complete changes.</summary>
    public static ManagementTarget GroupUpdateTarget(string organizationId, string groupId,
        string? name = null, string? slug = null, string? role = null)
    {
        if (name is null && slug is null && role is null)
            throw new ArgumentException("A group change is required.");
        ValidateGroupFields(name, slug, role);
        return GroupIntent(organizationId, groupId, name, slug, role);
    }

    private static ManagementTarget GroupIntent(string organizationId, string groupId,
        string? name, string? slug, string? role)
    {
        return new(organizationId, resourceId: groupId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("name", name);
            writer.WriteString("slug", slug);
            writer.WriteString("role", role);
            writer.WriteEndObject();
        }));
    }

    /// <summary>Builds exact group deletion; retain the mutation receipt across uncertain execution.</summary>
    public static ManagementRequest<GroupMetadata> DeleteGroup(string organizationId, string groupId) =>
        ManagementRequest<GroupMetadata>.Create<DeleteGroupEvidence>(
            "infisical.delete.v1.groups.by.id", _ => ManagementWire.DeleteGroup(groupId), HttpMethod.Delete,
            "/api/v1/groups/" + ManagementJson.Escape(groupId), new(organizationId, resourceId: groupId), null,
            (wire, _) => wire.Rows.Single(static row => new GroupMetadata(row.Id, row.OrgId, row.Name, row.Slug, row.CreatedAt, row.UpdatedAt), organizationId, groupId));

    /// <summary>Builds count-validated machine-identity inventory with optional assignment and search selectors.</summary>
    public static ManagementRequest<ManagementPage<GroupIdentity>> ListGroupIdentities(
        string organizationId, string groupId, int offset = 0, int limit = 100,
        GroupIdentityFilter? filter = null, string? search = null)
    {
        string query = GroupIdentityQuery(offset, limit, filter, search);
        string? nativeFilter = filter switch
        {
            GroupIdentityFilter.Assigned => "assignedMachineIdentities",
            GroupIdentityFilter.Unassigned => "nonAssignedMachineIdentities",
            _ => null
        };
        return ManagementRequest<ManagementPage<GroupIdentity>>.Create<ListGroupMachineIdentitiesEvidence>(
            "infisical.get.v1.groups.by.id.machine.identities", _ => ManagementWire.ListGroupMachineIdentities(groupId, offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture), nativeFilter, search), HttpMethod.Get,
            "/api/v1/groups/" + ManagementJson.Escape(groupId) + "/machine-identities?" + query, InventorySelectorWire.Intent(organizationId, null, query, resourceId: groupId), null,
            (wire, _) => wire.Rows.Page(static row => new GroupIdentity(row), offset: offset, limit: limit), mutation: false, reader: new ListGroupMachineIdentitiesEvidence.Reader(offset, limit));
    }

    /// <summary>Builds independent machine-identity inventory approval preserving filter and search omission.</summary>
    public static ManagementTarget GroupIdentityListTarget(string organizationId, string groupId,
        int offset = 0, int limit = 100, GroupIdentityFilter? filter = null, string? search = null) =>
        InventorySelectorWire.Intent(organizationId, null, GroupIdentityQuery(offset, limit, filter, search), resourceId: groupId);

    private static string GroupIdentityQuery(int offset, int limit, GroupIdentityFilter? filter, string? search)
    {
        string query = ManagementJson.Paging(offset, limit);
        if (filter is { } selected)
            query += "&filter=" + (selected switch
            {
                GroupIdentityFilter.Assigned => "assignedMachineIdentities",
                GroupIdentityFilter.Unassigned => "nonAssignedMachineIdentities",
                _ => throw new ArgumentOutOfRangeException(nameof(filter))
            });
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        return query;
    }

    /// <summary>Builds explicit addition of one machine identity to the selected group.</summary>
    public static ManagementRequest<MembershipIdentifier> AddGroupIdentity(
        string organizationId, string groupId, string identityId) =>
        GroupIdentityChange(organizationId, groupId, identityId, true);

    /// <summary>Builds explicit removal of one machine identity from the selected group.</summary>
    public static ManagementRequest<MembershipIdentifier> RemoveGroupIdentity(
        string organizationId, string groupId, string identityId) =>
        GroupIdentityChange(organizationId, groupId, identityId, false);

    /// <summary>Builds count-validated user inventory with exact optional membership, search and username selectors.</summary>
    public static ManagementRequest<ManagementPage<GroupUser>> ListGroupUsers(
        string organizationId, string groupId, int offset = 0, int limit = 100,
        GroupUserFilter? filter = null, string? search = null, string? username = null)
    {
        string query = GroupUserQuery(offset, limit, filter, search, username);
        string? nativeFilter = filter switch
        {
            GroupUserFilter.Members => "existingMembers",
            GroupUserFilter.NonMembers => "nonMembers",
            _ => null
        };
        return ManagementRequest<ManagementPage<GroupUser>>.Create<ListGroupUsersEvidence>(
            "infisical.get.v1.groups.by.id.users", _ => ManagementWire.ListGroupUsers(groupId, offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture), nativeFilter, search, username), HttpMethod.Get,
            "/api/v1/groups/" + ManagementJson.Escape(groupId) + "/users?" + query,
            InventorySelectorWire.Intent(organizationId, null, query, resourceId: groupId), null,
            (wire, _) => wire.Rows.Page(static row => new GroupUser(row.Id, row.Username, row.Email, row.FirstName, row.LastName, row.IsPartOfGroup, row.JoinedGroupAt), offset: offset, limit: limit), mutation: false, reader: new ListGroupUsersEvidence.Reader(offset, limit));
    }

    /// <summary>Builds independent user inventory approval including every selector and paging field.</summary>
    public static ManagementTarget GroupUserListTarget(string organizationId, string groupId,
        int offset = 0, int limit = 100, GroupUserFilter? filter = null, string? search = null, string? username = null) =>
        InventorySelectorWire.Intent(organizationId, null, GroupUserQuery(offset, limit, filter, search, username), resourceId: groupId);

    private static string GroupUserQuery(int offset, int limit, GroupUserFilter? filter, string? search, string? username)
    {
        string query = ManagementJson.Paging(offset, limit);
        if (filter is { } selected)
            query += "&filter=" + (selected switch
            {
                GroupUserFilter.Members => "existingMembers",
                GroupUserFilter.NonMembers => "nonMembers",
                _ => throw new ArgumentOutOfRangeException(nameof(filter))
            });
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        if (username is not null) query += "&username=" + InventorySelectorWire.Escape(username);
        return query;
    }

    /// <summary>Builds user membership addition by exact username; returned metadata need not attest membership.</summary>
    public static ManagementRequest<GroupUser> AddGroupUser(string organizationId, string groupId, string username) =>
        GroupUserChange(organizationId, groupId, username, true);

    /// <summary>Builds user membership removal by exact username; retain mutation evidence during execution.</summary>
    public static ManagementRequest<GroupUser> RemoveGroupUser(string organizationId, string groupId, string username) =>
        GroupUserChange(organizationId, groupId, username, false);

    /// <summary>Builds bounded available-group inventory; availability is not authorization or membership proof.</summary>
    public static ManagementRequest<ManagementPage<AccessCandidate>> AvailableGroups(string organizationId) =>
        ManagementRequest<ManagementPage<AccessCandidate>>.Create<ListAvailableOrganizationGroupsEvidence>(
            "infisical.get.v1.organization.available.groups", static _ => ManagementWire.ListAvailableOrganizationGroups(), HttpMethod.Get,
            "/api/v1/organization/available-groups", new(organizationId), null,
            static (wire, _) => wire.Rows.Page(static row => new AccessCandidate(row.Id, row.Name, GroupText.Optional(row.Slug))), mutation: false);

    /// <summary>Builds bounded available-identity inventory; a full page requires another explicit read.</summary>
    public static ManagementRequest<ManagementPage<AccessCandidate>> AvailableIdentities(string organizationId,
        int offset = 0, int limit = 100, string? identityName = null)
    {
        string query = AvailableIdentityQuery(offset, limit, identityName);
        return ManagementRequest<ManagementPage<AccessCandidate>>.Create<ListAvailableOrganizationIdentitiesEvidence>(
            "infisical.get.v1.organization.available.identities", _ => ManagementWire.ListAvailableOrganizationIdentities(offset.ToString(CultureInfo.InvariantCulture), limit.ToString(CultureInfo.InvariantCulture), identityName), HttpMethod.Get,
            "/api/v1/organization/available-identities?" + query, InventorySelectorWire.Intent(organizationId, null, query), null,
            (wire, _) => wire.Rows.Page(static row => new AccessCandidate(row.Id, row.Name), offset: offset, limit: limit), mutation: false, reader: new ListAvailableOrganizationIdentitiesEvidence.Reader(offset, limit));
    }

    /// <summary>Builds independent available-identity inventory approval with exact paging and optional name.</summary>
    public static ManagementTarget AvailableIdentityListTarget(string organizationId,
        int offset = 0, int limit = 100, string? identityName = null) =>
        InventorySelectorWire.Intent(organizationId, null, AvailableIdentityQuery(offset, limit, identityName));

    private static string AvailableIdentityQuery(int offset, int limit, string? identityName) =>
        ManagementJson.Paging(offset, limit) + (identityName is null ? "" : "&identityName=" + InventorySelectorWire.Escape(identityName));

    /// <summary>Builds bounded organization-role inventory with native metadata projections.</summary>
    public static ManagementRequest<ManagementPage<RoleSummary>> ListOrganizationRoles(string organizationId) =>
        ManagementRequest<ManagementPage<RoleSummary>>.Create<ListOrganizationRolesEvidence>(
            "infisical.get.v1.organization.roles", static _ => ManagementWire.ListOrganizationRoles(), HttpMethod.Get,
            "/api/v1/organization/roles", new(organizationId), null,
            (wire, _) => wire.Rows.Page(static row => new RoleSummary(row), org: organizationId), mutation: false);

    /// <summary>Builds exact organization-role lookup by identifier.</summary>
    public static ManagementRequest<RoleSummary> GetOrganizationRole(string organizationId, string roleId) =>
        ManagementRequest<RoleSummary>.Create<GetOrganizationRoleByIdEvidence>("infisical.get.v1.organization.roles.by.roleId",
            _ => ManagementWire.GetOrganizationRoleById(roleId), HttpMethod.Get,
            "/api/v1/organization/roles/" + ManagementJson.Escape(roleId), new(organizationId, resourceId: roleId),
            null, (wire, _) => new(wire, organizationId, roleId), mutation: false);

    /// <summary>Builds exact organization-role lookup by native slug.</summary>
    public static ManagementRequest<RoleSummary> GetOrganizationRoleBySlug(string organizationId, string roleSlug) =>
        ManagementRequest<RoleSummary>.Create<GetOrganizationRoleBySlugEvidence>(
            "infisical.get.v1.organization.roles.slug.by.roleSlug", _ => ManagementWire.GetOrganizationRoleBySlug(roleSlug), HttpMethod.Get,
            "/api/v1/organization/roles/slug/" + ManagementJson.Escape(roleSlug), new(organizationId, resourceId: roleSlug), null,
            (wire, _) => new(wire.Body, organizationId, slug: roleSlug), mutation: false);

    /// <summary>Builds exact organization-role deletion; construction performs no provider mutation.</summary>
    public static ManagementRequest<RoleSummary> DeleteOrganizationRole(string organizationId, string roleId) =>
        ManagementRequest<RoleSummary>.Create<DeleteOrganizationRoleEvidence>(
            "infisical.delete.v1.organization.roles.by.roleId", _ => ManagementWire.DeleteOrganizationRole(roleId), HttpMethod.Delete,
            "/api/v1/organization/roles/" + ManagementJson.Escape(roleId), new(organizationId, resourceId: roleId), null,
            (wire, _) => new(wire.Body, organizationId, roleId));

    private static ManagementRequest<MembershipIdentifier> GroupIdentityChange(string org, string group, string identity, bool add)
    {
        string path = "/api/v1/groups/" + ManagementJson.Escape(group) + "/machine-identities/" + ManagementJson.Escape(identity);
        var target = new ManagementTarget(org, resourceId: group, secondaryId: identity);
        return add ? ManagementRequest<MembershipIdentifier>.Create<AddMachineIdentityToGroupEvidence>(
                "infisical.post.v1.groups.by.id.machine.identities.by.machineIdentityId", _ => ManagementWire.AddMachineIdentityToGroup(group, identity),
                HttpMethod.Post, path, target, null, static (wire, _) => wire.Rows.Single(static row => new MembershipIdentifier(CloudAuthJson.Text(row.Id)))) :
            ManagementRequest<MembershipIdentifier>.Create<RemoveMachineIdentityFromGroupEvidence>(
                "infisical.delete.v1.groups.by.id.machine.identities.by.machineIdentityId", _ => ManagementWire.RemoveMachineIdentityFromGroup(group, identity),
                HttpMethod.Delete, path, target, null, static (wire, _) => wire.Rows.Single(static row => new MembershipIdentifier(CloudAuthJson.Text(row.Id))));
    }

    private static ManagementRequest<GroupUser> GroupUserChange(string org, string group, string username, bool add)
    {
        string path = "/api/v1/groups/" + ManagementJson.Escape(group) + "/users/" + ManagementJson.Escape(username);
        var target = new ManagementTarget(org, resourceId: group, secondaryId: username);
        return add ? ManagementRequest<GroupUser>.Create<AddUserToGroupEvidence>(
                "infisical.post.v1.groups.by.id.users.by.username", _ => ManagementWire.AddUserToGroup(group, username),
                HttpMethod.Post, path, target, null, (wire, _) => wire.Rows.Single(static row => new GroupUser(row.Id, row.Username, row.Email, row.FirstName, row.LastName), username: username)) :
            ManagementRequest<GroupUser>.Create<RemoveUserFromGroupEvidence>(
                "infisical.delete.v1.groups.by.id.users.by.username", _ => ManagementWire.RemoveUserFromGroup(group, username),
                HttpMethod.Delete, path, target, null, (wire, _) => wire.Rows.Single(static row => new GroupUser(row.Id, row.Username, row.Email, row.FirstName, row.LastName), username: username));
    }

    private static void ValidateGroupFields(string? name, string? slug, string? role)
    {
        if (name is not null) ManagementJson.Text(name, 255);
        if (role is not null) ManagementJson.Text(role, 255);
        if (slug is not null)
        {
            ManagementJson.Text(slug, 255);
            if (slug.Length < 5) throw new ArgumentException("Invalid group slug length.");
        }
    }

    private static void WriteGroup(Utf8JsonWriter writer, string? name, string? slug, string? role)
    {
        writer.WriteStartObject();
        if (name is not null) writer.WriteString("name", name);
        if (slug is not null) writer.WriteString("slug", slug);
        if (role is not null) writer.WriteString("role", role);
        writer.WriteEndObject();
    }

    internal static ManagementPage<T> BoundedPage<T>(T[] items, int offset, int limit) where T : notnull
    {
        if (items.Length > limit) throw new ManagementContractException(Core.SecretStatus.Unknown);
        return new(items, items.Length < limit, items.Length == limit ? offset + items.Length : null);
    }

    internal static ManagementPage<T> CountedPage<T>(JsonElement root, string field, Func<JsonElement, T> parse,
        int offset, int limit) where T : notnull
    {
        T[] items = ManagementJson.Array(root, field).Select(parse).ToArray();
        int count = ManagementJson.Integer(root, "totalCount");
        if (count < 0 || items.Length != Math.Min(limit, Math.Max(0, count - offset)))
        {
            throw new ManagementContractException(Core.SecretStatus.Unknown);
        }
        bool complete = offset + items.Length >= count;
        return new(items, complete, complete ? null : offset + items.Length);
    }
}
