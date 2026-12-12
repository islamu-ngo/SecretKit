using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Internal.Access;

internal static class GroupInventory
{
    internal static string MemberType(GroupMemberFilter value) => value switch
    {
        GroupMemberFilter.Users => "users",
        GroupMemberFilter.MachineIdentities => "machineIdentities",
        _ => throw new ArgumentException("An array item must select a native member type.")
    };

    internal static string GroupMemberQuery(ManagementPageWindow page, string? search, ManagementListOrder order,
        GroupMemberFilter members, IReadOnlyList<GroupMemberFilter>? memberTypes)
    {
        string? filter = members switch
        {
            GroupMemberFilter.All => null,
            GroupMemberFilter.Users => "users",
            GroupMemberFilter.MachineIdentities => "machineIdentities",
            _ => throw new ArgumentOutOfRangeException(nameof(members))
        };
        string query = GroupInventoryQuery(page, search, order);
        if (filter is not null) query += "&memberTypeFilter=" + filter;
        if (memberTypes is not null)
        {
            GroupMemberFilter[] copy = memberTypes.Take(101).ToArray();
            if (members != GroupMemberFilter.All || copy.Length > 100)
                throw new ArgumentException("Invalid mixed-member filter selection.");
            foreach (GroupMemberFilter item in copy)
                query += "&memberTypeFilter=" + MemberType(item);
        }
        return query;
    }

    internal static string GroupProjectQuery(GroupProjectSelection selection, ManagementPageWindow page,
        string? search, ManagementListOrder order)
    {
        string? filter = selection switch
        {
            GroupProjectSelection.Assigned => "assignedProjects",
            GroupProjectSelection.Unassigned => "unassignedProjects",
            GroupProjectSelection.OrganizationAll => null,
            _ => throw new ArgumentOutOfRangeException(nameof(selection))
        };
        string query = GroupInventoryQuery(page, search, order);
        if (filter is not null) query += "&filter=" + filter;
        return query;
    }

    private static string GroupInventoryQuery(ManagementPageWindow page, string? search, ManagementListOrder order)
    {
        string direction = order switch
        {
            ManagementListOrder.Ascending => "asc",
            ManagementListOrder.Descending => "desc",
            _ => throw new ArgumentOutOfRangeException(nameof(order))
        };
        string query = page.Query + "&orderBy=name&orderDirection=" + direction;
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        return query;
    }

    internal static string GroupIdentityQuery(ManagementPageWindow page, GroupIdentityFilter? filter, string? search)
    {
        string query = page.Query;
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

    internal static string GroupUserQuery(ManagementPageWindow page, GroupUserFilter? filter, string? search, string? username)
    {
        string query = page.Query;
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

    internal static string AvailableIdentityQuery(ManagementPageWindow page, string? identityName) =>
        page.Query + (identityName is null ? "" : "&identityName=" + InventorySelectorWire.Escape(identityName));
}
