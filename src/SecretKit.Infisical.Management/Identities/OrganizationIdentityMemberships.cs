using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native sort columns for organization machine-identity membership inventory.</summary>
public enum OrganizationIdentityOrder { /** <summary>Sorts by identity display name.</summary> */ Name, /** <summary>Sorts by assigned role label.</summary> */ Role }

/// <summary>Organization membership metadata, not authentication material or effective permissions.</summary>
public sealed class OrganizationIdentityMembershipSummary
{
    internal OrganizationIdentityMembershipSummary(MembershipWireRow value, string organizationId)
    {
        MembershipWireRow.Equal(value.OrgId, organizationId);
        Id = value.Id.Required;
        IdentityId = value.IdentityId.Required;
        Role = value.Role.Required;
        CreatedAt = value.CreatedAt.Required;
        UpdatedAt = value.UpdatedAt.Required;
        RoleId = value.RoleId.IdentityField(nullable: true);
        LastLoginAuthMethod = value.LastLoginAuthMethod.IdentityField(nullable: true);
        LastLoginTime = value.LastLoginTime.IdentityField(nullable: true);
        CustomRole = value.CustomRole.Present ? IdentityField<IdentityCustomRoleMetadata>.Present(value.CustomRole.Required.CustomRoleMetadata()) : default;
        Identity = new IdentitySummary(value.Identity.Required, organizationId, null, id: IdentityId, requireAuthMethods: true);
    }

    /// <summary>Gets the returned organization membership identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned nested identity coordinate.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the returned role label, not effective permissions.</summary>
    [JsonIgnore] public string Role { get; }
    /// <summary>Gets the returned membership creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned membership update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets role-identifier presence to distinguish omission from explicit null.</summary>
    [JsonIgnore] public IdentityField<string> RoleId { get; }
    /// <summary>Gets last-login method presence, preserving explicit null.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginAuthMethod { get; }
    /// <summary>Gets last-login time presence, preserving explicit null.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginTime { get; }
    /// <summary>Gets custom-role metadata when supplied, without permission values.</summary>
    [JsonIgnore] public IdentityField<IdentityCustomRoleMetadata> CustomRole { get; }
    /// <summary>Gets identity metadata whose identifier matches this membership.</summary>
    [JsonIgnore] public IdentitySummary Identity { get; }
    /// <summary>Returns a marker without membership or identity details.</summary>
    public override string ToString() => "[OrganizationIdentityMembershipSummary]";
}

/// <summary>Constructs disposable organization identity inventory requests and independent approval targets.</summary>
public static class OrganizationIdentityMembershipOperations
{
    /// <summary>Builds a count-validated inventory page with exact paging, search and order intent; does not acquire credentials.</summary>
    public static ManagementRequest<ManagementPage<OrganizationIdentityMembershipSummary>> ListOrganizationIdentityMemberships(
        string organizationId, int offset = 0, int limit = 100,
        OrganizationIdentityOrder orderBy = OrganizationIdentityOrder.Name,
        ManagementListOrder order = ManagementListOrder.Ascending, string? search = null)
    {
        string query = OrganizationIdentityMembershipQuery(offset, limit, orderBy, order, search);
        return ManagementRequest<ManagementPage<OrganizationIdentityMembershipSummary>>.Create<ListOrgIdentityMembershipsEvidence>(ManagementDescriptors.OrganizationIdentityMembershipOperations.ListOrganizationIdentityMemberships,
            _ => ManagementWire.ListOrgIdentityMemberships(orgId: organizationId, offset: offset.ToString(System.Globalization.CultureInfo.InvariantCulture), limit: limit.ToString(System.Globalization.CultureInfo.InvariantCulture), orderBy: orderBy == OrganizationIdentityOrder.Name ? "name" : "role", orderDirection: order == ManagementListOrder.Ascending ? "asc" : "desc", search),
            "/api/v2/organizations/" + ManagementJson.Escape(organizationId) + "/identity-memberships?" + query,
            InventorySelectorWire.Intent(organizationId, null, query), null,
            (wire, _) => wire.Body.Page(value => new OrganizationIdentityMembershipSummary(value, organizationId), offset, limit), reader: new ListOrgIdentityMembershipsEvidence.Reader(offset, limit));
    }

    /// <summary>Independently select the organization and every paging, search and order input.</summary>
    public static ManagementTarget OrganizationIdentityMembershipListTarget(
        string organizationId, int offset = 0, int limit = 100,
        OrganizationIdentityOrder orderBy = OrganizationIdentityOrder.Name,
        ManagementListOrder order = ManagementListOrder.Ascending, string? search = null) =>
        InventorySelectorWire.Intent(organizationId, null,
            query: OrganizationIdentityMembershipQuery(offset, limit, orderBy, order, search));

    private static string OrganizationIdentityMembershipQuery(int offset, int limit,
        OrganizationIdentityOrder orderBy, ManagementListOrder order, string? search)
    {
        string column = orderBy switch
        {
            OrganizationIdentityOrder.Name => "name",
            OrganizationIdentityOrder.Role => "role",
            _ => throw new ArgumentOutOfRangeException(nameof(orderBy))
        };
        string direction = order switch
        {
            ManagementListOrder.Ascending => "asc",
            ManagementListOrder.Descending => "desc",
            _ => throw new ArgumentOutOfRangeException(nameof(order))
        };
        string query = ManagementJson.Paging(offset, limit) + "&orderBy=" + column + "&orderDirection=" + direction;
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        return query;
    }
}
