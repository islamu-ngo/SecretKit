using System.Text.Json.Serialization;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>
/// Native privilege identity/lifetime and permission metadata, not an effective access decision.
/// </summary>
public sealed class IdentityPrivilegeSummary
{
    internal IdentityPrivilegeSummary(PrivilegeWireRow value, string? id, bool includePermissions)
    {
        if (id is not null) MembershipWireRow.Equal(value.Id, id);
        Id = value.Id.Required;
        Slug = value.Slug.Required;
        StartsAt = MembershipWireRow.Optional(value.TemporaryAccessStartTime);
        EndsAt = MembershipWireRow.Optional(value.TemporaryAccessEndTime);
        Mode = MembershipWireRow.Optional(value.TemporaryMode);
        Range = MembershipWireRow.Optional(value.TemporaryRange);
        Permissions = includePermissions ? value.Permissions.Required : null;
        IsTemporary = value.IsTemporary.Present ? value.IsTemporary.Required : null;
        CreatedAt = value.CreatedAt.Required;
        UpdatedAt = value.UpdatedAt.Required;
    }
    /// <summary>Gets the returned privilege identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the native privilege slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the temporary-access start timestamp, or null when absent or null.</summary>
    [JsonIgnore] public string? StartsAt { get; }
    /// <summary>Gets the temporary-access end timestamp, or null when absent or null.</summary>
    [JsonIgnore] public string? EndsAt { get; }
    /// <summary>Gets the native temporary-access mode, or null when unreturned.</summary>
    [JsonIgnore] public string? Mode { get; }
    /// <summary>Gets the native duration expression, or null when unreturned.</summary>
    [JsonIgnore] public string? Range { get; }
    /// <summary>Gets permission metadata with protected, unevaluated conditions, or null when this operation omits permissions.</summary>
    [JsonIgnore] public IReadOnlyList<RolePermissionSummary>? Permissions { get; }
    /// <summary>Gets the returned temporary-access flag, or null when not supplied.</summary>
    [JsonIgnore] public bool? IsTemporary { get; }
    /// <summary>Gets the returned privilege creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned privilege update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets whether permission metadata is included; does not attest effective access.</summary>
    public bool IncludesPermissions => Permissions is not null;
    /// <summary>Returns a marker without privilege coordinates or permission values.</summary>
    public override string ToString() => "[IdentityPrivilegeSummary]";
}

/// <summary>Constructs disposable native project-privilege requests, not permission evaluations.</summary>
public static class IdentityPrivilegeOperations
{
    /// <summary>Builds a project privilege inventory request whose summaries omit permissions.</summary>
    public static ManagementRequest<ManagementPage<IdentityPrivilegeSummary>> ListProjectPrivileges(
        string organizationId, string projectId, string identityId) =>
        ManagementRequest<ManagementPage<IdentityPrivilegeSummary>>.Create<ListIdentityProjectAdditionalPrivilegesEvidence>("infisical.get.v2.identity.project.additional.privilege",
            _ => ManagementWire.ListIdentityProjectAdditionalPrivileges(projectId: projectId, identityId: identityId),
            HttpMethod.Get,
            "/api/v2/identity-project-additional-privilege?projectId=" + ManagementJson.Escape(projectId) +
            "&identityId=" + ManagementJson.Escape(identityId), new(organizationId, projectId, identityId), null,
            static (wire, _) => wire.Body.Page(), false);

    /// <summary>Builds an exact privilege lookup with returned permission metadata.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> GetProjectPrivilege(
        string organizationId, string projectId, string identityId, string privilegeId) =>
        ManagementRequest<IdentityPrivilegeSummary>.Create<GetIdentityProjectAdditionalPrivilegeEvidence>("infisical.get.v2.identity.project.additional.privilege.by.id",
            _ => ManagementWire.GetIdentityProjectAdditionalPrivilege(privilegeId),
            HttpMethod.Get,
            "/api/v2/identity-project-additional-privilege/" + ManagementJson.Escape(privilegeId),
            new(organizationId, projectId, identityId, privilegeId), null,
            (wire, _) => wire.Body.Single(id: privilegeId), false);

    /// <summary>Builds an exact privilege deletion request; retain a mutation receipt during execution.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> DeleteProjectPrivilege(
        string organizationId, string projectId, string identityId, string privilegeId) =>
        ManagementRequest<IdentityPrivilegeSummary>.Create<DeleteIdentityProjectAdditionalPrivilegeEvidence>("infisical.delete.v2.identity.project.additional.privilege.by.id",
            _ => ManagementWire.DeleteIdentityProjectAdditionalPrivilege(privilegeId),
            HttpMethod.Delete,
            "/api/v2/identity-project-additional-privilege/" + ManagementJson.Escape(privilegeId),
            new(organizationId, projectId, identityId, privilegeId), null,
            (wire, _) => wire.Body.Single(id: privilegeId));
}
