using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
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
    /// <summary>Returns a marker without privilege coordinates or permission values.</summary>
    public override string ToString() => "[IdentityPrivilegeSummary]";
}

/// <summary>Constructs disposable native project-privilege requests, not permission evaluations.</summary>
public static class IdentityPrivilegeOperations
{
    /// <summary>Builds a project privilege inventory request whose summaries omit permissions.</summary>
    public static ManagementRequest<ManagementPage<IdentityPrivilegeSummary>> ListProjectPrivileges(
        string organizationId, string projectId, string identityId) =>
        ManagementRequest<ManagementPage<IdentityPrivilegeSummary>>.Create<ListIdentityProjectAdditionalPrivilegesEvidence>(ManagementDescriptors.IdentityPrivilegeOperations.ListProjectPrivileges,
            _ => ManagementWire.ListIdentityProjectAdditionalPrivileges(projectId, identityId),
            "/api/v2/identity-project-additional-privilege?projectId=" + ManagementJson.Escape(projectId) +
            "&identityId=" + ManagementJson.Escape(identityId), new(organizationId, projectId, resourceId: identityId), null,
            static (wire, _) => wire.Body.Page());

    /// <summary>Builds an exact privilege lookup with returned permission metadata.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> GetProjectPrivilege(
        string organizationId, string projectId, string identityId, string privilegeId) =>
        ManagementRequest<IdentityPrivilegeSummary>.Create<GetIdentityProjectAdditionalPrivilegeEvidence>(ManagementDescriptors.IdentityPrivilegeOperations.GetProjectPrivilege,
            _ => ManagementWire.GetIdentityProjectAdditionalPrivilege(privilegeId),
            "/api/v2/identity-project-additional-privilege/" + ManagementJson.Escape(privilegeId),
            new(organizationId, projectId: new ProjectId(projectId).Value,
                resourceId: new MachineIdentityId(identityId).Value, secondaryId: privilegeId), null,
            (wire, _) => wire.Body.Single(id: privilegeId));

    /// <summary>Builds an exact privilege deletion request; retain a mutation receipt during execution.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> DeleteProjectPrivilege(
        string organizationId, string projectId, string identityId, string privilegeId) =>
        ManagementRequest<IdentityPrivilegeSummary>.Create<DeleteIdentityProjectAdditionalPrivilegeEvidence>(ManagementDescriptors.IdentityPrivilegeOperations.DeleteProjectPrivilege,
            _ => ManagementWire.DeleteIdentityProjectAdditionalPrivilege(privilegeId),
            "/api/v2/identity-project-additional-privilege/" + ManagementJson.Escape(privilegeId),
            new(organizationId, projectId: new ProjectId(projectId).Value,
                resourceId: new MachineIdentityId(identityId).Value, secondaryId: privilegeId), null,
            (wire, _) => wire.Body.Single(id: privilegeId));
}
