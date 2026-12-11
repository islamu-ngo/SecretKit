using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Role metadata projection, deliberately not an effective-permissions result.</summary>
public sealed class RoleSummary
{
    internal RoleSummary(ListProjectRolesV1PublicRow row)
    {
        Id = row.Id;
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        Description = GroupText.Optional(row.Description);
        CreatedAt = row.CreatedAt;
        UpdatedAt = row.UpdatedAt;
    }

    internal RoleSummary(CreateProjectRoleV1Evidence evidence, string org, string project, string? roleId = null,
        string? slug = null, bool change = false)
    {
        var row = evidence.Role ?? throw new ManagementContractException(SecretErrorCode.Unknown);
        if (change)
        {
            if (row.BadOrganization) throw new ManagementContractException(SecretErrorCode.Unknown);
            if (row.UnexpectedOrganization is { } returned) GroupText.Compare(returned, org);
            if (row.CreatedAt is null || row.UpdatedAt is null || !row.PermissionsArray)
                throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        GroupText.Compare(row.ProjectId, project);
        GroupText.Compare(row.Id, roleId);
        GroupText.Compare(row.Slug, slug);
        if (evidence.Invalid || row.Invalid || row.Id is null || row.Name is null || row.Slug is null ||
            row.CreatedAt is null || row.UpdatedAt is null) throw new ManagementContractException(SecretErrorCode.Unknown);
        Id = row.Id;
        Name = row.Name;
        Slug = row.Slug;
        Description = row.Description;
        CreatedAt = row.CreatedAt;
        UpdatedAt = row.UpdatedAt;
        Permissions = row.Permissions;
    }

    internal RoleSummary(ListOrganizationRolesResultRolesItem row)
    {
        Id = row.Id;
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        Description = GroupText.Optional(row.Description);
        CreatedAt = row.CreatedAt;
        UpdatedAt = row.UpdatedAt;
    }

    internal RoleSummary(GetOrganizationRoleByIdEvidence evidence, string organizationId, string? roleId = null,
        string? slug = null, bool change = false)
    {
        var role = evidence.Role;
        if (role is null || change && (role.CreatedAt is null || role.UpdatedAt is null || !role.PermissionsArray))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        GroupText.Compare(role.OrgId, organizationId);
        GroupText.Compare(role.Id, roleId);
        GroupText.Compare(role.Slug, slug);
        if (evidence.Invalid || role.Invalid || role.Id is null || role.Name is null || role.Slug is null ||
            role.CreatedAt is null || role.UpdatedAt is null)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        Id = role.Id;
        Name = role.Name;
        Slug = role.Slug;
        Description = role.Description;
        CreatedAt = role.CreatedAt;
        UpdatedAt = role.UpdatedAt;
        Permissions = role.Permissions;
    }

    /// <summary>Gets the returned role identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned role name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native role slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets returned description, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Description { get; }
    /// <summary>Gets the validated returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the validated returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets permission metadata, or null when the response omits the permissions field.</summary>
    [JsonIgnore] public IReadOnlyList<RolePermissionSummary>? Permissions { get; }
    /// <summary>Returns a marker without role or permission details.</summary>
    public override string ToString() => "[RoleSummary]";

}
