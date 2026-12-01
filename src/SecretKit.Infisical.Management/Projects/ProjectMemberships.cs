using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native assignment metadata, not effective permissions.</summary>
public sealed class ProjectMembershipRole
{
    internal ProjectMembershipRole(MembershipWireRow value, string? membershipId = null, bool groupMetadata = false)
    {
        if (membershipId is not null) MembershipWireRow.Equal(value.ProjectMembershipId, membershipId);
        Id = value.Id.Required;
        Role = value.Role.Required;
        CustomRoleId = MembershipWireRow.Optional(value.CustomRoleId);
        if (membershipId is null)
        {
            CustomRoleName = MembershipWireRow.Optional(value.CustomRoleName);
            CustomRoleSlug = MembershipWireRow.Optional(value.CustomRoleSlug);
        }
        IsTemporary = value.IsTemporary.Present
            ? value.IsTemporary.Required : membershipId is null
                ? throw new ManagementContractException(SecretStatus.Unknown) : null;
        Mode = MembershipWireRow.Optional(value.TemporaryMode);
        Range = MembershipWireRow.Optional(value.TemporaryRange);
        StartsAt = MembershipWireRow.Optional(value.TemporaryAccessStartTime);
        EndsAt = MembershipWireRow.Optional(value.TemporaryAccessEndTime);
        CustomRoleIdField = value.CustomRoleId.Field(nullable: true);
        ModeField = value.TemporaryMode.Field(nullable: true);
        RangeField = value.TemporaryRange.Field(nullable: true);
        StartsAtField = value.TemporaryAccessStartTime.Field(nullable: true);
        EndsAtField = value.TemporaryAccessEndTime.Field(nullable: true);
        if (membershipId is null)
        {
            CustomRoleNameField = value.CustomRoleName.Field(nullable: true);
            CustomRoleSlugField = value.CustomRoleSlug.Field(nullable: true);
        }
        if (groupMetadata)
        {
            CreatedAtField = value.CreatedAt.Field();
            UpdatedAtField = value.UpdatedAt.Field();
            CreatedAt = CreatedAtField.IsPresent ? CreatedAtField.Value : null;
            UpdatedAt = UpdatedAtField.IsPresent ? UpdatedAtField.Value : null;
        }
        if (membershipId is not null)
        {
            CreatedAt = value.CreatedAt.Required;
            UpdatedAt = value.UpdatedAt.Required;
            CreatedAtField = value.CreatedAt.Field();
            UpdatedAtField = value.UpdatedAt.Field();
        }
    }

    /// <summary>Gets the returned assignment identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned role label, not effective permissions.</summary>
    [JsonIgnore] public string Role { get; }
    /// <summary>Gets custom-role identifier, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? CustomRoleId { get; }
    /// <summary>Gets custom-role name when projected, or null otherwise.</summary>
    [JsonIgnore] public string? CustomRoleName { get; }
    /// <summary>Gets custom-role slug when projected, or null otherwise.</summary>
    [JsonIgnore] public string? CustomRoleSlug { get; }
    /// <summary>Gets the returned temporary flag, or null when its endpoint permits omission.</summary>
    [JsonIgnore] public bool? IsTemporary { get; }
    /// <summary>Gets native validity mode, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Mode { get; }
    /// <summary>Gets native duration expression, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Range { get; }
    /// <summary>Gets access start timestamp, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? StartsAt { get; }
    /// <summary>Gets access end timestamp, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? EndsAt { get; }
    /// <summary>Gets creation timestamp when projected, or null otherwise.</summary>
    [JsonIgnore] public string? CreatedAt { get; }
    /// <summary>Gets update timestamp when projected, or null otherwise.</summary>
    [JsonIgnore] public string? UpdatedAt { get; }
    /// <summary>Gets custom-role identifier presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleIdField { get; }
    /// <summary>Gets custom-role name presence; some response projections leave it absent.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleNameField { get; }
    /// <summary>Gets custom-role slug presence; some response projections leave it absent.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleSlugField { get; }
    /// <summary>Gets validity-mode presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ModeField { get; }
    /// <summary>Gets duration presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> RangeField { get; }
    /// <summary>Gets access-start presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> StartsAtField { get; }
    /// <summary>Gets access-end presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> EndsAtField { get; }
    /// <summary>Gets creation-time presence without inventing missing timestamps.</summary>
    [JsonIgnore] public ProjectField<string> CreatedAtField { get; }
    /// <summary>Gets update-time presence without inventing missing timestamps.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAtField { get; }
    /// <summary>Returns a marker without assignment metadata.</summary>
    public override string ToString() => "[ProjectMembershipRole]";
}

/// <summary>Protected project user membership; no organization attestation is returned.</summary>
public sealed class ProjectMembershipSummary
{
    internal ProjectMembershipSummary(MembershipWireRow value, string projectId, string? username = null)
    {
        MembershipWireRow.Equal(value.ProjectId, projectId);
        Id = value.Id.Required;
        UserId = value.UserId.Required;
        CreatedAt = MembershipWireRow.Optional(value.CreatedAt);
        MembershipWireRow user = value.User.Required;
        MembershipWireRow.Equal(user.Id, UserId);
        if (username is not null) MembershipWireRow.Equal(user.Username, username);
        User = new ProjectMembershipUser(user);
        Roles = ProjectMembershipOperations.ReadRoles(value);
    }

    /// <summary>Gets the returned user-membership identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned user identifier matched to the nested user.</summary>
    [JsonIgnore] public string UserId { get; }
    /// <summary>Gets the returned creation timestamp, or null when omitted or explicitly null.</summary>
    [JsonIgnore] public string? CreatedAt { get; }
    /// <summary>Gets protected returned user metadata.</summary>
    [JsonIgnore] public ProjectMembershipUser User { get; }
    /// <summary>Gets bounded returned role assignments, not an effective role union.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectMembershipRole> Roles { get; }
    /// <summary>Returns a marker without user or role metadata.</summary>
    public override string ToString() => "[ProjectMembershipSummary]";
}

/// <summary>Project identity membership metadata, not credentials or delivery evidence.</summary>
public sealed class ProjectIdentityMembershipSummary
{
    internal ProjectIdentityMembershipSummary(MembershipWireRow value, string organizationId, string projectId,
        string? identityId = null)
    {
        Id = value.Id.Required;
        CreatedAt = value.CreatedAt.Required;
        UpdatedAt = value.UpdatedAt.Required;
        MembershipWireRow identity = value.Identity.Required;
        IdentityId = identityId is null ? value.IdentityId.Required : identity.Id.Required;
        if (identityId is not null) MembershipWireRow.Equal(identity.Id, identityId);
        string? owner = MembershipWireRow.Optional(identity.ProjectId);
        if (owner is not null && owner != projectId) throw new ManagementContractException(SecretStatus.Invalid);
        Identity = new IdentitySummary(identity, organizationId, owner, IdentityId);
        IdentityMetadata = new(identity, details: identityId is not null);
        if (identityId is not null)
        {
            LastLoginTime = value.LastLoginTime.Field(nullable: true);
            LastLoginAuthMethod = value.LastLoginAuthMethod.Field(nullable: true);
        }
        Roles = ProjectMembershipOperations.ReadRoles(value);
    }

    /// <summary>Gets the returned identity-membership identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned identity identifier matched to the nested identity.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the returned membership creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned membership update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets protected nested identity metadata.</summary>
    [JsonIgnore] public IdentitySummary Identity { get; }
    /// <summary>Gets endpoint-specific identity attributes and authentication-method metadata.</summary>
    [JsonIgnore] public MembershipIdentityMetadata IdentityMetadata { get; }
    /// <summary>Gets last-login time presence for detail responses; inventory leaves it absent.</summary>
    [JsonIgnore] public ProjectField<string> LastLoginTime { get; }
    /// <summary>Gets last-login method presence for detail responses; inventory leaves it absent.</summary>
    [JsonIgnore] public ProjectField<string> LastLoginAuthMethod { get; }
    /// <summary>Gets bounded returned role assignments, not effective permissions.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectMembershipRole> Roles { get; }
    /// <summary>Returns a marker without identity or assignment metadata.</summary>
    public override string ToString() => "[ProjectIdentityMembershipSummary]";
}

/// <summary>Constructs disposable project membership requests and independently selected approval targets.</summary>
public static class ProjectMembershipOperations
{
    /// <summary>Unpaginated native inventory, bounded to 1000 memberships without truncation.</summary>
    public static ManagementRequest<ManagementPage<ProjectMembershipSummary>> ListProjectMemberships(
        string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<ProjectMembershipSummary>>.Create<ListProjectMembershipsEvidence>("infisical.get.v1.projects.by.projectId.memberships",
            _ => ManagementWire.ListProjectMemberships(projectId), HttpMethod.Get,
            Path(projectId), new(organizationId, projectId), null,
            (wire, scope) => wire.Body.Page(value =>
            {
                _ = value.CreatedAt.Required;
                return new ProjectMembershipSummary(value, projectId);
            }), mutation: false);

    /// <summary>Builds explicit nonempty user-role replacement bound to the exact membership identifier.</summary>
    public static ManagementRequest<ManagementPage<ProjectMembershipRole>> UpdateProjectMembershipRoles(
        string organizationId, string projectId, string membershipId, IReadOnlyList<MembershipRole> roles)
    {
        MembershipRole[] copy = MembershipRole.Copy(roles);
        return ManagementRequest<ManagementPage<ProjectMembershipRole>>.Create<UpdateProjectMembershipEvidence>("infisical.patch.v1.projects.by.projectId.memberships.by.membershipId",
            body => ManagementWire.UpdateProjectMembership(projectId, membershipId, body!), HttpMethod.Patch,
            Path(projectId) + "/" + ManagementJson.Escape(membershipId),
            MembershipOperations.RoleChangeTarget(organizationId, projectId, membershipId, copy), writer =>
            {
                writer.WriteStartObject();
                MembershipRole.Write(writer, copy);
                writer.WriteEndObject();
            }, (wire, _) => wire.Body.Page(value => new ProjectMembershipRole(value, membershipId)),
            reader: new UpdateProjectMembershipEvidence.Reader(0, 100));
    }

    /// <summary>Native POST inspection: no mutation receipt or provisioning effect.</summary>
    public static ManagementRequest<ProjectMembershipSummary> InspectProjectMembershipByUsername(
        string organizationId, string projectId, string username)
    {
        ManagementJson.Text(username);
        return ManagementRequest<ProjectMembershipSummary>.Create<GetProjectMembershipByUsernameEvidence>("infisical.post.v1.projects.by.projectId.memberships.details",
            body => ManagementWire.GetProjectMembershipByUsername(projectId, body!), HttpMethod.Post,
            Path(projectId) + "/details", new(organizationId, projectId, username), writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("username", username);
                writer.WriteEndObject();
            }, (wire, _) => wire.Body.Single(value => new ProjectMembershipSummary(value, projectId, username)), mutation: false);
    }

    /// <summary>No total count is returned. A full page conservatively requires another explicit read.</summary>
    public static ManagementRequest<ManagementPage<AccessCandidate>> ListAvailableProjectIdentities(
        string organizationId, string projectId, int offset = 0, int limit = 20, string? identityName = null) =>
        ManagementRequest<ManagementPage<AccessCandidate>>.Create<ListAvailableProjectIdentitiesEvidence>("infisical.get.v1.projects.by.projectId.memberships.available.identities",
            _ => ManagementWire.ListAvailableProjectIdentities(projectId, offset.ToString(System.Globalization.CultureInfo.InvariantCulture), limit.ToString(System.Globalization.CultureInfo.InvariantCulture), identityName), HttpMethod.Get,
            Path(projectId) + "/available-identities?" + Query(offset, limit, identityName),
            AvailableProjectIdentityListTarget(organizationId, projectId, offset, limit, identityName), null,
            (wire, _) => wire.Body.Page(value => new AccessCandidate(value.Id.Required, value.Name.Required), offset, limit), mutation: false, reader: new ListAvailableProjectIdentitiesEvidence.Reader(offset, limit));

    /// <summary>Builds count-validated identity-membership inventory with exact paging and optional name/role filters.</summary>
    public static ManagementRequest<ManagementPage<ProjectIdentityMembershipSummary>> ListProjectIdentityMemberships(
        string organizationId, string projectId, int offset = 0, int limit = 20,
        string? identityName = null, string? roles = null)
    {
        string query = Query(offset, limit, identityName);
        if (roles is not null) query += "&roles=" + InventorySelectorWire.Escape(roles);
        return ManagementRequest<ManagementPage<ProjectIdentityMembershipSummary>>.Create<ListProjectIdentityMembershipsEvidence>("infisical.get.v1.projects.by.projectId.memberships.identities",
            _ => ManagementWire.ListProjectIdentityMemberships(projectId, offset.ToString(System.Globalization.CultureInfo.InvariantCulture), limit.ToString(System.Globalization.CultureInfo.InvariantCulture), identityName, roles), HttpMethod.Get,
            Path(projectId) + "/identities?" + query,
            InventorySelectorWire.Intent(organizationId, projectId, query), null,
            (wire, _) => wire.Body.Page(value => new ProjectIdentityMembershipSummary(value, organizationId, projectId), offset, limit), mutation: false, reader: new ListProjectIdentityMembershipsEvidence.Reader(offset, limit));
    }

    /// <summary>Builds independent inventory approval for exact paging and optional identity-name selection.</summary>
    public static ManagementTarget AvailableProjectIdentityListTarget(string organizationId, string projectId,
        int offset = 0, int limit = 20, string? identityName = null) =>
        InventorySelectorWire.Intent(organizationId, projectId, Query(offset, limit, identityName));

    /// <summary>Builds independent approval for identity-membership paging and optional name/role selectors.</summary>
    public static ManagementTarget ProjectIdentityMembershipListTarget(string organizationId, string projectId,
        int offset = 0, int limit = 20, string? identityName = null, string? roles = null)
    {
        string query = Query(offset, limit, identityName);
        if (roles is not null) query += "&roles=" + InventorySelectorWire.Escape(roles);
        return InventorySelectorWire.Intent(organizationId, projectId, query);
    }

    internal static IReadOnlyList<ProjectMembershipRole> ReadRoles(MembershipWireRow row) => ReadRoleArray(row.Roles.Required);

    internal static IReadOnlyList<ProjectMembershipRole> ReadRoleArray(MembershipWireRow[] roles, bool groupMetadata = false)
    {
        if (roles.Length > 100) throw new ManagementContractException(SecretStatus.Unknown);
        return Array.AsReadOnly(Array.ConvertAll(roles, role => new ProjectMembershipRole(role, groupMetadata: groupMetadata)));
    }

    private static string Query(int offset, int limit, string? identityName)
    {
        string query = ManagementJson.Paging(offset, limit);
        if (identityName is not null) query += "&identityName=" + InventorySelectorWire.Escape(identityName);
        return query;
    }

    private static string Path(string projectId) => ProjectOperations.ProjectPath(projectId) + "/memberships";
}
