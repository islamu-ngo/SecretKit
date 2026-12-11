using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native organization membership metadata, not effective-permission evidence.</summary>
public sealed class OrganizationMembershipSummary
{
    internal OrganizationMembershipSummary(MembershipWireRow value, string organizationId, string? membershipId = null)
    {
        MembershipWireRow.Equal(value.OrgId, organizationId);
        if (membershipId is not null) MembershipWireRow.Equal(value.Id, membershipId);
        Id = value.Id.Required;
        OrganizationId = organizationId;
        Role = value.Role.Required;
        UserId = MembershipWireRow.Optional(value.UserId);
        RoleId = MembershipWireRow.Optional(value.RoleId);
        Status = MembershipWireRow.Optional(value.Status);
        InviteEmail = MembershipWireRow.Optional(value.InviteEmail);
        IsActive = value.IsActive.Present ? value.IsActive.Required : null;
        LastInvitedAt = value.LastInvitedAt.Field(nullable: true);
        LastLoginAuthMethod = value.LastLoginAuthMethod.Field(nullable: true);
        LastLoginTime = value.LastLoginTime.Field(nullable: true);
        ProjectFavorites = MembershipWireRow.Collection(value.ProjectFavorites, nullable: true);
        if (membershipId is not null)
        {
            CreatedAt = value.CreatedAt.Required;
            UpdatedAt = value.UpdatedAt.Required;
        }
        else
        {
            MembershipWireRow user = value.User.Required;
            string id = user.Id.Required;
            if (UserId is not null && UserId != id) throw new ManagementContractException(SecretErrorCode.Invalid);
            User = new OrganizationMembershipUser(user);
        }
    }

    /// <summary>Gets the returned membership identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the organization coordinate verified against the selection.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets the returned role label, not an effective-permission decision.</summary>
    [JsonIgnore] public string Role { get; }
    /// <summary>Gets the user coordinate, or null when not supplied.</summary>
    [JsonIgnore] public string? UserId { get; }
    /// <summary>Gets the role coordinate, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? RoleId { get; }
    /// <summary>Gets the native membership status, or null when not supplied.</summary>
    [JsonIgnore] public string? Status { get; }
    /// <summary>Gets the invitation email, or null when not supplied.</summary>
    [JsonIgnore] public string? InviteEmail { get; }
    /// <summary>Gets the returned active flag, or null when omitted.</summary>
    [JsonIgnore] public bool? IsActive { get; }
    /// <summary>Gets the mutation response creation timestamp, or null for inventory projections.</summary>
    [JsonIgnore] public string? CreatedAt { get; }
    /// <summary>Gets the mutation response update timestamp, or null for inventory projections.</summary>
    [JsonIgnore] public string? UpdatedAt { get; }
    /// <summary>Gets last-invitation timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastInvitedAt { get; }
    /// <summary>Gets last-login method presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastLoginAuthMethod { get; }
    /// <summary>Gets last-login timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastLoginTime { get; }
    /// <summary>Gets favorite-project presence; an empty list differs from absence or null.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> ProjectFavorites { get; }
    /// <summary>Gets the inventory user projection, or null for mutation responses.</summary>
    [JsonIgnore] public OrganizationMembershipUser? User { get; }
    /// <summary>Returns a marker without membership, email or user details.</summary>
    public override string ToString() => "[OrganizationMembershipSummary]";

}

/// <summary>Protected user projection returned by organization membership inventory.</summary>
public sealed class OrganizationMembershipUser
{
    internal OrganizationMembershipUser(MembershipWireRow value)
    {
        Id = value.Id.Required;
        Username = value.Username.Required;
        Email = MembershipWireRow.Optional(value.Email);
        FirstName = MembershipWireRow.Optional(value.FirstName);
        LastName = MembershipWireRow.Optional(value.LastName);
        AuthMethods = MembershipWireRow.Collection(value.AuthMethods, nullable: true);
        IsEmailVerified = value.IsEmailVerified.Field(nullable: true);
        PublicKey = value.PublicKey.Field(nullable: true);
    }

    /// <summary>Gets the returned user identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned username.</summary>
    [JsonIgnore] public string Username { get; }
    /// <summary>Gets the returned email, or null when omitted or explicitly null.</summary>
    [JsonIgnore] public string? Email { get; }
    /// <summary>Gets the returned given name, or null when not supplied.</summary>
    [JsonIgnore] public string? FirstName { get; }
    /// <summary>Gets the returned family name, or null when not supplied.</summary>
    [JsonIgnore] public string? LastName { get; }
    /// <summary>Gets authentication-method presence without proving login capability.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> AuthMethods { get; }
    /// <summary>Gets email-verification presence; absent or null is not a false value.</summary>
    [JsonIgnore] public ProjectField<bool> IsEmailVerified { get; }
    /// <summary>Gets public-key presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> PublicKey { get; }
    /// <summary>Returns a marker without protected user metadata.</summary>
    public override string ToString() => "[OrganizationMembershipUser]";
}

/// <summary>Constructs disposable organization membership requests under separately selected authority.</summary>
public static class OrganizationMembershipOperations
{
    /// <summary>The native endpoint is unpaginated; oversized collections fail closed, never truncate.</summary>
    public static ManagementRequest<ManagementPage<OrganizationMembershipSummary>> ListOrganizationMemberships(
        string organizationId) =>
        ManagementRequest<ManagementPage<OrganizationMembershipSummary>>.Create<ListOrgMembershipsEvidence>(ManagementDescriptors.OrganizationMembershipOperations.ListOrganizationMemberships,
            _ => ManagementWire.ListOrgMemberships(organizationId),
            MembershipPath(organizationId), new(organizationId), null,
            (wire, _) => wire.Body.Page(value => new OrganizationMembershipSummary(value, organizationId)));

    /// <summary>Builds a membership change; null omits each field and empty metadata is explicit.</summary>
    public static ManagementRequest<OrganizationMembershipSummary> UpdateOrganizationMembership(
        string organizationId, string membershipId, string? role = null, bool? isActive = null,
        IReadOnlyList<IdentityAttribute>? metadata = null)
    {
        ManagementJson.Text(membershipId);
        if (role is null && isActive is null && metadata is null)
            throw new ArgumentException("An organization membership change is required.");
        if (role is not null) ManagementJson.Text(role, 255);
        IdentityAttribute[]? copy = metadata?.Take(101).ToArray();
        if (copy is not null && (copy.Length > 100 || copy.Any(item => item is null)))
            throw new ArgumentException("Invalid membership metadata budget.");
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            if (role is not null) writer.WriteString("role", role);
            if (isActive is { } active) writer.WriteBoolean("isActive", active);
            if (copy is not null)
            {
                writer.WriteStartArray("metadata");
                foreach (IdentityAttribute item in copy)
                {
                    writer.WriteStartObject();
                    writer.WriteString("key", item.Key);
                    writer.WriteString("value", item.Value);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
            }
            writer.WriteEndObject();
        }
        return ManagementRequest<OrganizationMembershipSummary>.Create<UpdateOrgMembershipEvidence>(ManagementDescriptors.OrganizationMembershipOperations.UpdateOrganizationMembership,
            body => ManagementWire.UpdateOrgMembership(organizationId, membershipId, body!), MembershipPath(organizationId, membershipId),
            ProjectWire.Intent(organizationId, null, membershipId, Write), Write,
            (wire, _) => wire.Body.Single(value => new OrganizationMembershipSummary(value, organizationId, membershipId)));
    }

    /// <summary>Builds independently selected approval intent for the complete membership update body.</summary>
    public static ManagementTarget OrganizationMembershipUpdateTarget(string organizationId, string membershipId,
        string? role = null, bool? isActive = null, IReadOnlyList<IdentityAttribute>? metadata = null)
    {
        using var request = UpdateOrganizationMembership(organizationId, membershipId, role, isActive, metadata);
        return request.Target;
    }

    /// <summary>Builds deletion of one exact membership; retain the caller receipt during uncertain execution.</summary>
    public static ManagementRequest<OrganizationMembershipSummary> DeleteOrganizationMembership(
        string organizationId, string membershipId)
    {
        ManagementJson.Text(membershipId);
        return ManagementRequest<OrganizationMembershipSummary>.Create<DeleteOrgMembershipEvidence>(ManagementDescriptors.OrganizationMembershipOperations.DeleteOrganizationMembership,
            _ => ManagementWire.DeleteOrgMembership(organizationId, membershipId), MembershipPath(organizationId, membershipId),
            new(organizationId, resourceId: membershipId), null,
            (wire, _) => wire.Body.Single(value => new OrganizationMembershipSummary(value, organizationId, membershipId)));
    }

    private static string MembershipPath(string organizationId, string? membershipId = null) =>
        "/api/v2/organizations/" + ManagementJson.Escape(organizationId) + "/memberships" +
        (membershipId is null ? "" : "/" + ManagementJson.Escape(membershipId));
}
