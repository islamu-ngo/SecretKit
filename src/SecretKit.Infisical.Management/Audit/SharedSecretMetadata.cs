using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Sharing metadata projection. Recipient policy is not inferred from this result.</summary>
public sealed class SharedSecretMetadata
{
    // Used only by the legacy post-projection cleanup witnesses pending transport retirement.
    internal SharedSecretMetadata(JsonElement value, string organizationId, string? id = null, bool inspection = false)
    {
        string? returnedOrganization = ManagementJson.Optional(value, "orgId");
        if (returnedOrganization is not null && returnedOrganization != organizationId)
            throw new ManagementContractException(SecretErrorCode.Invalid);
        if (id is not null) ManagementJson.RequireEqual(value, "id", id);
        Id = ManagementJson.Required(value, "id");
        Name = ManagementJson.Optional(value, "name");
        ExpiresAt = ManagementJson.Required(value, "expiresAt");
        AccessType = ManagementJson.Optional(value, "accessType");
        OrganizationId = ProjectWire.StringField(value, "orgId", nullable: true);
        AllowExternalEmails = ProjectWire.BooleanField(value, "allowExternalEmails", nullable: true);
        CreatedAt = ProjectWire.StringField(value, "createdAt");
        UpdatedAt = ProjectWire.StringField(value, "updatedAt");
        if (!CreatedAt.IsPresent || !UpdatedAt.IsPresent)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        ExpiresAfterViews = ProjectWire.NumberField(value, "expiresAfterViews", nullable: true);
        IdentityId = ProjectWire.StringField(value, "identityId", nullable: true);
        LastViewedAt = ProjectWire.StringField(value, "lastViewedAt", nullable: true);
        Type = ProjectWire.StringField(value, "type");
        UserId = ProjectWire.StringField(value, "userId", nullable: true);
        IsAuthorizedUser = ProjectWire.BooleanField(value, "isAuthorizedUser");
        IsPasswordProtected = ProjectWire.BooleanField(value, "isPasswordProtected");
        if (inspection && (!IsAuthorizedUser.IsPresent || !IsPasswordProtected.IsPresent))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        OrganizationName = ProjectWire.StringField(value, "orgName");
    }

    internal SharedSecretMetadata(ShareWireRow value, string organizationId, string? id = null, bool inspection = false)
    {
        string? returnedOrganization = MembershipWireRow.Optional(value.OrgId);
        if (returnedOrganization is not null && returnedOrganization != organizationId)
            throw new ManagementContractException(SecretErrorCode.Invalid);
        if (id is not null) MembershipWireRow.Equal(value.Id, id);
        Id = value.Id.Required;
        Name = MembershipWireRow.Optional(value.Name);
        ExpiresAt = value.ExpiresAt.Required;
        AccessType = MembershipWireRow.Optional(value.AccessType);
        OrganizationId = value.OrgId.Field(nullable: true);
        AllowExternalEmails = value.AllowExternalEmails.Field(nullable: true);
        CreatedAt = value.CreatedAt.Field();
        UpdatedAt = value.UpdatedAt.Field();
        if (!CreatedAt.IsPresent || !UpdatedAt.IsPresent)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        ExpiresAfterViews = value.ExpiresAfterViews.Field(nullable: true);
        IdentityId = value.IdentityId.Field(nullable: true);
        LastViewedAt = value.LastViewedAt.Field(nullable: true);
        Type = value.Type.Field();
        UserId = value.UserId.Field(nullable: true);
        IsAuthorizedUser = value.IsAuthorizedUser.Field();
        IsPasswordProtected = value.IsPasswordProtected.Field();
        if (inspection && (!IsAuthorizedUser.IsPresent || !IsPasswordProtected.IsPresent))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        OrganizationName = value.OrgName.Field();
    }
    /// <summary>Gets the returned share identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned share name, or null when not supplied.</summary>
    [JsonIgnore] public string? Name { get; }
    /// <summary>Gets the native returned expiration timestamp.</summary>
    [JsonIgnore] public string ExpiresAt { get; }
    /// <summary>Gets the returned audience label, or null when not supplied.</summary>
    [JsonIgnore] public string? AccessType { get; }
    /// <summary>Gets organization presence, retaining explicit null and omission.</summary>
    [JsonIgnore] public ProjectField<string> OrganizationId { get; }
    /// <summary>Gets external-email policy-field presence, not full recipient policy.</summary>
    [JsonIgnore] public ProjectField<bool> AllowExternalEmails { get; }
    /// <summary>Gets required returned creation time with presence information.</summary>
    [JsonIgnore] public ProjectField<string> CreatedAt { get; }
    /// <summary>Gets required returned update time with presence information.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAt { get; }
    /// <summary>Gets view-expiration count presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<double> ExpiresAfterViews { get; }
    /// <summary>Gets creating-identity presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> IdentityId { get; }
    /// <summary>Gets last-view timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastViewedAt { get; }
    /// <summary>Gets returned native share-type presence.</summary>
    [JsonIgnore] public ProjectField<string> Type { get; }
    /// <summary>Gets creating-user presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> UserId { get; }
    /// <summary>Gets reported authorization-flag presence; not independently verified recipient policy.</summary>
    [JsonIgnore] public ProjectField<bool> IsAuthorizedUser { get; }
    /// <summary>Gets password-protection flag presence; not a password export.</summary>
    [JsonIgnore] public ProjectField<bool> IsPasswordProtected { get; }
    /// <summary>Gets organization-name presence without inferring an omitted name.</summary>
    [JsonIgnore] public ProjectField<string> OrganizationName { get; }
    /// <summary>Returns a marker without share metadata.</summary>
    public override string ToString() => "[SharedSecretMetadata]";
}
