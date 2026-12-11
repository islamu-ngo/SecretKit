using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Protected project-membership user fields, without inferred verification defaults.</summary>
public sealed class ProjectMembershipUser
{
    internal ProjectMembershipUser(MembershipWireRow value)
    {
        Id = value.Id.Required;
        Username = value.Username.Required;
        Email = value.Email.Field(nullable: true);
        FirstName = value.FirstName.Field(nullable: true);
        LastName = value.LastName.Field(nullable: true);
        PublicKey = value.PublicKey.Field(nullable: true);
        IsEmailVerified = value.IsEmailVerified.Field(nullable: true);
        AuthMethods = MembershipWireRow.Collection(value.AuthMethods, nullable: true);
    }
    /// <summary>Gets the returned user identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned native username.</summary>
    [JsonIgnore] public string Username { get; }
    /// <summary>Gets email presence, preserving absent and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Email { get; }
    /// <summary>Gets given-name presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> FirstName { get; }
    /// <summary>Gets family-name presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastName { get; }
    /// <summary>Gets public-key presence without inferring a key when omitted.</summary>
    [JsonIgnore] public ProjectField<string> PublicKey { get; }
    /// <summary>Gets verification-flag presence; absent or null is not false.</summary>
    [JsonIgnore] public ProjectField<bool> IsEmailVerified { get; }
    /// <summary>Gets returned authentication-method presence; metadata is not login evidence.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> AuthMethods { get; }
    /// <summary>Returns a marker without user metadata.</summary>
    public override string ToString() => "[ProjectMembershipUser]";
}

/// <summary>Group details returned inside a membership, not the organization group endpoint schema.</summary>
public sealed class MembershipGroupDetails
{
    internal MembershipGroupDetails(MembershipWireRow value)
    {
        Id = value.Id.Required;
        Name = value.Name.Field();
        Slug = value.Slug.Field();
        if (!Name.IsPresent || !Slug.IsPresent)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        OrganizationId = value.OrgId.Field();
    }
    /// <summary>Gets the nested group identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the required returned group name with presence information.</summary>
    [JsonIgnore] public ProjectField<string> Name { get; }
    /// <summary>Gets the required native group slug with presence information.</summary>
    [JsonIgnore] public ProjectField<string> Slug { get; }
    /// <summary>Gets the group owner organization when returned.</summary>
    [JsonIgnore] public ProjectField<string> OrganizationId { get; }
    /// <summary>Returns a marker without group details.</summary>
    public override string ToString() => "[MembershipGroupDetails]";
}

/// <summary>Copied identity attributes returned by the project identity membership detail endpoint.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "The native membership metadata entry is an identity attribute, not a CLR custom attribute.")]
public sealed class MembershipIdentityAttribute
{
    internal MembershipIdentityAttribute(MembershipWireRow value)
    {
        Id = value.Id.Required;
        Key = value.Key.Required;
        Value = value.Value.Required;
    }
    /// <summary>Gets the returned attribute-entry identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the protected attribute key.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>Gets the protected attribute value.</summary>
    [JsonIgnore] public string Value { get; }
    /// <summary>Returns a marker without attribute contents.</summary>
    public override string ToString() => "[MembershipIdentityAttribute]";
}

/// <summary>Endpoint-specific identity metadata. Detail responses do not attest lockout methods.</summary>
public sealed class MembershipIdentityMetadata
{
    internal MembershipIdentityMetadata(MembershipWireRow value, bool details)
    {
        OrganizationId = value.OrgId.Required;
        ProjectId = value.ProjectId.Field(nullable: true);
        AuthMethods = MembershipWireRow.Collection(value.AuthMethods);
        if (details)
            Attributes = value.Metadata.Present ? ProjectField<IReadOnlyList<MembershipIdentityAttribute>>.Present(Array.AsReadOnly(Array.ConvertAll(value.Metadata.Required, item => new MembershipIdentityAttribute(item)))) : default;
        else
            ActiveLockoutAuthMethods = MembershipWireRow.Collection(value.ActiveLockoutAuthMethods);
        if (!AuthMethods.IsPresent || !details && !ActiveLockoutAuthMethods.IsPresent)
            throw new ManagementContractException(Core.SecretErrorCode.Unknown);
    }
    /// <summary>Gets the returned identity organization coordinate.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets project-field presence, including explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ProjectId { get; }
    /// <summary>Gets returned authentication methods; does not attest authentication capability.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> AuthMethods { get; }
    /// <summary>Gets returned lockout methods for list responses; detail responses leave this absent.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> ActiveLockoutAuthMethods { get; }
    /// <summary>Gets returned detail attributes; list responses leave this absent.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<MembershipIdentityAttribute>> Attributes { get; }
    /// <summary>Returns a marker without identity or authentication metadata.</summary>
    public override string ToString() => "[MembershipIdentityMetadata]";
}
