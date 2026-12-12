using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Returned presence, including explicit null; no inferred defaults or implicit value export.</summary>
public readonly struct IdentityField<T> where T : notnull
{
    private readonly T? _value;
    private IdentityField(T? value, bool isNull)
    {
        _value = value;
        IsPresent = true;
        IsNull = isNull;
    }
    /// <summary>Gets whether the response included this field; false differs from explicit null.</summary>
    public bool IsPresent { get; }
    /// <summary>Gets whether a present field was explicitly null.</summary>
    public bool IsNull { get; }
    /// <summary>Gets the returned value; throws when absent or explicitly null.</summary>
    [JsonIgnore]
    public T Value => IsPresent && !IsNull
        ? _value! : throw new InvalidOperationException("The identity field has no value.");
    internal static IdentityField<T> Present(T value) => new(value, isNull: false);
    internal static IdentityField<T> Null() => new(default, isNull: true);
    /// <summary>Returns a marker without exporting the field value.</summary>
    public override string ToString() => "[IdentityField]";
}

/// <summary>Returned metadata entry, independently copied from the response, not request metadata.</summary>
public sealed class IdentityMetadataEntry
{
    internal IdentityMetadataEntry(string id, string key, string value, bool nonempty = false)
    {
        Id = IdentityMetadataWire.Checked(id);
        Key = IdentityMetadataWire.Checked(key);
        Value = IdentityMetadataWire.Checked(value);
        if (nonempty && (Id.Length == 0 || Key.Length == 0 || Value.Length == 0))
            throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    internal IdentityMetadataEntry(JsonElement value, bool nonempty)
    {
        Id = IdentityMetadataWire.RequiredString(value, "id", nonempty);
        Key = IdentityMetadataWire.RequiredString(value, "key", nonempty);
        Value = IdentityMetadataWire.RequiredString(value, "value", nonempty);
    }
    /// <summary>Gets the returned metadata-entry identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned metadata key.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>Gets the returned metadata value; do not include it in logs.</summary>
    [JsonIgnore] public string Value { get; }
    /// <summary>Returns a marker without metadata contents.</summary>
    public override string ToString() => "[IdentityMetadataEntry]";
}

/// <summary>Describes a returned permissions node whose payload is not projected.</summary>
public enum PermissionMetadataPresence
{
    /// <summary>The response omitted the permissions node.</summary>
    Absent,
    /// <summary>The response explicitly returned null for the permissions node.</summary>
    Null,
    /// <summary>The response included a non-null permissions node.</summary>
    Present
}

/// <summary>Known custom-role metadata. The unspecified permissions node is deliberately unexported.</summary>
public sealed class IdentityCustomRoleMetadata
{
    internal IdentityCustomRoleMetadata(ListMachineIdentitiesResultIdentitiesItemCustomRole row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        Slug = IdentityMetadataWire.Checked(row.Slug);
        Description = IdentityMetadataWire.TextField(row.Description);
        PermissionsPresence = row.Permissions.HasValue ? PermissionMetadataPresence.Present :
            row.Permissions.IsNull ? PermissionMetadataPresence.Null : PermissionMetadataPresence.Absent;
    }
    internal IdentityCustomRoleMetadata(JsonElement value)
    {
        Id = IdentityMetadataWire.RequiredString(value, "id");
        Name = IdentityMetadataWire.RequiredString(value, "name");
        Slug = IdentityMetadataWire.RequiredString(value, "slug");
        Description = IdentityMetadataWire.StringField(value, "description", nullable: true);
        PermissionsPresence = !value.TryGetProperty("permissions", out var permissions) ? PermissionMetadataPresence.Absent :
            permissions.ValueKind == JsonValueKind.Null ? PermissionMetadataPresence.Null : PermissionMetadataPresence.Present;
    }
    /// <summary>Gets the custom-role identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned role display name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native custom-role slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets description presence, preserving omitted and explicitly null descriptions.</summary>
    [JsonIgnore] public IdentityField<string> Description { get; }
    /// <summary>Gets permissions-node presence without exposing payload or attesting effective access.</summary>
    public PermissionMetadataPresence PermissionsPresence { get; }
    /// <summary>Returns a marker without role metadata.</summary>
    public override string ToString() => "[IdentityCustomRoleMetadata]";
}

/// <summary>Outer membership metadata kept separate from the nested identity.</summary>
public sealed class IdentityMembershipMetadata
{
    internal IdentityMembershipMetadata(string id, string identity, string created, string updated, string role,
        WireOptional<string> roleId, WireOptional<string> method, WireOptional<string> login,
        WireOptional<ListMachineIdentitiesResultIdentitiesItemCustomRole> custom)
    {
        Id = IdentityMetadataWire.Checked(id);
        IdentityId = identity;
        CreatedAt = IdentityMetadataWire.TextField(created);
        UpdatedAt = IdentityMetadataWire.TextField(updated);
        Role = IdentityMetadataWire.TextField(role);
        RoleId = IdentityMetadataWire.TextField(roleId);
        LastLoginAuthMethod = IdentityMetadataWire.TextField(method);
        LastLoginTime = IdentityMetadataWire.TextField(login);
        CustomRole = custom.HasValue ? IdentityField<IdentityCustomRoleMetadata>.Present(new(custom.Value)) : default;
    }
    internal IdentityMembershipMetadata(JsonElement value, string identityId)
    {
        Id = IdentityMetadataWire.RequiredString(value, "id");
        if (value.TryGetProperty("identityId", out _))
            ManagementJson.RequireEqual(value, field: "identityId", expected: identityId);
        IdentityId = identityId;
        CreatedAt = IdentityField<string>.Present(IdentityMetadataWire.RequiredString(value, "createdAt"));
        UpdatedAt = IdentityField<string>.Present(IdentityMetadataWire.RequiredString(value, "updatedAt"));
        Role = IdentityField<string>.Present(IdentityMetadataWire.RequiredString(value, "role"));
        RoleId = IdentityMetadataWire.StringField(value, "roleId", nullable: true);
        LastLoginAuthMethod = IdentityMetadataWire.StringField(value, "lastLoginAuthMethod", nullable: true);
        LastLoginTime = IdentityMetadataWire.StringField(value, "lastLoginTime", nullable: true);
        CustomRole = IdentityMetadataWire.Field(value, "customRole", child => new IdentityCustomRoleMetadata(child));
    }
    /// <summary>Gets the outer membership identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the identity coordinate bound to this membership.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the returned membership creation timestamp with presence information.</summary>
    [JsonIgnore] public IdentityField<string> CreatedAt { get; }
    /// <summary>Gets the returned membership update timestamp with presence information.</summary>
    [JsonIgnore] public IdentityField<string> UpdatedAt { get; }
    /// <summary>Gets the returned membership role label, not an effective-access decision.</summary>
    [JsonIgnore] public IdentityField<string> Role { get; }
    /// <summary>Gets role-identifier presence, including explicit null.</summary>
    [JsonIgnore] public IdentityField<string> RoleId { get; }
    /// <summary>Gets last-login method presence; omission is not evidence of no login.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginAuthMethod { get; }
    /// <summary>Gets last-login time presence, including explicit null.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginTime { get; }
    /// <summary>Gets custom-role metadata when returned; absence is retained.</summary>
    [JsonIgnore] public IdentityField<IdentityCustomRoleMetadata> CustomRole { get; }
    /// <summary>Returns a marker without membership or identity coordinates.</summary>
    public override string ToString() => "[IdentityMembershipMetadata]";
}
