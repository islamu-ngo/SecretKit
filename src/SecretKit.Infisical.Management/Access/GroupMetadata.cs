using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

internal static class GroupText
{
    internal static string? Optional(WireOptional<string> value) => value.HasValue ? CloudAuthJson.Text(value.Value) : null;
    internal static void Compare(string? actual, string? expected)
    {
        if (expected is null) return;
        if (actual is null) throw new ManagementContractException(SecretStatus.Unknown);
        if (actual != expected) throw new ManagementContractException(SecretStatus.Invalid);
    }
}

/// <summary>Returned organization-group metadata without effective-permission evaluation.</summary>
public sealed class GroupMetadata
{
    internal GroupMetadata(string id, string org, string name, string slug, string created, string updated,
        WireOptional<string> role = default, WireOptional<string> roleId = default, ProjectField<string> custom = default)
    {
        Id = id;
        OrganizationId = org;
        Name = CloudAuthJson.Text(name);
        Slug = CloudAuthJson.Text(slug);
        Role = GroupText.Optional(role);
        RoleId = GroupText.Optional(roleId);
        CustomRoleSlug = custom;
        CreatedAt = created;
        UpdatedAt = updated;
    }

    /// <summary>Gets the returned group identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned organization coordinate matched to selection.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets the returned group name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native group slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets returned role label, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Role { get; }
    /// <summary>Gets returned role identifier, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? RoleId { get; }
    /// <summary>Gets custom-role slug presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleSlug { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Returns a marker without group metadata.</summary>
    public override string ToString() => "[GroupMetadata]";
}
