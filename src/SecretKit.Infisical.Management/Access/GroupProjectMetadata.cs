using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Explicit native group-project assignment selection.</summary>
public enum GroupProjectSelection { /** <summary>Selects projects assigned to the group.</summary> */ Assigned, /** <summary>Selects projects not assigned to the group.</summary> */ Unassigned, /** <summary>Omits assignment filtering and selects the organization-wide inventory view.</summary> */ OrganizationAll }

/// <summary>Project inventory returned for a group; not effective permission or delivery evidence.</summary>
public sealed class GroupProjectMetadata
{
    internal GroupProjectMetadata(ListGroupProjectsResultProjectsItem row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        Type = CloudAuthJson.Text(row.Type);
        Description = GroupText.Optional(row.Description);
        JoinedAt = row.JoinedGroupAt;
    }

    /// <summary>Gets the returned project identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native project slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the returned native product type.</summary>
    [JsonIgnore] public string Type { get; }
    /// <summary>Gets returned project description, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Description { get; }
    /// <summary>Gets reported group join time, or null when explicitly absent.</summary>
    [JsonIgnore] public string? JoinedAt { get; }
    /// <summary>Returns a marker without project inventory details.</summary>
    public override string ToString() => "[GroupProjectMetadata]";
}
