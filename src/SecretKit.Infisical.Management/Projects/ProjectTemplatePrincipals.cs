using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Template user assignment with explicit copied role slugs.</summary>
public sealed class ProjectTemplateUser
{
    /// <summary>Captures a username and copies a nonempty bounded role selection.</summary>
    public ProjectTemplateUser(string username, IReadOnlyList<string> roles)
    {
        ProjectTemplateWire.Text(username);
        Username = username;
        Roles = Array.AsReadOnly(ProjectTemplateWire.RoleNames(roles));
    }
    internal ProjectTemplateUser(ListProjectTemplatesResultProjectTemplatesItemUsersItem row)
    {
        Username = ProjectTemplateWire.Returned(row.Username, nonempty: true);
        Roles = ProjectTemplateWire.Rows(row.Roles, static v => ProjectTemplateWire.Returned(v));
    }
    /// <summary>Gets the selected or returned username.</summary>
    [JsonIgnore] public string Username { get; }
    /// <summary>Gets copied native role slugs, not an effective role set.</summary>
    [JsonIgnore] public IReadOnlyList<string> Roles { get; }
    internal void Write(Utf8JsonWriter writer) => ProjectTemplateWire.Principal(writer, "username", Username, Roles);
    /// <summary>Returns a marker without user assignments.</summary>
    public override string ToString() => "[ProjectTemplateUser]";
}

/// <summary>Template group assignment selected by native group slug.</summary>
public sealed class ProjectTemplateGroup
{
    /// <summary>Captures a group slug and copies a nonempty bounded role selection.</summary>
    public ProjectTemplateGroup(string groupSlug, IReadOnlyList<string> roles)
    {
        ProjectTemplateWire.Text(groupSlug);
        GroupSlug = groupSlug;
        Roles = Array.AsReadOnly(ProjectTemplateWire.RoleNames(roles));
    }
    internal ProjectTemplateGroup(ListProjectTemplatesResultProjectTemplatesItemGroupsItem row)
    {
        GroupSlug = ProjectTemplateWire.Returned(row.GroupSlug);
        Roles = ProjectTemplateWire.Rows(row.Roles, static v => ProjectTemplateWire.Returned(v));
    }
    /// <summary>Gets the selected or returned group slug.</summary>
    [JsonIgnore] public string GroupSlug { get; }
    /// <summary>Gets copied native role slugs without evaluating permissions.</summary>
    [JsonIgnore] public IReadOnlyList<string> Roles { get; }
    internal void Write(Utf8JsonWriter writer) => ProjectTemplateWire.Principal(writer, "groupSlug", GroupSlug, Roles);
    /// <summary>Returns a marker without group assignments.</summary>
    public override string ToString() => "[ProjectTemplateGroup]";
}

/// <summary>Template existing-machine-identity assignment with explicit role selection.</summary>
public sealed class ProjectTemplateIdentity
{
    /// <summary>Captures an identity UUID and copies nonempty role slugs; does not infer an identity name.</summary>
    public ProjectTemplateIdentity(string identityId, IReadOnlyList<string> roles)
    {
        if (!Guid.TryParseExact(identityId, "D", out _))
            throw new ArgumentException("Invalid project template identity identifier.");
        IdentityId = identityId;
        Roles = Array.AsReadOnly(ProjectTemplateWire.RoleNames(roles));
    }
    internal ProjectTemplateIdentity(ListProjectTemplatesResultProjectTemplatesItemIdentitiesItem row)
    {
        IdentityId = ProjectTemplateWire.Returned(row.IdentityId);
        IdentityName = ProjectTemplateWire.Returned(row.IdentityName);
        Roles = ProjectTemplateWire.Rows(row.Roles, static v => ProjectTemplateWire.Returned(v));
    }
    /// <summary>Gets the selected or returned identity UUID.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Returned metadata only; never inferred from an input ID.</summary>
    [JsonIgnore] public string? IdentityName { get; }
    /// <summary>Gets copied native role slugs, not runtime authorization evidence.</summary>
    [JsonIgnore] public IReadOnlyList<string> Roles { get; }
    internal void Write(Utf8JsonWriter writer) => ProjectTemplateWire.Principal(writer, "identityId", IdentityId, Roles);
    /// <summary>Returns a marker without identity assignments.</summary>
    public override string ToString() => "[ProjectTemplateIdentity]";
}

/// <summary>Template-managed identity definition, not an already provisioned runtime identity.</summary>
public sealed class ProjectTemplateManagedIdentity
{
    /// <summary>Captures a managed-identity name and copies a nonempty bounded role selection.</summary>
    public ProjectTemplateManagedIdentity(string name, IReadOnlyList<string> roles)
    {
        ProjectTemplateWire.Text(name);
        Name = name;
        Roles = Array.AsReadOnly(ProjectTemplateWire.RoleNames(roles));
    }
    internal ProjectTemplateManagedIdentity(ListProjectTemplatesResultProjectTemplatesItemProjectManagedIdentitiesItem row)
    {
        Name = ProjectTemplateWire.Returned(row.Name, nonempty: true);
        Roles = ProjectTemplateWire.Rows(row.Roles, static v => ProjectTemplateWire.Returned(v));
    }
    /// <summary>Gets the selected or returned managed-identity name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets copied native role slugs, not effective access.</summary>
    [JsonIgnore] public IReadOnlyList<string> Roles { get; }
    internal void Write(Utf8JsonWriter writer) => ProjectTemplateWire.Principal(writer, "name", Name, Roles);
    /// <summary>Returns a marker without managed-identity assignments.</summary>
    public override string ToString() => "[ProjectTemplateManagedIdentity]";
}
