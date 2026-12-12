using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management;

/// <summary>A supplied nullable description. A null change argument means absent, not clearing.</summary>
public sealed class RoleDescription
{
    /// <summary>Captures an explicit nullable description; a null wrapper value clears while no wrapper omits.</summary>
    public RoleDescription(string? value)
    {
        if (value is not null) RolePermissionWire.Text(value, 4096, allowEmpty: true);
        Value = value;
    }
    /// <summary>Gets the explicit description value, including null or empty text.</summary>
    [JsonIgnore] public string? Value { get; }
    /// <summary>Returns a marker without description contents.</summary>
    public override string ToString() => "[RoleDescription]";
}

/// <summary>Copied organization-role changes preserving absent, explicit null and empty permission selections.</summary>
public sealed class OrganizationRoleChange
{
    private readonly string? _name;
    private readonly RoleDescription? _description;
    private readonly OrganizationRolePermission[]? _permissions;
    internal string? Slug { get; }
    internal bool CanCreate => _name is { Length: > 0 } && Slug is not null && _permissions is not null;

    /// <summary>Captures at least one change; copies up to 128 permissions, with an empty list remaining explicit.</summary>
    public OrganizationRoleChange(string? name = null, string? slug = null,
        RoleDescription? description = null, IReadOnlyList<OrganizationRolePermission>? permissions = null)
    {
        RoleChangeOperations.Fields(name, slug, description, permissions is not null);
        _name = name;
        Slug = slug;
        _description = description;
        _permissions = permissions is null ? null : RoleChangeOperations.Copy(permissions);
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        RoleChangeOperations.WriteFields(writer, name: _name, Slug, _description);
        if (_permissions is not null)
        {
            writer.WriteStartArray("permissions");
            foreach (OrganizationRolePermission permission in _permissions) permission.Write(writer);
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without organization-role changes.</summary>
    public override string ToString() => "[OrganizationRoleChange]";
}

/// <summary>Copied project-role changes preserving native subject/action and condition dialects.</summary>
public sealed class ProjectRoleChange
{
    private readonly string? _name;
    private readonly RoleDescription? _description;
    private readonly ProjectRolePermission[]? _permissions;
    internal string? Slug { get; }
    internal bool CanCreate => _name is { Length: > 0 } && Slug is not null && _permissions is not null;

    /// <summary>Captures at least one project-role change and copies permissions; creation later requires name, slug and permissions.</summary>
    public ProjectRoleChange(string? name = null, string? slug = null,
        RoleDescription? description = null, IReadOnlyList<ProjectRolePermission>? permissions = null)
    {
        RoleChangeOperations.Fields(name, slug, description, permissions is not null);
        _name = name;
        Slug = slug;
        _description = description;
        _permissions = permissions is null ? null : RoleChangeOperations.Copy(permissions);
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        RoleChangeOperations.WriteFields(writer, name: _name, Slug, _description);
        if (_permissions is not null)
        {
            writer.WriteStartArray("permissions");
            foreach (ProjectRolePermission permission in _permissions) permission.Write(writer);
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without project-role changes.</summary>
    public override string ToString() => "[ProjectRoleChange]";
}

/// <summary>Constructs disposable role mutations and independent approval targets; permissions remain provider-enforced.</summary>
public static class RoleChangeOperations
{
    /// <summary>Builds organization-role creation requiring nonempty name, slug and explicit permissions.</summary>
    public static ManagementRequest<RoleSummary> CreateOrganizationRole(string organizationId, OrganizationRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!change.CanCreate) throw new ArgumentException("Creation requires name, slug and permissions.");
        return ManagementRequest<RoleSummary>.Create<SecretKit.Infisical.Wire.CreateOrganizationRoleEvidence>(ManagementDescriptors.RoleChangeOperations.CreateOrganizationRole,
            static body => SecretKit.Infisical.Wire.ManagementWire.CreateOrganizationRole(body!), "/api/v1/organization/roles",
            OrganizationCreationTarget(organizationId, change), change.Write,
            (wire, _) => new(wire.Body, organizationId, slug: change.Slug, change: true));
    }

    /// <summary>Builds organization-role update bound to exact role identity and complete change intent.</summary>
    public static ManagementRequest<RoleSummary> UpdateOrganizationRole(string organizationId, string roleId,
        OrganizationRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return ManagementRequest<RoleSummary>.Create<SecretKit.Infisical.Wire.UpdateOrganizationRoleEvidence>(ManagementDescriptors.RoleChangeOperations.UpdateOrganizationRole,
            body => SecretKit.Infisical.Wire.ManagementWire.UpdateOrganizationRole(roleId, body!),
            "/api/v1/organization/roles/" + ManagementJson.Escape(roleId),
            OrganizationUpdateTarget(organizationId, roleId, change), change.Write,
            (wire, _) => new(wire.Body, organizationId, roleId, change.Slug, change: true));
    }

    /// <summary>Builds project-role creation requiring name, slug and explicit permissions.</summary>
    public static ManagementRequest<RoleSummary> CreateProjectRole(string organizationId, string projectId,
        ProjectRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!change.CanCreate) throw new ArgumentException("Creation requires name, slug and permissions.");
        return ManagementRequest<RoleSummary>.Create<SecretKit.Infisical.Wire.CreateProjectRoleV1Evidence>(ManagementDescriptors.RoleChangeOperations.CreateProjectRole,
            body => SecretKit.Infisical.Wire.ManagementWire.CreateProjectRoleV1(projectId, body!),
            ProjectOperations.ProjectPath(projectId) + "/roles",
            ProjectCreationTarget(organizationId, projectId, change), change.Write,
            (wire, _) => new(wire, org: organizationId, project: projectId, slug: change.Slug, change: true));
    }

    /// <summary>Builds project-role update; omitted permission fields differ from an explicit empty permission list.</summary>
    public static ManagementRequest<RoleSummary> UpdateProjectRole(string organizationId, string projectId,
        string roleId, ProjectRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return ManagementRequest<RoleSummary>.Create<SecretKit.Infisical.Wire.UpdateProjectRoleV1Evidence>(ManagementDescriptors.RoleChangeOperations.UpdateProjectRole,
            body => SecretKit.Infisical.Wire.ManagementWire.UpdateProjectRoleV1(projectId, roleId, body!),
            ProjectOperations.ProjectPath(projectId) + "/roles/" + ManagementJson.Escape(roleId),
            ProjectUpdateTarget(organizationId, projectId, roleId, change), change.Write,
            (wire, _) => new(wire.Body, org: organizationId, project: projectId, roleId, change.Slug, change: true));
    }

    /// <summary>Host intent from independent scope and changes, never from an incoming request target.</summary>
    public static ManagementTarget OrganizationCreationTarget(string organizationId, OrganizationRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!change.CanCreate) throw new ArgumentException("Creation requires name, slug and permissions.");
        return Intent(org: organizationId, null, change.Slug!, change.Write);
    }

    /// <summary>Builds independent organization-role update approval including every serialized change field.</summary>
    public static ManagementTarget OrganizationUpdateTarget(string organizationId, string roleId,
        OrganizationRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return Intent(org: organizationId, null, role: roleId, change.Write);
    }

    /// <summary>Builds independent project-role creation approval from trusted scope and complete change fields.</summary>
    public static ManagementTarget ProjectCreationTarget(string organizationId, string projectId, ProjectRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!change.CanCreate) throw new ArgumentException("Creation requires name, slug and permissions.");
        return Intent(org: organizationId, project: projectId, change.Slug!, change.Write);
    }

    /// <summary>Builds independent project-role update approval from trusted scope, exact role and complete change fields.</summary>
    public static ManagementTarget ProjectUpdateTarget(string organizationId, string projectId, string roleId,
        ProjectRoleChange change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return Intent(org: organizationId, project: projectId, role: roleId, change.Write);
    }

    // The bounded canonical wire body binds scalar/array actions, ordering,
    // inversion, every constraint, and absent/null/empty update distinctions.
    private static ManagementTarget Intent(string org, string? project, string role, Action<Utf8JsonWriter> write) =>
        new(organizationId: org, projectId: project, resourceId: role, secondaryId: ManagementJson.IntentFingerprint(write, "role"));


    internal static void Fields(string? name, string? slug, RoleDescription? description, bool permissions)
    {
        if (name is null && slug is null && description is null && !permissions)
            throw new ArgumentException("A role change is required.");
        if (name is not null) RolePermissionWire.Text(name, 255, allowEmpty: true);
        if (slug is not null) RolePermissionWire.Text(slug, 64);
    }

    internal static T[] Copy<T>(IReadOnlyList<T> values) where T : class
    {
        T[] copy = values.Take(129).ToArray();
        if (copy.Length > 128 || copy.Any(value => value is null))
            throw new ArgumentException("Invalid role permission budget.");
        return copy;
    }

    internal static void WriteFields(Utf8JsonWriter writer, string? name, string? slug, RoleDescription? description)
    {
        if (name is not null) writer.WriteString(propertyName: "name", value: name);
        if (slug is not null) writer.WriteString(propertyName: "slug", value: slug);
        if (description is not null) writer.WriteString(propertyName: "description", description.Value);
    }
}
