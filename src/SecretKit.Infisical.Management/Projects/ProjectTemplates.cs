using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native project-template product discriminators, not product entitlements.</summary>
public enum ProjectTemplateType
{
    /// <summary>Secret-management template.</summary>
    SecretManager,
    /// <summary>Certificate-management template.</summary>
    CertificateManager,
    /// <summary>Key-management template.</summary>
    KeyManagement,
    /// <summary>Secret-scanning template.</summary>
    SecretScanning,
    /// <summary>Privileged-access template.</summary>
    PrivilegedAccess,
    /// <summary>Agent Vault template.</summary>
    AgentVault
}

/// <summary>Protected native configuration metadata, never an effective-permission attestation.</summary>
public sealed class ProjectTemplateSummary
{
    internal ProjectTemplateSummary(ListProjectTemplatesResultProjectTemplatesItem row)
    {
        Id = row.Id;
        OrganizationId = row.OrgId;
        Name = CloudAuthJson.Text(row.Name);
        Type = GroupText.Optional(row.Type);
        Description = GroupText.Optional(row.Description);
        CreatedAt = row.CreatedAt;
        UpdatedAt = row.UpdatedAt;
        Roles = ProjectTemplateWire.Rows(row.Roles, static v => new ProjectTemplateRoleSummary(v));
        Environments = row.Environments is null ? null : ProjectTemplateWire.Rows(row.Environments, static v => new ProjectTemplateEnvironment(v));
        Users = row.Users is null ? null : ProjectTemplateWire.Rows(row.Users, static v => new ProjectTemplateUser(v));
        Groups = row.Groups is null ? null : ProjectTemplateWire.Rows(row.Groups, static v => new ProjectTemplateGroup(v));
        Identities = row.Identities is null ? null : ProjectTemplateWire.Rows(row.Identities, static v => new ProjectTemplateIdentity(v));
        ProjectManagedIdentities = row.ProjectManagedIdentities is null ? null : ProjectTemplateWire.Rows(row.ProjectManagedIdentities, static v => new ProjectTemplateManagedIdentity(v));
    }

    /// <summary>Gets the returned template identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned organization coordinate matched to selection.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets the returned template name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets returned description, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Description { get; }
    /// <summary>Gets returned product type, or null when omitted; never substitutes the requested filter.</summary>
    [JsonIgnore] public string? Type { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets returned role definitions without effective permission evaluation.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateRoleSummary> Roles { get; }
    /// <summary>Gets returned environments; null is an explicit provider null, not an empty array.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateEnvironment>? Environments { get; }
    /// <summary>Gets returned users; null is explicit provider null rather than an empty collection.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateUser>? Users { get; }
    /// <summary>Gets returned groups; null differs from an empty collection.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateGroup>? Groups { get; }
    /// <summary>Gets returned existing identities; null differs from an empty collection.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateIdentity>? Identities { get; }
    /// <summary>Gets returned managed-identity definitions; null differs from an empty collection.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplateManagedIdentity>? ProjectManagedIdentities { get; }
    /// <summary>Gets whether any returned role includes protected condition values, not whether those permissions are effective.</summary>
    public bool IncludesPermissionConditionValues => Roles.Any(role => role.Permissions.Any(permission => permission.Conditions.IsPresent && !permission.Conditions.IsNull));
    /// <summary>Returns a marker without template settings or assignments.</summary>
    public override string ToString() => "[ProjectTemplateSummary]";
}

/// <summary>
/// Named template operations with typed configuration inputs and protected result projections.
/// Administrative intent is local; returned organization coordinates are checked,
/// not interpreted as a provider permission grant.
/// </summary>
public static class ProjectTemplateOperations
{
    /// <summary>Builds bounded template inventory; null product type omits the filter and does not manufacture response type evidence.</summary>
    public static ManagementRequest<ManagementPage<ProjectTemplateSummary>> ListProjectTemplates(
        string organizationId, ProjectTemplateType? type = null)
    {
        string? nativeType = type is { } selected ? NativeType(selected) : null;
        return ManagementRequest<ManagementPage<ProjectTemplateSummary>>.Create<ListProjectTemplatesEvidence>(ManagementDescriptors.ProjectTemplateOperations.ListProjectTemplates,
            _ => ManagementWire.ListProjectTemplates(nativeType),
            "/api/v1/project-templates" + (nativeType is null ? "" : "?type=" + nativeType),
            new(organizationId, secondaryId: nativeType), null,
            (wire, _) => wire.Rows.Page(new() { Organization = new(organizationId), Type = nativeType },
                static row => new ProjectTemplateSummary(row)));
    }

    /// <summary>Builds lookup of one exact template UUID under the selected organization.</summary>
    public static ManagementRequest<ProjectTemplateSummary> GetProjectTemplate(string organizationId, string templateId) =>
        ManagementRequest<ProjectTemplateSummary>.Create<GetProjectTemplateByIdEvidence>(ManagementDescriptors.ProjectTemplateOperations.GetProjectTemplate,
            _ => ManagementWire.GetProjectTemplateById(templateId), TemplatePath(templateId),
            new(organizationId, resourceId: templateId), null,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Id = templateId },
                static row => new ProjectTemplateSummary(row)));

    /// <summary>Builds template creation; nullable principal-collection clearing is rejected on creation.</summary>
    public static ManagementRequest<ProjectTemplateSummary> CreateProjectTemplate(string organizationId,
        string name, ProjectTemplateType type = ProjectTemplateType.SecretManager, string? description = null,
        ProjectTemplateConfiguration? configuration = null)
    {
        ManagementJson.Text(name, 64);
        Description(description);
        string nativeType = NativeType(type);
        configuration?.ValidateCreate();
        return ManagementRequest<ProjectTemplateSummary>.Create<CreateProjectTemplateEvidence>(ManagementDescriptors.ProjectTemplateOperations.CreateProjectTemplate,
            static body => ManagementWire.CreateProjectTemplate(body!), "/api/v1/project-templates",
            ProjectTemplateCreateTarget(organizationId, name, type, description, configuration),
            writer => Write(writer, name, description, type: nativeType, configuration),
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Name = name, Type = nativeType },
                static row => new ProjectTemplateSummary(row)));
    }

    /// <summary>Builds template update; omitted fields are retained and explicit nullable collections preserve clearing intent.</summary>
    public static ManagementRequest<ProjectTemplateSummary> UpdateProjectTemplate(string organizationId,
        string templateId, string? name = null, string? description = null, ProjectTemplateConfiguration? configuration = null)
    {
        if (name is not null) ManagementJson.Text(name, 64);
        Description(description);
        if (name is null && description is null && configuration?.HasFields != true)
            throw new ArgumentException("A project template change is required.");
        return ManagementRequest<ProjectTemplateSummary>.Create<UpdateProjectTemplateEvidence>(ManagementDescriptors.ProjectTemplateOperations.UpdateProjectTemplate,
            body => ManagementWire.UpdateProjectTemplate(templateId, body!), TemplatePath(templateId),
            ProjectTemplateUpdateTarget(organizationId, templateId, name, description, configuration),
            writer => Write(writer, name, description, null, configuration),
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Id = templateId, Name = name },
                static row => new ProjectTemplateSummary(row)));
    }

    /// <summary>Builds exact template deletion; does not delete projects created from the template.</summary>
    public static ManagementRequest<ProjectTemplateSummary> DeleteProjectTemplate(string organizationId, string templateId) =>
        ManagementRequest<ProjectTemplateSummary>.Create<DeleteProjectTemplateEvidence>(ManagementDescriptors.ProjectTemplateOperations.DeleteProjectTemplate,
            _ => ManagementWire.DeleteProjectTemplate(templateId), TemplatePath(templateId),
            new(organizationId, resourceId: templateId), null,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Id = templateId },
                static row => new ProjectTemplateSummary(row)));

    /// <summary>Host-owned approved fields, selected independently of an incoming request.</summary>
    public static ManagementTarget ProjectTemplateCreateTarget(string organizationId, string name,
        ProjectTemplateType type = ProjectTemplateType.SecretManager, string? description = null,
        ProjectTemplateConfiguration? configuration = null)
    {
        ManagementJson.Text(name, 64);
        Description(description);
        string nativeType = NativeType(type);
        configuration?.ValidateCreate();
        return ProjectTemplateWire.Intent(organizationId, resourceId: name, writer => Write(writer, name, description, type: nativeType, configuration));
    }

    /// <summary>Builds independent approval for the complete selected update body, including absent/null/empty distinctions.</summary>
    public static ManagementTarget ProjectTemplateUpdateTarget(string organizationId, string templateId,
        string? name = null, string? description = null, ProjectTemplateConfiguration? configuration = null)
    {
        _ = TemplatePath(templateId);
        if (name is not null) ManagementJson.Text(name, 64);
        Description(description);
        if (name is null && description is null && configuration?.HasFields != true)
            throw new ArgumentException("A project template change is required.");
        return ProjectTemplateWire.Intent(organizationId, resourceId: templateId, writer => Write(writer, name, description, null, configuration));
    }

    private static string TemplatePath(string templateId) =>
        "/api/v1/project-templates/" + ManagementJson.Escape(ManagementJson.UuidInput(templateId));

    private static string NativeType(ProjectTemplateType type) => type switch
    {
        ProjectTemplateType.SecretManager => "secret-manager",
        ProjectTemplateType.CertificateManager => "cert-manager",
        ProjectTemplateType.KeyManagement => "kms",
        ProjectTemplateType.SecretScanning => "secret-scanning",
        ProjectTemplateType.PrivilegedAccess => "pam",
        ProjectTemplateType.AgentVault => "agent-vault",
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    private static void Description(string? value)
    {
        if (value is not null && (value.Length > 256 || !ManagementJson.IsValidText(value)))
            throw new ArgumentException("Invalid project template description.");
    }

    private static void Write(Utf8JsonWriter writer, string? name, string? description, string? type,
        ProjectTemplateConfiguration? configuration)
    {
        writer.WriteStartObject();
        if (name is not null) writer.WriteString(propertyName: "name", value: name);
        if (type is not null) writer.WriteString(propertyName: "type", value: type);
        if (description is not null) writer.WriteString(propertyName: "description", value: description);
        configuration?.Write(writer);
        writer.WriteEndObject();
    }
}
