using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Project identity and lifecycle metadata, not secret data or effective permissions.</summary>
public sealed class ProjectSummary
{
    internal ProjectSummary(IProjectMetadataRow row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        Type = CloudAuthJson.Text(row.Type);
        if (string.IsNullOrWhiteSpace(Id)) throw new ManagementContractException(SecretStatus.Unknown);
        Description = GroupText.Optional(row.Description);
        DescriptionField = ProjectWire.Text(row.Description);
        CreatedAt = ProjectWire.Text(row.CreatedAt);
        UpdatedAt = ProjectWire.Text(row.UpdatedAt);
        DefaultProduct = ProjectWire.Text(row.DefaultProduct);
        UpgradeStatus = ProjectWire.Text(row.UpgradeStatus);
        KmsCertificateKeyId = ProjectWire.Text(row.KmsCertificateKeyId);
        KmsSecretManagerKeyId = ProjectWire.Text(row.KmsSecretManagerKeyId);
        AuditLogsRetentionDays = ProjectWire.Number(row.AuditLogsRetentionDays);
        Version = ProjectWire.Number(row.Version);
        PitVersionLimit = ProjectWire.Number(row.PitVersionLimit);
        AutoCapitalization = ProjectWire.Flag(row.AutoCapitalization);
        HasDeleteProtection = ProjectWire.Flag(row.HasDeleteProtection);
        EnforceEncryptedSecretManagerSecretMetadata = ProjectWire.Flag(row.EnforceEncryptedSecretManagerSecretMetadata);
        IsLegacyAdditionalPrivilegesEnabled = ProjectWire.Flag(row.IsLegacyAdditionalPrivilegesEnabled);
        SecretBlindIndexEnabled = ProjectWire.Flag(row.SecretBlindIndexEnabled);
        SecretSharing = ProjectWire.Flag(row.SecretSharing);
        ShowSnapshotsLegacy = ProjectWire.Flag(row.ShowSnapshotsLegacy);
        SecretDetectionIgnoreValues = ProjectWire.Collection(row.SecretDetectionIgnoreValues, CloudAuthJson.Text);
    }

    internal ProjectSummary(CreateProjectPublicRow row) : this((IProjectMetadataRow)row)
    {
        NativeId = ProjectWire.Text(row._id);
        Environments = ProjectWire.Collection(row.Environments, static v => new ProjectEnvironmentReference(v));
        DeletedEnvironments = ProjectWire.Collection(row.DeletedEnvironments, static v => new DeletedProjectEnvironment(v));
    }

    internal ProjectSummary(ListProjectsPublicRow row) : this((IProjectMetadataRow)row)
    {
        NativeId = ProjectWire.Text(row._id);
        Environments = ProjectWire.Collection(row.Environments, static v => new ProjectEnvironmentReference(v));
        DeletedEnvironments = ProjectWire.Collection(row.DeletedEnvironments, static v => new DeletedProjectEnvironment(v));
        Roles = ProjectWire.Collection(row.Roles, v => new ProjectRoleMetadata(v, Id));
    }

    internal ProjectSummary(GetProjectByIdPublicRow row) : this((IProjectMetadataRow)row)
    {
        NativeId = ProjectWire.Text(row._id);
        Environments = ProjectWire.Collection(row.Environments, static v => new ProjectEnvironmentReference(v));
        DeletedEnvironments = ProjectWire.Collection(row.DeletedEnvironments, static v => new DeletedProjectEnvironment(v));
    }
    /// <summary>Gets the returned project identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native project slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets returned description, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Description { get; }
    /// <summary>Gets description presence to distinguish omission from explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DescriptionField { get; }
    /// <summary>Gets the native returned product discriminator.</summary>
    [JsonIgnore] public string Type { get; }
    /// <summary>Gets native _id presence when the endpoint projects details.</summary>
    [JsonIgnore] public ProjectField<string> NativeId { get; }
    /// <summary>Gets the required returned creation timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> CreatedAt { get; }
    /// <summary>Gets the required returned update timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAt { get; }
    /// <summary>Gets default-product presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DefaultProduct { get; }
    /// <summary>Gets upgrade-status presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> UpgradeStatus { get; }
    /// <summary>Gets certificate KMS key reference presence, not key material.</summary>
    [JsonIgnore] public ProjectField<string> KmsCertificateKeyId { get; }
    /// <summary>Gets secret-manager KMS key reference presence, not key material.</summary>
    [JsonIgnore] public ProjectField<string> KmsSecretManagerKeyId { get; }
    /// <summary>Gets returned audit retention days with presence and explicit-null information.</summary>
    [JsonIgnore] public ProjectField<double> AuditLogsRetentionDays { get; }
    /// <summary>Gets returned project version presence.</summary>
    [JsonIgnore] public ProjectField<double> Version { get; }
    /// <summary>Gets returned point-in-time version-limit presence.</summary>
    [JsonIgnore] public ProjectField<double> PitVersionLimit { get; }
    /// <summary>Gets capitalization-policy presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<bool> AutoCapitalization { get; }
    /// <summary>Gets deletion-protection presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<bool> HasDeleteProtection { get; }
    /// <summary>Gets encrypted-metadata-policy presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<bool> EnforceEncryptedSecretManagerSecretMetadata { get; }
    /// <summary>Gets legacy additional-privilege switch presence.</summary>
    [JsonIgnore] public ProjectField<bool> IsLegacyAdditionalPrivilegesEnabled { get; }
    /// <summary>Gets blind-index switch presence.</summary>
    [JsonIgnore] public ProjectField<bool> SecretBlindIndexEnabled { get; }
    /// <summary>Gets secret-sharing switch presence, not recipient access evidence.</summary>
    [JsonIgnore] public ProjectField<bool> SecretSharing { get; }
    /// <summary>Gets legacy snapshot visibility switch presence.</summary>
    [JsonIgnore] public ProjectField<bool> ShowSnapshotsLegacy { get; }
    /// <summary>Gets protected detection-ignore values; omission, null and an empty array remain distinct.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> SecretDetectionIgnoreValues { get; }
    /// <summary>Gets embedded environment presence when details are projected.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<ProjectEnvironmentReference>> Environments { get; }
    /// <summary>Gets embedded deleted-environment presence when details are projected.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<DeletedProjectEnvironment>> DeletedEnvironments { get; }
    /// <summary>Gets embedded role metadata presence without effective permissions.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<ProjectRoleMetadata>> Roles { get; }
    /// <summary>Returns a marker without project settings or coordinates.</summary>
    public override string ToString() => "[ProjectSummary]";
}

/// <summary>Returned environment coordinates and lifecycle metadata checked against the selected project.</summary>
public sealed class ProjectEnvironment
{
    internal ProjectEnvironment(GetEnvironmentByIdPublicRow row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        Position = row.Position.FiniteDouble();
        SoftDeletedAt = GroupText.Optional(row.SoftDeletedAt);
        DeleteAfter = GroupText.Optional(row.DeleteAfter);
        SoftDeletedAtField = ProjectWire.Text(row.SoftDeletedAt);
        DeleteAfterField = ProjectWire.Text(row.DeleteAfter);
        CreatedAt = ProjectWire.Text(row.CreatedAt);
        UpdatedAt = ProjectWire.Text(row.UpdatedAt);
        DeletedByUserId = ProjectWire.Text(row.DeletedByUserId);
        DeletedByIdentityId = ProjectWire.Text(row.DeletedByIdentityId);
    }
    /// <summary>Gets the returned environment identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned environment name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native environment slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Finite IEEE 754 double subset of the provider number domain, without integer truncation.</summary>
    [JsonIgnore] public double Position { get; }
    /// <summary>Gets reported soft-deletion time, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? SoftDeletedAt { get; }
    /// <summary>Gets reported scheduled deletion time, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? DeleteAfter { get; }
    /// <summary>Gets soft-deletion timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> SoftDeletedAtField { get; }
    /// <summary>Gets scheduled-deletion timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DeleteAfterField { get; }
    /// <summary>Gets the required returned creation timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> CreatedAt { get; }
    /// <summary>Gets the required returned update timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAt { get; }
    /// <summary>Gets deleting-user coordinate presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DeletedByUserId { get; }
    /// <summary>Gets deleting-identity coordinate presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DeletedByIdentityId { get; }
    /// <summary>Returns a marker without environment lifecycle details.</summary>
    public override string ToString() => "[ProjectEnvironment]";
}

/// <summary>Returned project tag metadata, not secret values or authorization evidence.</summary>
public sealed class ProjectTag
{
    internal ProjectTag(ListSecretTagsPublicRow row)
    {
        Id = row.Id;
        Slug = CloudAuthJson.Text(row.Slug);
        Color = GroupText.Optional(row.Color);
        ColorField = ProjectWire.Text(row.Color);
        CreatedAt = ProjectWire.Text(row.CreatedAt);
        UpdatedAt = ProjectWire.Text(row.UpdatedAt);
        CreatedBy = ProjectWire.Text(row.CreatedBy);
        CreatedByActorType = ProjectWire.Text(row.CreatedByActorType);
    }

    internal ProjectTag(GetSecretTagByIdPublicRow row)
    {
        Id = row.Id;
        Slug = CloudAuthJson.Text(row.Slug);
        Name = CloudAuthJson.Text(row.Name);
        Color = GroupText.Optional(row.Color);
        ColorField = ProjectWire.Text(row.Color);
        CreatedAt = ProjectWire.Text(row.CreatedAt);
        UpdatedAt = ProjectWire.Text(row.UpdatedAt);
        CreatedBy = ProjectWire.Text(row.CreatedBy);
        CreatedByActorType = ProjectWire.Text(row.CreatedByActorType);
    }
    /// <summary>Gets the returned tag identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the native tag slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets returned color, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? Color { get; }
    /// <summary>Gets returned tag name; endpoints that do not supply it leave it null.</summary>
    [JsonIgnore] public string? Name { get; }
    /// <summary>Gets color presence to distinguish omission from explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ColorField { get; }
    /// <summary>Gets the required returned creation timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> CreatedAt { get; }
    /// <summary>Gets the required returned update timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAt { get; }
    /// <summary>Gets creator-coordinate presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CreatedBy { get; }
    /// <summary>Gets native creator-kind presence when returned.</summary>
    [JsonIgnore] public ProjectField<string> CreatedByActorType { get; }
    /// <summary>Returns a marker without tag metadata.</summary>
    public override string ToString() => "[ProjectTag]";
}

/// <summary>Constructs disposable project, environment, tag and role requests; execution needs separately selected authority and exact grants.</summary>
public static class ProjectOperations
{
    /// <summary>Builds bounded project inventory; null type or includeRoles omits that selector rather than selecting false.</summary>
    public static ManagementRequest<ManagementPage<ProjectSummary>> ListProjects(string organizationId,
        ProjectType? type = ProjectType.SecretManager, bool? includeRoles = false)
    {
        string? typeName = type is { } selected ? ProjectWire.TypeName(selected) : null;
        string path = "/api/v1/projects";
        if (typeName is not null) path += "?type=" + typeName;
        if (includeRoles is { } roles) path += (typeName is null ? "?" : "&") + "includeRoles=" + (roles ? "true" : "false");
        return ManagementRequest<ManagementPage<ProjectSummary>>.Create<ListProjectsEvidence>("infisical.get.v1.projects",
            _ => ManagementWire.ListProjects(typeName, includeRoles is { } selectedRoles ? selectedRoles ? "true" : "false" : null, null, null), HttpMethod.Get, path,
            ProjectListTarget(organizationId, type, includeRoles), null, (wire, _) => wire.Rows.Page(new(Organization: organizationId, Type: typeName), static row => new ProjectSummary(row)), mutation: false);
    }

    /// <summary>Builds independent inventory approval preserving omitted product and role-inclusion selectors.</summary>
    public static ManagementTarget ProjectListTarget(string organizationId,
        ProjectType? type = ProjectType.SecretManager, bool? includeRoles = false) =>
        ProjectWire.Intent(organizationId, null, null, writer =>
        {
            writer.WriteStartObject();
            if (type is { } selected) writer.WriteString("type", ProjectWire.TypeName(selected));
            if (includeRoles is { } roles) writer.WriteBoolean("includeRoles", roles);
            writer.WriteEndObject();
        });

    /// <summary>Builds exact project lookup under the selected organization.</summary>
    public static ManagementRequest<ProjectSummary> GetProject(string organizationId, string projectId) =>
        ManagementRequest<ProjectSummary>.Create<GetProjectByIdEvidence>("infisical.get.v1.projects.by.projectId",
            _ => ManagementWire.GetProjectById(projectId), HttpMethod.Get, ProjectPath(projectId),
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Single(new(Organization: organizationId, Type: "secret-manager", Id: projectId), static row => new ProjectSummary(row)), mutation: false);

    /// <summary>Builds project lookup by native slug with response correspondence checks.</summary>
    public static ManagementRequest<ProjectSummary> GetProjectBySlug(string organizationId, string projectSlug) =>
        ManagementRequest<ProjectSummary>.Create<GetProjectBySlugEvidence>("infisical.get.v1.projects.slug.by.slug",
            _ => ManagementWire.GetProjectBySlug(projectSlug), HttpMethod.Get,
            "/api/v1/projects/slug/" + ManagementJson.Escape(projectSlug),
            new(organizationId, resourceId: projectSlug), null,
            (wire, _) => wire.Rows.Single(new(Organization: organizationId, Type: "secret-manager", Slug: projectSlug), static row => new ProjectSummary(row)), mutation: false);

    /// <summary>Builds secret-manager project creation with explicit protection/default-environment choices and optional fields.</summary>
    public static ManagementRequest<ProjectSummary> CreateProject(string organizationId, string name, string slug,
        string? description = null, bool deleteProtection = false, bool createDefaultEnvironments = true,
        string? template = null, string? kmsKeyId = null)
    {
        ManagementJson.Text(name, 64);
        ManagementJson.Text(slug, 64);
        if (slug.Length < 5) throw new ArgumentException("Invalid project slug length.");
        if (description is not null && (description.Length > 1024 || description.Any(char.IsControl)))
            throw new ArgumentException("Invalid project description.");
        if (template is not null) ManagementJson.Text(template, 64);
        if (kmsKeyId is not null) ManagementJson.Text(kmsKeyId);
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            writer.WriteString("projectName", name);
            writer.WriteString("slug", slug);
            writer.WriteString("type", "secret-manager");
            writer.WriteBoolean("hasDeleteProtection", deleteProtection);
            writer.WriteBoolean("shouldCreateDefaultEnvs", createDefaultEnvironments);
            if (description is not null) writer.WriteString("projectDescription", description);
            if (template is not null) writer.WriteString("template", template);
            if (kmsKeyId is not null) writer.WriteString("kmsKeyId", kmsKeyId);
            writer.WriteEndObject();
        }
        return ManagementRequest<ProjectSummary>.Create<CreateProjectEvidence>("infisical.post.v1.projects",
            body => ManagementWire.CreateProject(body!), HttpMethod.Post, "/api/v1/projects",
            ProjectWire.Intent(organizationId, null, slug, Write), Write,
            (wire, _) => wire.Rows.Single(new(Organization: organizationId, Type: "secret-manager", Slug: slug), static row => new ProjectSummary(row)));
    }

    /// <summary>Builds independent approval for the complete project creation body.</summary>
    public static ManagementTarget ProjectCreateTarget(string organizationId, string name, string slug,
        string? description = null, bool deleteProtection = false, bool createDefaultEnvironments = true,
        string? template = null, string? kmsKeyId = null)
    {
        using var request = CreateProject(organizationId, name, slug, description, deleteProtection,
            createDefaultEnvironments, template, kmsKeyId);
        return request.Target;
    }

    /// <summary>Retention and version inputs retain the explicit bounded integer subset; ignore values permit omitted or empty arrays.</summary>
    public static ManagementRequest<ProjectSummary> UpdateProject(string organizationId, string projectId,
        string? name = null, string? slug = null, string? description = null, bool? deleteProtection = null,
        int? auditRetentionDays = null, bool? secretSharing = null, bool? autoCapitalization = null,
        bool? encryptedMetadata = null, int? pointInTimeVersionLimit = null, bool? showLegacySnapshots = null,
        IReadOnlyList<string>? secretDetectionIgnoreValues = null)
    {
        string[]? ignoreValues = ProjectWire.CopyStrings(secretDetectionIgnoreValues);
        if (name is not null) ManagementJson.Text(name, 64);
        if (slug is not null) ManagementJson.Text(slug, 64);
        if (description is not null && (description.Length > 1024 || description.Any(char.IsControl)))
            throw new ArgumentException("Invalid project description.");
        if (auditRetentionDays is < 1 or > 365 || pointInTimeVersionLimit is < 1 or > 100)
            throw new ArgumentException("Invalid project retention bounds.");
        if (name is null && slug is null && description is null && deleteProtection is null &&
            auditRetentionDays is null && secretSharing is null && autoCapitalization is null &&
            encryptedMetadata is null && pointInTimeVersionLimit is null && showLegacySnapshots is null && ignoreValues is null)
            throw new ArgumentException("A project change is required.");
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            if (name is not null) writer.WriteString("name", name);
            if (slug is not null) writer.WriteString("slug", slug);
            if (description is not null) writer.WriteString("description", description);
            if (deleteProtection is { } protection) writer.WriteBoolean("hasDeleteProtection", protection);
            if (auditRetentionDays is { } days) writer.WriteNumber("auditLogsRetentionDays", days);
            if (secretSharing is { } sharing) writer.WriteBoolean("secretSharing", sharing);
            if (autoCapitalization is { } caps) writer.WriteBoolean("autoCapitalization", caps);
            if (encryptedMetadata is { } encryption) writer.WriteBoolean("enforceEncryptedSecretManagerSecretMetadata", encryption);
            if (pointInTimeVersionLimit is { } versions) writer.WriteNumber("pitVersionLimit", versions);
            if (showLegacySnapshots is { } snapshots) writer.WriteBoolean("showSnapshotsLegacy", snapshots);
            if (ignoreValues is not null)
            {
                writer.WriteStartArray("secretDetectionIgnoreValues");
                foreach (string value in ignoreValues) writer.WriteStringValue(value);
                writer.WriteEndArray();
            }
            writer.WriteEndObject();
        }
        return ManagementRequest<ProjectSummary>.Create<UpdateProjectEvidence>("infisical.patch.v1.projects.by.projectId",
            body => ManagementWire.UpdateProject(projectId, body!), HttpMethod.Patch, ProjectPath(projectId),
            ProjectWire.Intent(organizationId, projectId, null, Write), Write,
            (wire, _) => wire.Rows.Single(new(Organization: organizationId, Type: "secret-manager", Id: projectId), static row => new ProjectSummary(row)));
    }

    /// <summary>Builds independent approval for the complete project update; omitted fields and explicit empty ignore lists differ.</summary>
    public static ManagementTarget ProjectUpdateTarget(string organizationId, string projectId,
        string? name = null, string? slug = null, string? description = null, bool? deleteProtection = null,
        int? auditRetentionDays = null, bool? secretSharing = null, bool? autoCapitalization = null,
        bool? encryptedMetadata = null, int? pointInTimeVersionLimit = null, bool? showLegacySnapshots = null,
        IReadOnlyList<string>? secretDetectionIgnoreValues = null)
    {
        using var request = UpdateProject(organizationId, projectId, name, slug, description, deleteProtection,
            auditRetentionDays, secretSharing, autoCapitalization, encryptedMetadata, pointInTimeVersionLimit,
            showLegacySnapshots, secretDetectionIgnoreValues);
        return request.Target;
    }

    /// <summary>Builds project deletion; retain the caller receipt during cancellation or uncertain execution.</summary>
    public static ManagementRequest<ProjectSummary> DeleteProject(string organizationId, string projectId) =>
        ManagementRequest<ProjectSummary>.Create<DeleteProjectEvidence>("infisical.delete.v1.projects.by.projectId",
            _ => ManagementWire.DeleteProject(projectId, hardDelete: null), HttpMethod.Delete, ProjectPath(projectId),
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Single(new(Organization: organizationId, Type: "secret-manager", Id: projectId), static row => new ProjectSummary(row)));

    /// <summary>Builds environment creation; optional numeric position is preserved without integer truncation.</summary>
    public static ManagementRequest<ProjectEnvironment> CreateEnvironment(string organizationId, string projectId,
        string name, string slug, double? position = null)
    {
        EnvironmentFields(name, slug);
        ProjectWire.Position(position, create: true);
        void Write(Utf8JsonWriter writer) => WriteEnvironment(writer, name, slug, position);
        return ManagementRequest<ProjectEnvironment>.Create<CreateEnvironmentEvidence>("infisical.post.v1.projects.by.projectId.environments",
            body => ManagementWire.CreateEnvironment(projectId, body!), HttpMethod.Post,
            ProjectPath(projectId) + "/environments", ProjectWire.Intent(organizationId, projectId, slug, Write),
            Write,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Slug: slug), static row => new ProjectEnvironment(row)));
    }

    /// <summary>Builds independent approval for exact environment creation fields.</summary>
    public static ManagementTarget EnvironmentCreateTarget(string organizationId, string projectId,
        string name, string slug, double? position = null)
    {
        using var request = CreateEnvironment(organizationId, projectId, name, slug, position);
        return request.Target;
    }

    /// <summary>Builds exact environment lookup by identifier.</summary>
    public static ManagementRequest<ProjectEnvironment> GetEnvironment(string organizationId, string projectId, string environmentId) =>
        ManagementRequest<ProjectEnvironment>.Create<GetEnvironmentByIdEvidence>("infisical.get.v1.projects.by.projectId.environments.by.envId",
            _ => ManagementWire.GetEnvironmentById(envId: environmentId, projectId: projectId), HttpMethod.Get,
            EnvironmentPath(projectId, environmentId), new(organizationId, projectId, environmentId), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: environmentId), static row => new ProjectEnvironment(row)), mutation: false);

    /// <summary>Builds exact environment lookup by native slug.</summary>
    public static ManagementRequest<ProjectEnvironment> GetEnvironmentBySlug(string organizationId, string projectId, string slug) =>
        ManagementRequest<ProjectEnvironment>.Create<GetEnvironmentBySlugEvidence>("infisical.get.v1.projects.by.projectId.environments.slug.by.envSlug",
            _ => ManagementWire.GetEnvironmentBySlug(projectId, slug), HttpMethod.Get,
            ProjectPath(projectId) + "/environments/slug/" + ManagementJson.Escape(slug),
            new(organizationId, projectId, slug), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Slug: slug), static row => new ProjectEnvironment(row)), mutation: false);

    /// <summary>Builds environment change; null fields omit changes and an entirely empty change is invalid.</summary>
    public static ManagementRequest<ProjectEnvironment> UpdateEnvironment(string organizationId, string projectId,
        string environmentId, string? name = null, string? slug = null, double? position = null)
    {
        EnvironmentFields(name, slug);
        ProjectWire.Position(position, create: false);
        if (name is null && slug is null && position is null) throw new ArgumentException("An environment change is required.");
        void Write(Utf8JsonWriter writer) => WriteEnvironment(writer, name, slug, position);
        return ManagementRequest<ProjectEnvironment>.Create<UpdateEnvironmentEvidence>("infisical.patch.v1.projects.by.projectId.environments.by.id",
            body => ManagementWire.UpdateEnvironment(projectId, environmentId, body!), HttpMethod.Patch,
            EnvironmentPath(projectId, environmentId), ProjectWire.Intent(organizationId, projectId, environmentId, Write),
            Write,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: environmentId), static row => new ProjectEnvironment(row)));
    }

    /// <summary>Builds independent approval for the complete selected environment update.</summary>
    public static ManagementTarget EnvironmentUpdateTarget(string organizationId, string projectId,
        string environmentId, string? name = null, string? slug = null, double? position = null)
    {
        using var request = UpdateEnvironment(organizationId, projectId, environmentId, name, slug, position);
        return request.Target;
    }

    /// <summary>Builds explicit hard or soft environment deletion; default is soft and execution requires a fresh receipt.</summary>
    public static ManagementRequest<ProjectEnvironment> DeleteEnvironment(string organizationId, string projectId,
        string environmentId, bool permanently = false) =>
        ManagementRequest<ProjectEnvironment>.Create<DeleteEnvironmentEvidence>("infisical.delete.v1.projects.by.projectId.environments.by.id",
            _ => ManagementWire.DeleteEnvironment(projectId, environmentId, permanently ? "true" : "false"), HttpMethod.Delete,
            EnvironmentPath(projectId, environmentId) + "?hardDelete=" + (permanently ? "true" : "false"),
            new(organizationId, projectId, environmentId, permanently ? "hard-delete" : "soft-delete"), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: environmentId), static row => new ProjectEnvironment(row)));

    /// <summary>Builds explicit restoration of one environment; construction performs no remote recovery.</summary>
    public static ManagementRequest<ProjectEnvironment> RestoreEnvironment(string organizationId, string projectId, string environmentId) =>
        ManagementRequest<ProjectEnvironment>.Create<RestoreEnvironmentEvidence>("infisical.post.v1.projects.by.projectId.environments.by.id.restore",
            _ => ManagementWire.RestoreEnvironment(projectId, environmentId), HttpMethod.Post,
            EnvironmentPath(projectId, environmentId) + "/restore", new(organizationId, projectId, environmentId), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: environmentId), static row => new ProjectEnvironment(row)));

    /// <summary>Builds bounded unpaged tag inventory.</summary>
    public static ManagementRequest<ManagementPage<ProjectTag>> ListTags(string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<ProjectTag>>.Create<ListSecretTagsEvidence>("infisical.get.v1.projects.by.projectId.tags",
            _ => ManagementWire.ListSecretTags(projectId), HttpMethod.Get, ProjectPath(projectId) + "/tags",
            new(organizationId, projectId), null, (wire, _) => wire.Rows.Page(new(Project: projectId), static row => new ProjectTag(row)), mutation: false);

    /// <summary>Builds exact tag inspection by identifier.</summary>
    public static ManagementRequest<ProjectTag> GetTag(string organizationId, string projectId, string tagId) =>
        ManagementRequest<ProjectTag>.Create<GetSecretTagByIdEvidence>("infisical.get.v1.projects.by.projectId.tags.by.tagId",
            _ => ManagementWire.GetSecretTagById(projectId, tagId), HttpMethod.Get, TagPath(projectId, tagId),
            new(organizationId, projectId, tagId), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: tagId), static row => new ProjectTag(row)), mutation: false);

    /// <summary>Builds exact tag inspection by native slug.</summary>
    public static ManagementRequest<ProjectTag> GetTagBySlug(string organizationId, string projectId, string slug) =>
        ManagementRequest<ProjectTag>.Create<GetSecretTagBySlugEvidence>("infisical.get.v1.projects.by.projectId.tags.slug.by.tagSlug",
            _ => ManagementWire.GetSecretTagBySlug(projectId, slug), HttpMethod.Get,
            ProjectPath(projectId) + "/tags/slug/" + ManagementJson.Escape(slug), new(organizationId, projectId, slug), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Slug: slug), static row => new ProjectTag(row)), mutation: false);

    /// <summary>Builds tag creation with explicit slug and color.</summary>
    public static ManagementRequest<ProjectTag> CreateTag(string organizationId, string projectId, string slug, string color)
    {
        ManagementJson.Text(slug, 64);
        ManagementJson.Text(color, 64);
        void Write(Utf8JsonWriter writer) => WriteTag(writer, slug, color);
        return ManagementRequest<ProjectTag>.Create<CreateSecretTagEvidence>("infisical.post.v1.projects.by.projectId.tags",
            body => ManagementWire.CreateSecretTag(projectId, body!), HttpMethod.Post, ProjectPath(projectId) + "/tags",
            ProjectWire.Intent(organizationId, projectId, slug, Write), Write,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Slug: slug), static row => new ProjectTag(row)));
    }

    /// <summary>Builds tag update with explicit replacement slug and color.</summary>
    public static ManagementRequest<ProjectTag> UpdateTag(string organizationId, string projectId, string tagId, string slug, string color)
    {
        ManagementJson.Text(slug, 64);
        ManagementJson.Text(color, 64);
        void Write(Utf8JsonWriter writer) => WriteTag(writer, slug, color);
        return ManagementRequest<ProjectTag>.Create<UpdateSecretTagEvidence>("infisical.patch.v1.projects.by.projectId.tags.by.tagId",
            body => ManagementWire.UpdateSecretTag(projectId, tagId, body!), HttpMethod.Patch, TagPath(projectId, tagId),
            ProjectWire.Intent(organizationId, projectId, tagId, Write), Write,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: tagId), static row => new ProjectTag(row)));
    }

    /// <summary>Builds independent approval for exact tag creation fields.</summary>
    public static ManagementTarget TagCreateTarget(string organizationId, string projectId, string slug, string color)
    {
        using var request = CreateTag(organizationId, projectId, slug, color);
        return request.Target;
    }

    /// <summary>Builds independent approval for the selected tag and complete update body.</summary>
    public static ManagementTarget TagUpdateTarget(string organizationId, string projectId, string tagId, string slug, string color)
    {
        using var request = UpdateTag(organizationId, projectId, tagId, slug, color);
        return request.Target;
    }

    /// <summary>Builds exact tag deletion; does not delete tagged secrets.</summary>
    public static ManagementRequest<ProjectTag> DeleteTag(string organizationId, string projectId, string tagId) =>
        ManagementRequest<ProjectTag>.Create<DeleteSecretTagEvidence>("infisical.delete.v1.projects.by.projectId.tags.by.tagId",
            _ => ManagementWire.DeleteSecretTag(projectId, tagId), HttpMethod.Delete, TagPath(projectId, tagId),
            new(organizationId, projectId, tagId), null,
            (wire, _) => wire.Rows.Single(new(Project: projectId, Id: tagId), static row => new ProjectTag(row)));

    /// <summary>Builds bounded project-role inventory; metadata is not an effective-permission decision.</summary>
    public static ManagementRequest<ManagementPage<RoleSummary>> ListProjectRoles(string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<RoleSummary>>.Create<ListProjectRolesV1Evidence>("infisical.get.v1.projects.by.projectId.roles",
            _ => ManagementWire.ListProjectRolesV1(projectId), HttpMethod.Get, ProjectPath(projectId) + "/roles",
            new(organizationId, projectId), null, (wire, _) => wire.Rows.Page(new(Project: projectId), static row => new RoleSummary(row)), mutation: false);

    /// <summary>Builds exact project-role lookup by UUID.</summary>
    public static ManagementRequest<RoleSummary> GetProjectRole(string organizationId, string projectId, string roleId) =>
        ManagementRequest<RoleSummary>.Create<GetProjectRoleByIdV1Evidence>("infisical.get.v1.projects.roles.by.roleId",
            _ => ManagementWire.GetProjectRoleByIdV1(roleId), HttpMethod.Get,
            "/api/v1/projects/roles/" + ManagementJson.Escape(ManagementJson.UuidInput(roleId)), new(organizationId, projectId, roleId), null,
            (wire, _) => new RoleSummary(wire.Body, organizationId, projectId, roleId: roleId), mutation: false);

    /// <summary>Builds project-role lookup by native slug.</summary>
    public static ManagementRequest<RoleSummary> GetProjectRoleBySlug(string organizationId, string projectId, string roleSlug) =>
        ManagementRequest<RoleSummary>.Create<GetProjectRoleBySlugV1Evidence>("infisical.get.v1.projects.by.projectId.roles.slug.by.roleSlug",
            _ => ManagementWire.GetProjectRoleBySlugV1(projectId, roleSlug), HttpMethod.Get,
            ProjectPath(projectId) + "/roles/slug/" + ManagementJson.Escape(roleSlug), new(organizationId, projectId, roleSlug), null,
            (wire, _) => new RoleSummary(wire.Body, organizationId, projectId, slug: roleSlug), mutation: false);

    /// <summary>Builds exact project-role deletion with retained mutation evidence required at execution.</summary>
    public static ManagementRequest<RoleSummary> DeleteProjectRole(string organizationId, string projectId, string roleId) =>
        ManagementRequest<RoleSummary>.Create<DeleteProjectRoleV1Evidence>("infisical.delete.v1.projects.by.projectId.roles.by.roleId",
            _ => ManagementWire.DeleteProjectRoleV1(projectId, roleId), HttpMethod.Delete,
            ProjectPath(projectId) + "/roles/" + ManagementJson.Escape(roleId), new(organizationId, projectId, roleId), null,
            (wire, _) => new RoleSummary(wire.Body, organizationId, projectId, roleId: roleId));

    internal static string ProjectPath(string projectId) => "/api/v1/projects/" + ManagementJson.Escape(projectId);
    private static string EnvironmentPath(string projectId, string id) => ProjectPath(projectId) + "/environments/" + ManagementJson.Escape(id);
    private static string TagPath(string projectId, string id) => ProjectPath(projectId) + "/tags/" + ManagementJson.Escape(id);



    private static void EnvironmentFields(string? name, string? slug)
    {
        if (name is not null) ManagementJson.Text(name, 255);
        if (slug is not null) ManagementJson.Text(slug, 64);
    }

    private static void WriteEnvironment(Utf8JsonWriter writer, string? name, string? slug, double? position)
    {
        writer.WriteStartObject();
        if (name is not null) writer.WriteString("name", name);
        if (slug is not null) writer.WriteString("slug", slug);
        if (position is { } order) writer.WriteNumber("position", order);
        writer.WriteEndObject();
    }

    private static void WriteTag(Utf8JsonWriter writer, string slug, string color)
    {
        writer.WriteStartObject();
        writer.WriteString("slug", slug);
        writer.WriteString("color", color);
        writer.WriteEndObject();
    }
}
