using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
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
        if (string.IsNullOrWhiteSpace(Id)) throw new ManagementContractException(SecretErrorCode.Unknown);
        Description = ProjectWire.Text(row.Description);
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
    /// <summary>Gets description presence to distinguish omission from explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Description { get; }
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
        SoftDeletedAt = ProjectWire.Text(row.SoftDeletedAt);
        DeleteAfter = ProjectWire.Text(row.DeleteAfter);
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
    /// <summary>Gets soft-deletion timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> SoftDeletedAt { get; }
    /// <summary>Gets scheduled-deletion timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DeleteAfter { get; }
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
        Color = ProjectWire.Text(row.Color);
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
        Color = ProjectWire.Text(row.Color);
        CreatedAt = ProjectWire.Text(row.CreatedAt);
        UpdatedAt = ProjectWire.Text(row.UpdatedAt);
        CreatedBy = ProjectWire.Text(row.CreatedBy);
        CreatedByActorType = ProjectWire.Text(row.CreatedByActorType);
    }
    /// <summary>Gets the returned tag identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the native tag slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets returned tag name; endpoints that do not supply it leave it null.</summary>
    [JsonIgnore] public string? Name { get; }
    /// <summary>Gets color presence to distinguish omission from explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Color { get; }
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
        string path = ProjectWire.InventoryPath(typeName, includeRoles);
        return ManagementRequest<ManagementPage<ProjectSummary>>.Create<ListProjectsEvidence>(ManagementDescriptors.ProjectOperations.ListProjects,
            _ => ManagementWire.ListProjects(type: typeName, includeRoles: includeRoles is { } selectedRoles ? selectedRoles ? "true" : "false" : null, limit: null, offset: null), path,
            ProjectListTarget(organizationId, type, includeRoles), null,
            (wire, _) => wire.Rows.Page(new() { Organization = new(organizationId), Type = typeName },
                static row => new ProjectSummary(row)));
    }

    /// <summary>Builds independent inventory approval preserving omitted product and role-inclusion selectors.</summary>
    public static ManagementTarget ProjectListTarget(string organizationId,
        ProjectType? type = ProjectType.SecretManager, bool? includeRoles = false) =>
        ProjectWire.InventoryTarget(organizationId, type, includeRoles);

    /// <summary>Builds exact project lookup under the selected organization.</summary>
    public static ManagementRequest<ProjectSummary> GetProject(string organizationId, string projectId) =>
        ManagementRequest<ProjectSummary>.Create<GetProjectByIdEvidence>(ManagementDescriptors.ProjectOperations.GetProject,
            _ => ManagementWire.GetProjectById(projectId), ProjectPath(projectId),
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Type = "secret-manager", Id = projectId },
                static row => new ProjectSummary(row)));

    /// <summary>Builds project lookup by native slug with response correspondence checks.</summary>
    public static ManagementRequest<ProjectSummary> GetProjectBySlug(string organizationId, string projectSlug) =>
        ManagementRequest<ProjectSummary>.Create<GetProjectBySlugEvidence>(ManagementDescriptors.ProjectOperations.GetProjectBySlug,
            _ => ManagementWire.GetProjectBySlug(projectSlug),
            "/api/v1/projects/slug/" + ManagementJson.Escape(projectSlug),
            new(organizationId, resourceId: projectSlug), null,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Type = "secret-manager", Slug = projectSlug },
                static row => new ProjectSummary(row)));

    /// <summary>Builds secret-manager project creation with explicit protection/default-environment choices and optional fields.</summary>
    public static ManagementRequest<ProjectSummary> CreateProject(string organizationId, ProjectCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        creation.Validate();
        return ManagementRequest<ProjectSummary>.Create<CreateProjectEvidence>(ManagementDescriptors.ProjectOperations.CreateProject,
            body => ManagementWire.CreateProject(body!), "/api/v1/projects",
            ProjectWire.Intent(organizationId, null, resourceId: creation.Slug, creation.Write), creation.Write,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Type = "secret-manager", Slug = creation.Slug },
                static row => new ProjectSummary(row)));
    }

    /// <summary>Builds independent approval for the complete project creation body.</summary>
    public static ManagementTarget ProjectCreateTarget(string organizationId, ProjectCreation creation) =>
        ProjectWire.Approval(CreateProject(organizationId, creation));

    /// <summary>Retention and version inputs retain the explicit bounded integer subset; ignore values permit omitted or empty arrays.</summary>
    public static ManagementRequest<ProjectSummary> UpdateProject(string organizationId, string projectId, ProjectUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        update.Validate();
        return ManagementRequest<ProjectSummary>.Create<UpdateProjectEvidence>(ManagementDescriptors.ProjectOperations.UpdateProject,
            body => ManagementWire.UpdateProject(projectId, body!), ProjectPath(projectId),
            ProjectWire.Intent(organizationId, projectId, null, update.Write), update.Write,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Type = "secret-manager", Id = projectId },
                static row => new ProjectSummary(row)));
    }

    /// <summary>Builds independent approval for the complete project update; omitted fields and explicit empty ignore lists differ.</summary>
    public static ManagementTarget ProjectUpdateTarget(string organizationId, string projectId, ProjectUpdate update) =>
        ProjectWire.Approval(UpdateProject(organizationId, projectId, update));

    /// <summary>Builds project deletion; retain the caller receipt during cancellation or uncertain execution.</summary>
    public static ManagementRequest<ProjectSummary> DeleteProject(string organizationId, string projectId) =>
        ManagementRequest<ProjectSummary>.Create<DeleteProjectEvidence>(ManagementDescriptors.ProjectOperations.DeleteProject,
            _ => ManagementWire.DeleteProject(projectId, hardDelete: null), ProjectPath(projectId),
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Single(new() { Organization = new(organizationId), Type = "secret-manager", Id = projectId },
                static row => new ProjectSummary(row)));

    /// <summary>Builds environment creation; optional numeric position is preserved without integer truncation.</summary>
    public static ManagementRequest<ProjectEnvironment> CreateEnvironment(string organizationId, string projectId,
        string name, string slug, double? position = null)
    {
        if (name is null || slug is null) throw new ArgumentException("An environment name and slug are required.");
        ProjectWire.EnvironmentFields(name, slug);
        ProjectWire.Position(position, create: true);
        void Write(Utf8JsonWriter writer) => ProjectWire.WriteEnvironment(writer, name, slug, position);
        return ManagementRequest<ProjectEnvironment>.Create<CreateEnvironmentEvidence>(ManagementDescriptors.ProjectOperations.CreateEnvironment,
            body => ManagementWire.CreateEnvironment(projectId, body!),
            ProjectPath(projectId) + "/environments", ProjectWire.Intent(organizationId, projectId, resourceId: slug, Write),
            Write,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Slug = slug },
                static row => new ProjectEnvironment(row)));
    }

    /// <summary>Builds independent approval for exact environment creation fields.</summary>
    public static ManagementTarget EnvironmentCreateTarget(string organizationId, string projectId,
        string name, string slug, double? position = null) =>
        ProjectWire.Approval(CreateEnvironment(organizationId, projectId, name, slug, position));

    /// <summary>Builds exact environment lookup by identifier.</summary>
    public static ManagementRequest<ProjectEnvironment> GetEnvironment(string organizationId, string projectId, string environmentId) =>
        ManagementRequest<ProjectEnvironment>.Create<GetEnvironmentByIdEvidence>(ManagementDescriptors.ProjectOperations.GetEnvironment,
            _ => ManagementWire.GetEnvironmentById(envId: environmentId, projectId),
            ProjectWire.EnvironmentPath(projectId, id: environmentId), new(organizationId, projectId, resourceId: environmentId), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = environmentId },
                static row => new ProjectEnvironment(row)));

    /// <summary>Builds exact environment lookup by native slug.</summary>
    public static ManagementRequest<ProjectEnvironment> GetEnvironmentBySlug(string organizationId, string projectId, string slug) =>
        ManagementRequest<ProjectEnvironment>.Create<GetEnvironmentBySlugEvidence>(ManagementDescriptors.ProjectOperations.GetEnvironmentBySlug,
            _ => ManagementWire.GetEnvironmentBySlug(projectId, envSlug: slug),
            ProjectPath(projectId) + "/environments/slug/" + ManagementJson.Escape(slug),
            new(organizationId, projectId, resourceId: slug), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Slug = slug },
                static row => new ProjectEnvironment(row)));

    /// <summary>Builds environment change; null fields omit changes and an entirely empty change is invalid.</summary>
    public static ManagementRequest<ProjectEnvironment> UpdateEnvironment(string organizationId, string projectId,
        string environmentId, string? name = null, string? slug = null, double? position = null)
    {
        ProjectWire.EnvironmentFields(name, slug);
        ProjectWire.Position(position, create: false);
        if (name is null && slug is null && position is null) throw new ArgumentException("An environment change is required.");
        void Write(Utf8JsonWriter writer) => ProjectWire.WriteEnvironment(writer, name, slug, position);
        return ManagementRequest<ProjectEnvironment>.Create<UpdateEnvironmentEvidence>(ManagementDescriptors.ProjectOperations.UpdateEnvironment,
            body => ManagementWire.UpdateEnvironment(projectId, id: environmentId, body!),
            ProjectWire.EnvironmentPath(projectId, id: environmentId), ProjectWire.Intent(organizationId, projectId, resourceId: environmentId, Write),
            Write,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = environmentId },
                static row => new ProjectEnvironment(row)));
    }

    /// <summary>Builds independent approval for the complete selected environment update.</summary>
    public static ManagementTarget EnvironmentUpdateTarget(string organizationId, string projectId,
        string environmentId, string? name = null, string? slug = null, double? position = null) =>
        ProjectWire.Approval(UpdateEnvironment(organizationId, projectId, environmentId, name, slug, position));

    /// <summary>Builds explicit hard or soft environment deletion; default is soft and execution requires a fresh receipt.</summary>
    public static ManagementRequest<ProjectEnvironment> DeleteEnvironment(string organizationId, string projectId,
        string environmentId, bool permanently = false) =>
        ManagementRequest<ProjectEnvironment>.Create<DeleteEnvironmentEvidence>(ManagementDescriptors.ProjectOperations.DeleteEnvironment,
            _ => ManagementWire.DeleteEnvironment(projectId, id: environmentId, hardDelete: permanently ? "true" : "false"),
            ProjectWire.EnvironmentPath(projectId, id: environmentId) + "?hardDelete=" + (permanently ? "true" : "false"),
            new(organizationId, projectId, resourceId: environmentId, secondaryId: permanently ? "hard-delete" : "soft-delete"), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = environmentId },
                static row => new ProjectEnvironment(row)));

    /// <summary>Builds explicit restoration of one environment; construction performs no remote recovery.</summary>
    public static ManagementRequest<ProjectEnvironment> RestoreEnvironment(string organizationId, string projectId, string environmentId) =>
        ManagementRequest<ProjectEnvironment>.Create<RestoreEnvironmentEvidence>(ManagementDescriptors.ProjectOperations.RestoreEnvironment,
            _ => ManagementWire.RestoreEnvironment(projectId, id: environmentId),
            ProjectWire.EnvironmentPath(projectId, id: environmentId) + "/restore", new(organizationId, projectId, resourceId: environmentId), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = environmentId },
                static row => new ProjectEnvironment(row)));

    /// <summary>Builds bounded unpaged tag inventory.</summary>
    public static ManagementRequest<ManagementPage<ProjectTag>> ListTags(string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<ProjectTag>>.Create<ListSecretTagsEvidence>(ManagementDescriptors.ProjectOperations.ListTags,
            _ => ManagementWire.ListSecretTags(projectId), ProjectPath(projectId) + "/tags",
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Page(new() { Project = new(projectId) },
                static row => new ProjectTag(row)));

    /// <summary>Builds exact tag inspection by identifier.</summary>
    public static ManagementRequest<ProjectTag> GetTag(string organizationId, string projectId, string tagId) =>
        ManagementRequest<ProjectTag>.Create<GetSecretTagByIdEvidence>(ManagementDescriptors.ProjectOperations.GetTag,
            _ => ManagementWire.GetSecretTagById(projectId, tagId), ProjectWire.TagPath(projectId, id: tagId),
            new(organizationId, projectId, resourceId: tagId), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = tagId },
                static row => new ProjectTag(row)));

    /// <summary>Builds exact tag inspection by native slug.</summary>
    public static ManagementRequest<ProjectTag> GetTagBySlug(string organizationId, string projectId, string slug) =>
        ManagementRequest<ProjectTag>.Create<GetSecretTagBySlugEvidence>(ManagementDescriptors.ProjectOperations.GetTagBySlug,
            _ => ManagementWire.GetSecretTagBySlug(projectId, tagSlug: slug),
            ProjectPath(projectId) + "/tags/slug/" + ManagementJson.Escape(slug), new(organizationId, projectId, resourceId: slug), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Slug = slug },
                static row => new ProjectTag(row)));

    /// <summary>Builds tag creation with explicit slug and color.</summary>
    public static ManagementRequest<ProjectTag> CreateTag(string organizationId, string projectId, string slug, string color)
    {
        ManagementJson.Text(slug, 64);
        ManagementJson.Text(color, 64);
        void Write(Utf8JsonWriter writer) => ProjectWire.WriteTag(writer, slug, color);
        return ManagementRequest<ProjectTag>.Create<CreateSecretTagEvidence>(ManagementDescriptors.ProjectOperations.CreateTag,
            body => ManagementWire.CreateSecretTag(projectId, body!), ProjectPath(projectId) + "/tags",
            ProjectWire.Intent(organizationId, projectId, resourceId: slug, Write), Write,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Slug = slug },
                static row => new ProjectTag(row)));
    }

    /// <summary>Builds tag update with explicit replacement slug and color.</summary>
    public static ManagementRequest<ProjectTag> UpdateTag(string organizationId, string projectId, string tagId, string slug, string color)
    {
        ManagementJson.Text(slug, 64);
        ManagementJson.Text(color, 64);
        void Write(Utf8JsonWriter writer) => ProjectWire.WriteTag(writer, slug, color);
        return ManagementRequest<ProjectTag>.Create<UpdateSecretTagEvidence>(ManagementDescriptors.ProjectOperations.UpdateTag,
            body => ManagementWire.UpdateSecretTag(projectId, tagId, body!), ProjectWire.TagPath(projectId, id: tagId),
            ProjectWire.Intent(organizationId, projectId, resourceId: tagId, Write), Write,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = tagId },
                static row => new ProjectTag(row)));
    }

    /// <summary>Builds independent approval for exact tag creation fields.</summary>
    public static ManagementTarget TagCreateTarget(string organizationId, string projectId, string slug, string color) =>
        ProjectWire.Approval(CreateTag(organizationId, projectId, slug, color));

    /// <summary>Builds independent approval for the selected tag and complete update body.</summary>
    public static ManagementTarget TagUpdateTarget(string organizationId, string projectId, string tagId, string slug, string color) =>
        ProjectWire.Approval(UpdateTag(organizationId, projectId, tagId, slug, color));

    /// <summary>Builds exact tag deletion; does not delete tagged secrets.</summary>
    public static ManagementRequest<ProjectTag> DeleteTag(string organizationId, string projectId, string tagId) =>
        ManagementRequest<ProjectTag>.Create<DeleteSecretTagEvidence>(ManagementDescriptors.ProjectOperations.DeleteTag,
            _ => ManagementWire.DeleteSecretTag(projectId, tagId), ProjectWire.TagPath(projectId, id: tagId),
            new(organizationId, projectId, resourceId: tagId), null,
            (wire, _) => wire.Rows.Single(new() { Project = new(projectId), Id = tagId },
                static row => new ProjectTag(row)));

    /// <summary>Builds bounded project-role inventory; metadata is not an effective-permission decision.</summary>
    public static ManagementRequest<ManagementPage<RoleSummary>> ListProjectRoles(string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<RoleSummary>>.Create<ListProjectRolesV1Evidence>(ManagementDescriptors.ProjectOperations.ListProjectRoles,
            _ => ManagementWire.ListProjectRolesV1(projectId), ProjectPath(projectId) + "/roles",
            new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Page(new() { Project = new(projectId) },
                static row => new RoleSummary(row)));

    /// <summary>Builds exact project-role lookup by UUID.</summary>
    public static ManagementRequest<RoleSummary> GetProjectRole(string organizationId, string projectId, string roleId)
    {
        ManagementJson.Text(projectId);
        return ManagementRequest<RoleSummary>.Create<GetProjectRoleByIdV1Evidence>(ManagementDescriptors.ProjectOperations.GetProjectRole,
            _ => ManagementWire.GetProjectRoleByIdV1(roleId),
            "/api/v1/projects/roles/" + ManagementJson.Escape(ManagementJson.UuidInput(roleId)), new(organizationId, projectId, resourceId: roleId), null,
            (wire, _) => new RoleSummary(wire.Body, org: organizationId, project: projectId, roleId));
    }

    /// <summary>Builds project-role lookup by native slug.</summary>
    public static ManagementRequest<RoleSummary> GetProjectRoleBySlug(string organizationId, string projectId, string roleSlug) =>
        ManagementRequest<RoleSummary>.Create<GetProjectRoleBySlugV1Evidence>(ManagementDescriptors.ProjectOperations.GetProjectRoleBySlug,
            _ => ManagementWire.GetProjectRoleBySlugV1(projectId, roleSlug),
            ProjectPath(projectId) + "/roles/slug/" + ManagementJson.Escape(roleSlug), new(organizationId, projectId, resourceId: roleSlug), null,
            (wire, _) => new RoleSummary(wire.Body, org: organizationId, project: projectId, slug: roleSlug));

    /// <summary>Builds exact project-role deletion with retained mutation evidence required at execution.</summary>
    public static ManagementRequest<RoleSummary> DeleteProjectRole(string organizationId, string projectId, string roleId) =>
        ManagementRequest<RoleSummary>.Create<DeleteProjectRoleV1Evidence>(ManagementDescriptors.ProjectOperations.DeleteProjectRole,
            _ => ManagementWire.DeleteProjectRoleV1(projectId, roleId),
            ProjectPath(projectId) + "/roles/" + ManagementJson.Escape(roleId), new(organizationId, projectId, resourceId: roleId), null,
            (wire, _) => new RoleSummary(wire.Body, org: organizationId, project: projectId, roleId));

    internal static string ProjectPath(string projectId) => "/api/v1/projects/" + ManagementJson.Escape(projectId);
}
