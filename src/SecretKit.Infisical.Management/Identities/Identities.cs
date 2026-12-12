using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A bounded key/value entry supplied as identity metadata, not authentication material.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "The native identity metadata entry is an attribute, not a CLR custom attribute.")]
public sealed class IdentityAttribute
{
    /// <summary>Validates and captures one metadata pair without contacting the provider.</summary>
    public IdentityAttribute(string key, string value)
    {
        ManagementJson.Text(key, 255);
        ManagementJson.Text(value, 4096);
        Key = key;
        Value = value;
    }
    internal static IdentityAttribute[]? Copy(IReadOnlyList<IdentityAttribute>? metadata)
    {
        if (metadata is null) return null;
        var copy = metadata.Take(101).ToArray();
        if (copy.Length > 100 || copy.Any(item => item is null))
            throw new ArgumentException("Invalid identity metadata budget.");
        return copy;
    }

    internal static void Write(Utf8JsonWriter writer, IdentityAttribute[]? entries)
    {
        if (entries is null) return;
        writer.WriteStartArray("metadata");
        foreach (var item in entries)
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "key", value: item.Key);
            writer.WriteString(propertyName: "value", item.Value);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }

    /// <summary>Gets the protected metadata key.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>Gets the protected metadata value; exclude it from diagnostics.</summary>
    [JsonIgnore] public string Value { get; }
    /// <summary>Returns a marker without the key or value.</summary>
    public override string ToString() => "[IdentityAttribute]";
}

/// <summary>Identity metadata projection, not authentication material or permission evidence.</summary>
public sealed partial class IdentitySummary
{
    internal IdentitySummary(CreateProjectMachineIdentityResultIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        OrganizationId = IdentityMetadataWire.TextField(row.OrgId);
        ProjectId = IdentityMetadataWire.TextField(row.ProjectId);
        CreatedAt = IdentityMetadataWire.TextField(row.CreatedAt);
        UpdatedAt = IdentityMetadataWire.TextField(row.UpdatedAt);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
        ActiveLockoutAuthMethods = IdentityMetadataWire.Array(row.ActiveLockoutAuthMethods, IdentityMetadataWire.Checked);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods, IdentityMetadataWire.Checked);
        Metadata = IdentityMetadataWire.Array(row.Metadata, static v => new IdentityMetadataEntry(v.Id, v.Key, v.Value));
    }

    internal IdentitySummary(CreateMachineIdentityResultIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        AuthMethod = IdentityMetadataWire.TextField(row.AuthMethod);
        CreatedAt = IdentityMetadataWire.TextField(row.CreatedAt);
        UpdatedAt = IdentityMetadataWire.TextField(row.UpdatedAt);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
        OrganizationId = IdentityMetadataWire.TextField(row.OrgId);
        ProjectId = IdentityMetadataWire.TextField(row.ProjectId);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods, IdentityMetadataWire.Checked);
        Metadata = IdentityMetadataWire.Array(row.Metadata, static v => new IdentityMetadataEntry(v.Id, v.Key, v.Value));
    }

    internal IdentitySummary(ListMachineIdentitiesResultIdentitiesItemIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods, IdentityMetadataWire.Checked);
    }

    internal IdentitySummary(GetMachineIdentityByIdResultIdentityIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
        OrganizationId = IdentityMetadataWire.TextField(row.OrgId);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods, IdentityMetadataWire.Checked);
        ActiveLockoutAuthMethods = IdentityMetadataWire.Array(row.ActiveLockoutAuthMethods, IdentityMetadataWire.Checked);
    }

    internal IdentitySummary(UpdateMachineIdentityResultIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        OrganizationId = IdentityMetadataWire.TextField(row.OrgId);
        ProjectId = IdentityMetadataWire.TextField(row.ProjectId);
        AuthMethod = IdentityMetadataWire.TextField(row.AuthMethod);
        CreatedAt = IdentityMetadataWire.TextField(row.CreatedAt);
        UpdatedAt = IdentityMetadataWire.TextField(row.UpdatedAt);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
        Metadata = IdentityMetadataWire.Array(row.Metadata, static v => new IdentityMetadataEntry(v.Id, v.Key, v.Value));
    }

    internal IdentitySummary(DeleteMachineIdentityResultIdentity row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Name = IdentityMetadataWire.Checked(row.Name);
        OrganizationId = IdentityMetadataWire.TextField(row.OrgId);
        ProjectId = IdentityMetadataWire.TextField(row.ProjectId);
        AuthMethod = IdentityMetadataWire.TextField(row.AuthMethod);
        CreatedAt = IdentityMetadataWire.TextField(row.CreatedAt);
        UpdatedAt = IdentityMetadataWire.TextField(row.UpdatedAt);
        HasDeleteProtection = IdentityMetadataWire.AsField(row.HasDeleteProtection);
    }

    internal IdentitySummary(ListMachineIdentitiesResultIdentitiesItem row) : this(row.Identity)
    {
        Membership = IdentityField<IdentityMembershipMetadata>.Present(new(row.Id, identity: row.IdentityId, created: row.CreatedAt, updated: row.UpdatedAt,
            row.Role, row.RoleId, method: row.LastLoginAuthMethod, login: row.LastLoginTime, row.CustomRole));
    }

    internal IdentitySummary(GetMachineIdentityByIdResultIdentity row) : this(row.Identity)
    {
        Metadata = IdentityMetadataWire.Array(row.Metadata, static v => new IdentityMetadataEntry(v.Id, v.Key, v.Value, nonempty: true));
        Membership = IdentityField<IdentityMembershipMetadata>.Present(new(row.Id, identity: row.IdentityId, created: row.CreatedAt, updated: row.UpdatedAt,
            row.Role, row.RoleId, method: row.LastLoginAuthMethod, login: row.LastLoginTime, row.CustomRole));
    }

    /// <summary>Gets the returned identity identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned display name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets returned organization presence without substituting the request coordinate.</summary>
    [JsonIgnore] public IdentityField<string> OrganizationId { get; }
    /// <summary>Gets project presence, preserving omission and explicit null.</summary>
    [JsonIgnore] public IdentityField<string> ProjectId { get; }
    /// <summary>Gets the optional singular authentication-method metadata, including explicit null.</summary>
    [JsonIgnore] public IdentityField<string> AuthMethod { get; }
    /// <summary>Gets returned authentication methods when present; metadata does not prove login capability.</summary>
    [JsonIgnore] public IdentityField<IReadOnlyList<string>> AuthMethods { get; }
    /// <summary>Gets returned locked-out methods when present, not an inferred lockout policy.</summary>
    [JsonIgnore] public IdentityField<IReadOnlyList<string>> ActiveLockoutAuthMethods { get; }
    /// <summary>Gets returned deletion-protection metadata when present.</summary>
    [JsonIgnore] public IdentityField<bool> HasDeleteProtection { get; }
    /// <summary>Gets returned creation time when present, without inventing a timestamp.</summary>
    [JsonIgnore] public IdentityField<string> CreatedAt { get; }
    /// <summary>Gets returned update time when present.</summary>
    [JsonIgnore] public IdentityField<string> UpdatedAt { get; }
    /// <summary>Gets returned metadata entries when present; absence differs from an empty collection.</summary>
    [JsonIgnore] public IdentityField<IReadOnlyList<IdentityMetadataEntry>> Metadata { get; }
    /// <summary>Gets outer membership metadata when returned, distinct from identity fields.</summary>
    [JsonIgnore] public IdentityField<IdentityMembershipMetadata> Membership { get; }
    /// <summary>Returns a marker without identity metadata.</summary>
    public override string ToString() => "[IdentitySummary]";
}

/// <summary>Organization metadata returned for the selected identity; does not establish token-to-principal binding.</summary>
public sealed class IdentityOrganization
{
    internal IdentityOrganization(GetMachineIdentityDetailsResultIdentityDetails row)
    {
        Id = IdentityMetadataWire.Checked(row.Organization.Id);
        Name = IdentityMetadataWire.Checked(row.Organization.Name);
        Slug = IdentityMetadataWire.Checked(row.Organization.Slug);
    }
    /// <summary>Gets the returned organization identifier matched to the selection.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the organization display name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native organization slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Returns a marker without organization coordinates.</summary>
    public override string ToString() => "[IdentityOrganization]";
}

/// <summary>Constructs disposable identity requests; execution requires independently approved grants and selected credentials.</summary>
public static class IdentityOperations
{
    /// <summary>Builds an organization identity-list request; count evidence may mark the unpaged result incomplete.</summary>
    public static ManagementRequest<ManagementPage<IdentitySummary>> ListOrganizationIdentities(string organizationId) =>
        ManagementRequest<ManagementPage<IdentitySummary>>.Create<ListMachineIdentitiesEvidence>(ManagementDescriptors.IdentityOperations.ListOrganizationIdentities,
            _ => ManagementWire.ListMachineIdentities(organizationId),
            "/api/v1/identities?orgId=" + ManagementJson.Escape(organizationId), new(organizationId), null,
            (wire, _) => wire.Body.Page(new() { Org = new(organizationId), Mode = IdentityRowMode.Listed },
                static row => new IdentitySummary(row)));

    /// <summary>Builds an exact organization identity lookup request with membership correspondence checks.</summary>
    public static ManagementRequest<IdentitySummary> GetOrganizationIdentity(string organizationId, string identityId) =>
        ManagementRequest<IdentitySummary>.Create<GetMachineIdentityByIdEvidence>(ManagementDescriptors.IdentityOperations.GetOrganizationIdentity,
            _ => ManagementWire.GetMachineIdentityById(identityId), "/api/v1/identities/" + ManagementJson.Escape(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Id = new(identityId), Mode = IdentityRowMode.Detail },
                static row => new IdentitySummary(row)));

    /// <summary>Builds organization identity creation with copied optional metadata; null omits metadata.</summary>
    public static ManagementRequest<IdentitySummary> CreateOrganizationIdentity(string organizationId, string name,
        string role, bool deleteProtection = false, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        IdentityChange<CreateMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.CreateOrganizationIdentity, new() { Org = new(organizationId) }, name, role, deleteProtection, metadata,
            body => ManagementWire.CreateMachineIdentity(body!), (wire, selection) => wire.Body.Single(selection, static row => new IdentitySummary(row)));

    /// <summary>Builds an organization identity change; null omits a field while empty metadata explicitly replaces it.</summary>
    public static ManagementRequest<IdentitySummary> UpdateOrganizationIdentity(string organizationId, string identityId,
        string? name = null, string? role = null, bool? deleteProtection = null, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        IdentityChange<UpdateMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.UpdateOrganizationIdentity,
            new() { Org = new(organizationId), Id = new(identityId) },
            name, role, deleteProtection, metadata,
            body => ManagementWire.UpdateMachineIdentity(identityId, body!), (wire, selection) => wire.Body.Single(selection, static row => new IdentitySummary(row)));

    /// <summary>Independently approved complete organization identity creation body.</summary>
    public static ManagementTarget OrganizationIdentityCreateTarget(string organizationId, string name,
        string role, bool deleteProtection = false, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        MembershipRoleWire.Intent(organizationId, null, resourceId: name,
            IdentityChangeBody(new() { Org = new(organizationId) }, name, role, deleteProtection, metadata));

    /// <summary>Independently approved complete change, preserving omitted fields and empty metadata.</summary>
    public static ManagementTarget OrganizationIdentityUpdateTarget(string organizationId, string identityId,
        string? name = null, string? role = null, bool? deleteProtection = null, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        MembershipRoleWire.Intent(organizationId, null, resourceId: identityId ?? throw new ArgumentNullException(nameof(identityId)),
            IdentityChangeBody(new() { Org = new(organizationId), Id = new(identityId) }, name, role, deleteProtection, metadata));

    /// <summary>Builds deletion of one organization identity; retain a client receipt across uncertain execution.</summary>
    public static ManagementRequest<IdentitySummary> DeleteOrganizationIdentity(string organizationId, string identityId) =>
        ManagementRequest<IdentitySummary>.Create<DeleteMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.DeleteOrganizationIdentity,
            _ => ManagementWire.DeleteMachineIdentity(identityId), "/api/v1/identities/" + ManagementJson.Escape(identityId), new(organizationId, resourceId: identityId), null,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Id = new(identityId) },
                static row => new IdentitySummary(row)));

    /// <summary>Builds the selected identity organization lookup; returned metadata is not principal attestation.</summary>
    public static ManagementRequest<IdentityOrganization> GetSelectedIdentityOrganization(string organizationId) =>
        ManagementRequest<IdentityOrganization>.Create<GetMachineIdentityDetailsEvidence>(ManagementDescriptors.IdentityOperations.GetSelectedIdentityOrganization,
            _ => ManagementWire.GetMachineIdentityDetails(), "/api/v1/identities/details", new(organizationId), null,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Mode = IdentityRowMode.Organization },
                static row => new IdentityOrganization(row)));

    /// <summary>Builds a bounded project identity inventory request with exact paging and optional search intent.</summary>
    public static ManagementRequest<ManagementPage<IdentitySummary>> ListProjectIdentities(string organizationId,
        string projectId, int offset = 0, int limit = 100, string? search = null)
    {
        string query = ProjectIdentityQuery(offset, limit, search);
        return ManagementRequest<ManagementPage<IdentitySummary>>.Create<ListProjectMachineIdentitiesEvidence>(ManagementDescriptors.IdentityOperations.ListProjectIdentities,
            _ => ManagementWire.ListProjectMachineIdentities(projectId, offset: offset.ToString(CultureInfo.InvariantCulture), limit: limit.ToString(CultureInfo.InvariantCulture), search), ProjectOperations.ProjectPath(projectId) + "/identities?" + query,
            InventorySelectorWire.Intent(organizationId, projectId, query), null,
            (wire, _) => wire.Body.Page(new() { Org = new(organizationId), Project = new(projectId) },
                static row => new IdentitySummary(row), offset, limit), reader: new ListProjectMachineIdentitiesEvidence.Reader(offset, limit));
    }

    /// <summary>Independently selected complete inventory intent, including paging and omitted search.</summary>
    public static ManagementTarget ProjectIdentityListTarget(string organizationId, string projectId,
        int offset = 0, int limit = 100, string? search = null) =>
        InventorySelectorWire.Intent(organizationId, projectId: new ProjectId(projectId).Value,
            query: ProjectIdentityQuery(offset, limit, search));

    private static string ProjectIdentityQuery(int offset, int limit, string? search)
    {
        string query = ManagementJson.Paging(offset, limit);
        if (search is not null) query += "&search=" + InventorySelectorWire.Escape(search);
        return query;
    }

    /// <summary>Builds a lookup for the exact project identity, not an organization-wide fallback.</summary>
    public static ManagementRequest<IdentitySummary> GetProjectIdentity(string organizationId, string projectId, string identityId) =>
        ManagementRequest<IdentitySummary>.Create<GetProjectMachineIdentityByIdEvidence>(ManagementDescriptors.IdentityOperations.GetProjectIdentity,
            _ => ManagementWire.GetProjectMachineIdentityById(projectId, identityId), IdentityPath(project: projectId, identity: identityId), new(organizationId, projectId, resourceId: identityId), null,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Project = new(projectId), Id = new(identityId) },
                static row => new IdentitySummary(row)));

    /// <summary>Builds project identity creation; null roles or metadata omit those fields, while empty collections are explicit.</summary>
    public static ManagementRequest<IdentitySummary> CreateProjectIdentity(string organizationId, string projectId,
        string name, IReadOnlyList<MembershipRole>? roles = null, bool deleteProtection = false,
        IReadOnlyList<IdentityAttribute>? metadata = null)
    {
        Action<Utf8JsonWriter> write = ProjectIdentityCreateBody(name, roles, deleteProtection, metadata);
        return ManagementRequest<IdentitySummary>.Create<CreateProjectMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.CreateProjectIdentity,
            body => ManagementWire.CreateProjectMachineIdentity(projectId, body!),
            ProjectOperations.ProjectPath(projectId) + "/identities", MembershipRoleWire.Intent(organizationId, projectId, resourceId: name, write), write,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Project = new(projectId) },
                static row => new IdentitySummary(row)));
    }

    /// <summary>Complete independently approved project identity creation fields.</summary>
    public static ManagementTarget ProjectIdentityCreateTarget(string organizationId, string projectId,
        string name, IReadOnlyList<MembershipRole>? roles = null, bool deleteProtection = false,
        IReadOnlyList<IdentityAttribute>? metadata = null) =>
        MembershipRoleWire.Intent(organizationId, projectId: new ProjectId(projectId).Value, resourceId: name,
            ProjectIdentityCreateBody(name, roles, deleteProtection, metadata));

    private static Action<Utf8JsonWriter> ProjectIdentityCreateBody(string name, IReadOnlyList<MembershipRole>? roles,
        bool deleteProtection, IReadOnlyList<IdentityAttribute>? metadata)
    {
        ManagementJson.Text(name, 255);
        MembershipRole[]? roleCopy = roles is null ? null : MembershipRole.Copy(roles, allowEmpty: true);
        var copy = IdentityAttribute.Copy(metadata);
        return writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "name", value: name);
            writer.WriteBoolean("hasDeleteProtection", deleteProtection);
            IdentityAttribute.Write(writer, copy);
            if (roleCopy is not null) MembershipRole.Write(writer, roleCopy);
            writer.WriteEndObject();
        };
    }

    /// <summary>Builds a project identity change preserving omitted fields and explicit empty metadata.</summary>
    public static ManagementRequest<IdentitySummary> UpdateProjectIdentity(string organizationId, string projectId,
        string identityId, string? name = null, bool? deleteProtection = null, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        IdentityChange<UpdateProjectMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.UpdateProjectIdentity,
            new() { Org = new(organizationId), Project = new(projectId), Id = new(identityId) }, name, null, deleteProtection, metadata,
            body => ManagementWire.UpdateProjectMachineIdentity(projectId, identityId, body!), (wire, selection) => wire.Body.Single(selection, static row => new IdentitySummary(row)));

    /// <summary>Independently approved complete project identity change.</summary>
    public static ManagementTarget ProjectIdentityUpdateTarget(string organizationId, string projectId,
        string identityId, string? name = null, bool? deleteProtection = null, IReadOnlyList<IdentityAttribute>? metadata = null) =>
        MembershipRoleWire.Intent(organizationId, projectId, resourceId: identityId,
            IdentityChangeBody(new() { Org = new(organizationId), Project = new(projectId), Id = new(identityId) }, name, null, deleteProtection, metadata));

    /// <summary>Builds deletion of the exact project identity; execution requires a fresh mutation receipt.</summary>
    public static ManagementRequest<IdentitySummary> DeleteProjectIdentity(string organizationId, string projectId, string identityId) =>
        ManagementRequest<IdentitySummary>.Create<DeleteProjectMachineIdentityEvidence>(ManagementDescriptors.IdentityOperations.DeleteProjectIdentity,
            _ => ManagementWire.DeleteProjectMachineIdentity(projectId, identityId), IdentityPath(project: projectId, identity: identityId), new(organizationId, projectId, resourceId: identityId), null,
            (wire, _) => wire.Body.Single(new() { Org = new(organizationId), Project = new(projectId), Id = new(identityId) },
                static row => new IdentitySummary(row)));

    private static ManagementRequest<IdentitySummary> IdentityChange<TWire>(ManagementDescriptor<IdentitySummary, TWire> descriptor, IdentitySelection selection,
        string? name, string? role, bool? deleteProtection, IReadOnlyList<IdentityAttribute>? metadata,
        Func<HttpContent?, HttpRequestMessage> build, Func<TWire, IdentitySelection, IdentitySummary> projectRow) where TWire : class, IWireResponse
    {
        string? project = selection.Project?.Value;
        string? identity = selection.Id?.Value;
        Action<Utf8JsonWriter> write = IdentityChangeBody(selection, name, role, deleteProtection, metadata);
        string path = project is null ? "/api/v1/identities" : ProjectOperations.ProjectPath(project) + "/identities";
        return ManagementRequest<IdentitySummary>.Create<TWire>(descriptor, build,
            path + (identity is null ? "" : "/" + ManagementJson.Escape(identity)),
            MembershipRoleWire.Intent(organizationId: selection.Org.Value, projectId: project, resourceId: identity ?? name!, write), write,
            (wire, _) => projectRow(wire, selection));
    }

    private static Action<Utf8JsonWriter> IdentityChangeBody(IdentitySelection selection,
        string? name, string? role, bool? deleteProtection, IReadOnlyList<IdentityAttribute>? metadata)
    {
        if (name is not null) ManagementJson.Text(name, 255);
        if (role is not null) ManagementJson.Text(role, 255);
        if (selection.Id is null && (name is null || role is null))
            throw new ArgumentException("An organization identity name and role are required for creation.");
        if (name is null && role is null && deleteProtection is null && metadata is null)
            throw new ArgumentException("An identity change is required.");
        var copy = IdentityAttribute.Copy(metadata);
        return writer => WriteIdentity(writer, selection, name, role, deleteProtection, copy);
    }

    private static void WriteIdentity(Utf8JsonWriter writer, IdentitySelection selection, string? name,
        string? role, bool? deleteProtection, IdentityAttribute[]? metadata)
    {
        writer.WriteStartObject();
        if (selection.Project is null && selection.Id is null) writer.WriteString(propertyName: "organizationId", selection.Org.Value);
        if (name is not null) writer.WriteString(propertyName: "name", value: name);
        if (role is not null) writer.WriteString(propertyName: "role", value: role);
        if (deleteProtection is { } protect) writer.WriteBoolean("hasDeleteProtection", protect);
        IdentityAttribute.Write(writer, metadata);
        writer.WriteEndObject();
    }

    private static string IdentityPath(string project, string identity) =>
        ProjectOperations.ProjectPath(project) + "/identities/" + ManagementJson.Escape(identity);
}
