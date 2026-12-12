using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native project product discriminators; selection does not establish product entitlement.</summary>
public enum ProjectType
{
    /// <summary>Secret-management project.</summary>
    SecretManager,
    /// <summary>Certificate-management project.</summary>
    CertificateManager,
    /// <summary>Key-management project.</summary>
    Kms,
    /// <summary>Secret-scanning project.</summary>
    SecretScanning,
    /// <summary>Privileged-access-management project.</summary>
    Pam,
    /// <summary>Agent Vault project.</summary>
    AgentVault
}

/// <summary>Returned field presence, including explicit null. Values never participate in implicit serialization.</summary>
public readonly struct ProjectField<T> where T : notnull
{
    private readonly T? _value;
    private ProjectField(T? value, bool isNull)
    {
        _value = value;
        IsPresent = true;
        IsNull = isNull;
    }
    /// <summary>Gets whether the response included this field; false differs from explicit null.</summary>
    public bool IsPresent { get; }
    /// <summary>Gets whether the included field was explicitly null.</summary>
    public bool IsNull { get; }
    /// <summary>Gets the returned value; throws for absence or explicit null.</summary>
    [JsonIgnore]
    public T Value => IsPresent && !IsNull
        ? _value! : throw new InvalidOperationException("The project field has no value.");
    internal static ProjectField<T> Present(T value) => new(value, isNull: false);
    internal static ProjectField<T> Null() => new(default, isNull: true);
    /// <summary>Returns a marker without exporting the field value.</summary>
    public override string ToString() => "[ProjectField]";
}

/// <summary>Project-embedded environment coordinates, not the richer environment endpoint schema.</summary>
public sealed class ProjectEnvironmentReference
{
    internal ProjectEnvironmentReference(CreateProjectPublicRowEnvironmentsItem row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
    }
    /// <summary>Gets the returned embedded environment identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned embedded environment name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native environment slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Returns a marker without environment coordinates.</summary>
    public override string ToString() => "[ProjectEnvironmentReference]";
}

/// <summary>Known actor kinds returned for soft-deleted environments.</summary>
public enum ProjectDeletedByType { /** <summary>A user performed the deletion.</summary> */ User, /** <summary>A machine identity performed the deletion.</summary> */ Identity }

/// <summary>Returned deletion actor metadata; optional fields depend on the native actor kind.</summary>
public sealed class ProjectDeletedBy
{
    internal ProjectDeletedBy(CreateProjectPublicRowDeletedEnvironmentsItemDeletedBy row)
    {
        if (row.Variant1 is { } user)
        {
            Type = ProjectDeletedByType.User;
            Id = CloudAuthJson.Text(user.Id);
            Email = ProjectWire.Optional(user.Email);
            Username = ProjectWire.Optional(user.Username);
            FirstName = ProjectWire.Optional(user.FirstName);
            LastName = ProjectWire.Optional(user.LastName);
        }
        else if (row.Variant2 is { } identity)
        {
            Type = ProjectDeletedByType.Identity;
            Id = CloudAuthJson.Text(identity.Id);
            Name = CloudAuthJson.Text(identity.Name);
        }
        else throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    /// <summary>Gets the returned actor kind.</summary>
    public ProjectDeletedByType Type { get; }
    /// <summary>Gets the returned actor identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets machine-identity name; user actors leave this null.</summary>
    [JsonIgnore] public string? Name { get; }
    /// <summary>Gets user email, or null for a null user field or a machine identity.</summary>
    [JsonIgnore] public string? Email { get; }
    /// <summary>Gets username, or null for a null user field or a machine identity.</summary>
    [JsonIgnore] public string? Username { get; }
    /// <summary>Gets given name, or null for a null user field or a machine identity.</summary>
    [JsonIgnore] public string? FirstName { get; }
    /// <summary>Gets family name, or null for a null user field or a machine identity.</summary>
    [JsonIgnore] public string? LastName { get; }
    /// <summary>Returns a marker without deletion-actor details.</summary>
    public override string ToString() => "[ProjectDeletedBy]";
}

/// <summary>Returned soft-deleted environment metadata, not a deletion command or recovery guarantee.</summary>
public sealed class DeletedProjectEnvironment
{
    internal DeletedProjectEnvironment(CreateProjectPublicRowDeletedEnvironmentsItem row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        DeleteAfter = CloudAuthJson.Text(row.DeleteAfter);
        SoftDeletedAt = CloudAuthJson.Text(row.SoftDeletedAt);
        DeletedBy = row.DeletedBy is null ? null : new(row.DeletedBy);
    }
    /// <summary>Gets the returned environment identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned environment name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native environment slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the provider-reported scheduled deletion timestamp.</summary>
    [JsonIgnore] public string DeleteAfter { get; }
    /// <summary>Gets the reported soft-deletion timestamp.</summary>
    [JsonIgnore] public string SoftDeletedAt { get; }
    /// <summary>Gets the returned deletion actor, or null when the provider explicitly returns no actor.</summary>
    [JsonIgnore] public ProjectDeletedBy? DeletedBy { get; }
    /// <summary>Returns a marker without deletion metadata.</summary>
    public override string ToString() => "[DeletedProjectEnvironment]";
}

/// <summary>List-embedded role metadata. The published permissions node has no established value schema.</summary>
public sealed class ProjectRoleMetadata
{
    internal ProjectRoleMetadata(ListProjectsPublicRowRolesItem row, string project)
    {
        GroupText.Compare(actual: row.ProjectId, expected: project);
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
        CreatedAt = CloudAuthJson.Text(row.CreatedAt);
        UpdatedAt = CloudAuthJson.Text(row.UpdatedAt);
        Description = ProjectWire.Text(row.Description);
        Version = ProjectWire.Number(row.Version);
        PermissionsPresence = row.Permissions.HasValue ? PermissionMetadataPresence.Present :
            row.Permissions.IsNull ? PermissionMetadataPresence.Null : PermissionMetadataPresence.Absent;
    }
    /// <summary>Gets the returned embedded role identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned role name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native role slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets description presence, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Description { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets returned version presence without inferring an omitted version.</summary>
    [JsonIgnore] public ProjectField<double> Version { get; }
    /// <summary>Gets permissions-node presence without exposing payload or attesting effective access.</summary>
    public PermissionMetadataPresence PermissionsPresence { get; }
    /// <summary>Returns a marker without role metadata.</summary>
    public override string ToString() => "[ProjectRoleMetadata]";
}
