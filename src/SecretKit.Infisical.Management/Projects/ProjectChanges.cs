using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management;

/// <summary>Creation settings shared by a secret-manager project request and its independent approval.</summary>
public sealed class ProjectCreation
{
    /// <summary>Validates the required project name and slug.</summary>
    public ProjectCreation(string name, string slug)
    {
        ManagementJson.Text(name, 64);
        ManagementJson.Text(slug, 64);
        if (slug.Length < 5) throw new ArgumentException("Invalid project slug length.", nameof(slug));
        Name = name;
        Slug = slug;
    }

    /// <summary>Gets the project name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the exact project slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the optional project description.</summary>
    [JsonIgnore] public string? Description { get; init; }
    /// <summary>Gets whether deletion protection is requested.</summary>
    [JsonIgnore] public bool DeleteProtection { get; init; }
    /// <summary>Gets whether the provider should create default environments. Defaults to true.</summary>
    [JsonIgnore] public bool CreateDefaultEnvironments { get; init; } = true;
    /// <summary>Gets the optional project template.</summary>
    [JsonIgnore] public string? Template { get; init; }
    /// <summary>Gets the optional key management service key identifier.</summary>
    [JsonIgnore] public string? KmsKeyId { get; init; }

    /// <inheritdoc />
    public override string ToString() => "[ProjectCreation]";

    internal void Validate()
    {
        ProjectWire.ValidateDescription(Description);
        if (Template is not null) ManagementJson.Text(Template, 64);
        if (KmsKeyId is not null) ManagementJson.Text(KmsKeyId);
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "projectName", value: Name);
        writer.WriteString(propertyName: "slug", value: Slug);
        writer.WriteString(propertyName: "type", value: "secret-manager");
        writer.WriteBoolean("hasDeleteProtection", DeleteProtection);
        writer.WriteBoolean("shouldCreateDefaultEnvs", CreateDefaultEnvironments);
        if (Description is not null) writer.WriteString(propertyName: "projectDescription", value: Description);
        if (Template is not null) writer.WriteString(propertyName: "template", value: Template);
        if (KmsKeyId is not null) writer.WriteString(propertyName: "kmsKeyId", value: KmsKeyId);
        writer.WriteEndObject();
    }
}

/// <summary>Project patch. Null omits a field. Supply at least one change.</summary>
public sealed class ProjectUpdate
{
    /// <summary>Gets the replacement name.</summary>
    [JsonIgnore] public string? Name { get; init; }
    /// <summary>Gets the replacement slug.</summary>
    [JsonIgnore] public string? Slug { get; init; }
    /// <summary>Gets the replacement description.</summary>
    [JsonIgnore] public string? Description { get; init; }
    /// <summary>Gets the requested deletion protection setting.</summary>
    [JsonIgnore] public bool? DeleteProtection { get; init; }
    /// <summary>Gets the audit retention period from 1 to 365 days.</summary>
    [JsonIgnore] public int? AuditRetentionDays { get; init; }
    /// <summary>Gets the requested secret sharing setting.</summary>
    [JsonIgnore] public bool? SecretSharing { get; init; }
    /// <summary>Gets the requested automatic capitalization setting.</summary>
    [JsonIgnore] public bool? AutoCapitalization { get; init; }
    /// <summary>Gets whether the provider should require encrypted metadata.</summary>
    [JsonIgnore] public bool? EncryptedMetadata { get; init; }
    /// <summary>Gets the requested version limit from 1 to 100.</summary>
    [JsonIgnore] public int? PointInTimeVersionLimit { get; init; }
    /// <summary>Gets whether legacy snapshots should be visible.</summary>
    [JsonIgnore] public bool? ShowLegacySnapshots { get; init; }
    /// <summary>Gets a snapshot of the replacement ignore list. An empty list clears existing entries.</summary>
    [JsonIgnore]
    public IReadOnlyList<string>? SecretDetectionIgnoreValues
    {
        get;
        init => field = ProjectWire.CopyStrings(value) is { } copy ? Array.AsReadOnly(copy) : null;
    }

    /// <inheritdoc />
    public override string ToString() => "[ProjectUpdate]";

    private bool ChangesSettings => DeleteProtection.HasValue || AuditRetentionDays.HasValue ||
        SecretSharing.HasValue || AutoCapitalization.HasValue || EncryptedMetadata.HasValue ||
        PointInTimeVersionLimit.HasValue || ShowLegacySnapshots.HasValue || SecretDetectionIgnoreValues is not null;

    internal void Validate()
    {
        if (Name is not null) ManagementJson.Text(Name, 64);
        if (Slug is not null) ManagementJson.Text(Slug, 64);
        ProjectWire.ValidateDescription(Description);
        if (AuditRetentionDays is < 1 or > 365 || PointInTimeVersionLimit is < 1 or > 100)
            throw new ArgumentException("Invalid project retention bounds.");
        if (Name is null && Slug is null && Description is null && !ChangesSettings)
            throw new ArgumentException("A project change is required.");
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        if (Name is not null) writer.WriteString(propertyName: "name", value: Name);
        if (Slug is not null) writer.WriteString(propertyName: "slug", value: Slug);
        if (Description is not null) writer.WriteString(propertyName: "description", value: Description);
        WriteSettings(writer);
        writer.WriteEndObject();
    }

    private void WriteSettings(Utf8JsonWriter writer)
    {
        if (DeleteProtection is { } protection) writer.WriteBoolean("hasDeleteProtection", protection);
        if (AuditRetentionDays is { } days) writer.WriteNumber("auditLogsRetentionDays", days);
        if (SecretSharing is { } sharing) writer.WriteBoolean("secretSharing", sharing);
        if (AutoCapitalization is { } caps) writer.WriteBoolean("autoCapitalization", caps);
        if (EncryptedMetadata is { } encryption) writer.WriteBoolean("enforceEncryptedSecretManagerSecretMetadata", encryption);
        if (PointInTimeVersionLimit is { } versions) writer.WriteNumber("pitVersionLimit", versions);
        if (ShowLegacySnapshots is { } snapshots) writer.WriteBoolean("showSnapshotsLegacy", snapshots);
        if (SecretDetectionIgnoreValues is not null)
            RolePermissionWire.Strings(writer, "secretDetectionIgnoreValues", SecretDetectionIgnoreValues);
    }
}
