using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native rotation creation settings; referenced parameter material remains caller-owned until request serialization.</summary>
public sealed class SqlSecretRotationCreation
{
    /// <summary>Captures exact creation fields; null optional fields omit them and parameters are not cloned by this container.</summary>
    public SqlSecretRotationCreation(string name, string projectId, string environment, string secretPath,
        string connectionId, double rotationInterval, SqlRotationParameters parameters,
        SqlRotationSecretsMapping secretsMapping, SqlRotationTime? rotateAtUtc = null,
        SqlRotationNullableText? description = null, bool? isAutoRotationEnabled = null)
    {
        ManagementJson.Text(name, 64);
        ManagementJson.Text(projectId);
        ManagementJson.Text(environment, 64);
        ManagementJson.Text(secretPath);
        SqlSecretRotationShared.InputUuid(connectionId);
        SqlSecretRotationShared.InputNumber(value: rotationInterval, minimum: 1);
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(secretsMapping);
        if (description?.Value?.Length > 256) throw new ArgumentException("Invalid rotation description budget.");
        Name = name;
        ProjectId = projectId;
        Environment = environment;
        SecretPath = secretPath;
        ConnectionId = connectionId;
        RotationInterval = rotationInterval;
        Parameters = parameters;
        SecretsMapping = secretsMapping;
        RotateAtUtc = rotateAtUtc;
        Description = description;
        IsAutoRotationEnabled = isAutoRotationEnabled;
    }
    /// <summary>Gets the selected rotation name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the selected project identifier.</summary>
    [JsonIgnore] public string ProjectId { get; }
    /// <summary>Gets the selected native environment slug.</summary>
    [JsonIgnore] public string Environment { get; }
    /// <summary>Gets the selected secret folder path.</summary>
    [JsonIgnore] public string SecretPath { get; }
    /// <summary>Gets the selected native connection UUID; the SDK opens no database connection.</summary>
    [JsonIgnore] public string ConnectionId { get; }
    /// <summary>Gets the native rotation interval value without converting it into an SDK timer.</summary>
    [JsonIgnore] public double RotationInterval { get; }
    /// <summary>Gets caller-owned parameters; keep them alive until request and grant construction are complete.</summary>
    [JsonIgnore] public SqlRotationParameters Parameters { get; }
    /// <summary>Gets destination secret key mappings, not credential values.</summary>
    [JsonIgnore] public SqlRotationSecretsMapping SecretsMapping { get; }
    /// <summary>Gets explicit UTC time selection, or null when omitted.</summary>
    [JsonIgnore] public SqlRotationTime? RotateAtUtc { get; }
    /// <summary>Gets description intent; no wrapper omits the field and a null wrapper value clears it.</summary>
    [JsonIgnore] public SqlRotationNullableText? Description { get; }
    /// <summary>Gets automatic-rotation intent, or null when omitted.</summary>
    [JsonIgnore] public bool? IsAutoRotationEnabled { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "name", value: Name);
        writer.WriteString(propertyName: "projectId", value: ProjectId);
        writer.WriteString(propertyName: "environment", value: Environment);
        writer.WriteString(propertyName: "secretPath", value: SecretPath);
        writer.WriteString(propertyName: "connectionId", value: ConnectionId);
        writer.WriteNumber("rotationInterval", RotationInterval);
        Parameters.Write(writer);
        SecretsMapping.Write(writer);
        RotateAtUtc?.Write(writer);
        if (Description is not null) writer.WriteString(propertyName: "description", Description.Value);
        if (IsAutoRotationEnabled is { } enabled) writer.WriteBoolean("isAutoRotationEnabled", enabled);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without creation settings.</summary>
    public override string ToString() => "[SqlSecretRotationCreation]";
}

/// <summary>Empty PATCH and omitted members are preserved. Nested persistence is not asserted.</summary>
public sealed class SqlSecretRotationUpdate
{
    private readonly string? _name;
    private readonly SqlRotationNullableText? _description;
    private readonly bool? _enabled;
    private readonly double? _interval;
    private readonly SqlRotationParameters? _parameters;
    private readonly SqlRotationSecretsMapping? _mapping;
    private readonly SqlRotationTime? _time;
    /// <summary>Captures optional patch fields; null omits, a nullable description can explicitly clear, and referenced material remains caller-owned.</summary>
    public SqlSecretRotationUpdate(string? name = null, SqlRotationNullableText? description = null,
        bool? isAutoRotationEnabled = null, double? rotationInterval = null,
        SqlRotationParameters? parameters = null, SqlRotationSecretsMapping? secretsMapping = null,
        SqlRotationTime? rotateAtUtc = null)
    {
        if (name is not null) ManagementJson.Text(name, 64);
        if (description?.Value?.Length > 256) throw new ArgumentException("Invalid rotation description budget.");
        if (rotationInterval is { } interval) SqlSecretRotationShared.InputNumber(value: interval, minimum: 1);
        _name = name;
        _description = description;
        _enabled = isAutoRotationEnabled;
        _interval = rotationInterval;
        _parameters = parameters;
        _mapping = secretsMapping;
        _time = rotateAtUtc;
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        if (_name is not null) writer.WriteString(propertyName: "name", value: _name);
        if (_description is not null) writer.WriteString(propertyName: "description", _description.Value);
        if (_enabled is { } enabled) writer.WriteBoolean("isAutoRotationEnabled", enabled);
        if (_interval is { } interval) writer.WriteNumber("rotationInterval", interval);
        _parameters?.Write(writer);
        _mapping?.Write(writer);
        _time?.Write(writer);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without update fields.</summary>
    public override string ToString() => "[SqlSecretRotationUpdate]";
}

/// <summary>Explicit native destination and optional overwrite intent for a rotation move.</summary>
public sealed class SqlSecretRotationMove
{
    /// <summary>Captures destination environment/path and nullable overwrite selection.</summary>
    public SqlSecretRotationMove(string destinationEnvironment, string destinationSecretPath,
        bool? overwriteDestination = null)
    {
        ManagementJson.Text(destinationEnvironment);
        ManagementJson.Text(destinationSecretPath);
        DestinationEnvironment = destinationEnvironment;
        DestinationSecretPath = destinationSecretPath;
        OverwriteDestination = overwriteDestination;
    }
    /// <summary>Gets the selected destination environment slug.</summary>
    [JsonIgnore] public string DestinationEnvironment { get; }
    /// <summary>Gets the selected destination folder path.</summary>
    [JsonIgnore] public string DestinationSecretPath { get; }
    /// <summary>Gets overwrite intent; null omits the field and differs from false.</summary>
    [JsonIgnore] public bool? OverwriteDestination { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "destinationEnvironment", value: DestinationEnvironment);
        writer.WriteString(propertyName: "destinationSecretPath", value: DestinationSecretPath);
        if (OverwriteDestination is { } overwrite) writer.WriteBoolean("overwriteDestination", overwrite);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without destination coordinates.</summary>
    public override string ToString() => "[SqlSecretRotationMove]";
}
