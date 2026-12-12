using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Server-authored metadata. Status is open; timestamps/job IDs do not attribute a previous trigger.</summary>
public sealed class SqlSecretRotationSummary : IDisposable
{
    internal SqlSecretRotationSummary(SqlRotationWire value, SqlSecretRotationFamily family, string projectId, string? id = null,
        string? name = null, string? environment = null, string? secretPath = null, string? connectionId = null)
    {
        value.RequireClosed();
        MembershipWireRow.Equal(value.Type, family.CredentialType);
        MembershipWireRow.Equal(value.ProjectId, projectId);
        if (id is not null) MembershipWireRow.Equal(value.Id, id);
        if (name is not null) MembershipWireRow.Equal(value.Name, name);
        Id = SqlSecretRotationShared.Uuid(value.Id);
        ProjectId = value.ProjectId.Required;
        Name = value.Name.Required;
        ConnectionId = SqlSecretRotationShared.Uuid(value.ConnectionId);
        if (connectionId is not null) MembershipWireRow.Equal(value.ConnectionId, connectionId);
        SqlRotationWire connection = value.Connection.Required;
        connection.RequireClosed();
        MembershipWireRow.Equal(connection.App, family.App);
        MembershipWireRow.Equal(connection.Id, ConnectionId);
        ConnectionName = connection.Name.Required;
        SqlRotationWire env = value.Environment.Required;
        env.RequireClosed();
        EnvironmentId = SqlSecretRotationShared.Uuid(env.Id);
        EnvironmentName = env.Name.Required;
        Environment = env.Slug.Required;
        if (environment is not null) MembershipWireRow.Equal(env.Slug, environment);
        SqlRotationWire folder = value.Folder.Required;
        folder.RequireClosed();
        FolderId = SqlSecretRotationShared.Uuid(value.FolderId);
        MembershipWireRow.Equal(folder.Id, FolderId);
        SecretPath = folder.Path.Required;
        if (secretPath is not null) MembershipWireRow.Equal(folder.Path, secretPath);
        CreatedAt = SqlSecretRotationShared.Timestamp(value.CreatedAt, required: true)!;
        UpdatedAt = SqlSecretRotationShared.Timestamp(value.UpdatedAt, required: true)!;
        LastRotatedAt = SqlSecretRotationShared.Timestamp(value.LastRotatedAt, required: true)!;
        LastRotationAttemptedAt = SqlSecretRotationShared.Timestamp(value.LastRotationAttemptedAt, required: true)!;
        RotationStatus = value.RotationStatus.Required;
        ActiveIndex = value.ActiveIndex.Present ? SqlSecretRotationShared.Number(value.ActiveIndex) : null;
        IsAutoRotationEnabled = value.IsAutoRotationEnabled.Present ? value.IsAutoRotationEnabled.Required : null;
        IsLastRotationManual = value.IsLastRotationManual.Present ? value.IsLastRotationManual.Required : null;
        Description = value.Description.Field(nullable: true);
        LastRotationJobId = value.LastRotationJobId.Field(nullable: true);
        LastRotationMessage = value.LastRotationMessage.Field(nullable: true);
        _ = SqlSecretRotationShared.Timestamp(value.NextRotationAt, required: false);
        NextRotationAt = value.NextRotationAt.Field(nullable: true);
        RotateAtUtc = new(value.RotateAtUtc.Required, strictFields: true);
        RotationInterval = SqlSecretRotationShared.Number(value.RotationInterval);
        SecretsMapping = new(value.SecretsMapping.Required);
        // Material is allocated last so a rejected coordinate cannot leak an owned result.
        Parameters = new(value.Parameters.Required);
    }
    /// <summary>Gets the returned rotation UUID.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project identifier verified against selection.</summary>
    [JsonIgnore] public string ProjectId { get; }
    /// <summary>Gets the returned rotation name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned connection UUID.</summary>
    [JsonIgnore] public string ConnectionId { get; }
    /// <summary>Gets the returned connection display name.</summary>
    [JsonIgnore] public string ConnectionName { get; }
    /// <summary>Gets the returned environment UUID.</summary>
    [JsonIgnore] public string EnvironmentId { get; }
    /// <summary>Gets the returned environment display name.</summary>
    [JsonIgnore] public string EnvironmentName { get; }
    /// <summary>Gets the returned native environment slug.</summary>
    [JsonIgnore] public string Environment { get; }
    /// <summary>Gets the returned folder UUID.</summary>
    [JsonIgnore] public string FolderId { get; }
    /// <summary>Gets the returned folder path.</summary>
    [JsonIgnore] public string SecretPath { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets the reported last-rotation timestamp, not proof of a caller's trigger.</summary>
    [JsonIgnore] public string LastRotatedAt { get; }
    /// <summary>Gets the reported last-attempt timestamp, not attribution to a caller's request.</summary>
    [JsonIgnore] public string LastRotationAttemptedAt { get; }
    /// <summary>Gets the native open status string without converting it into a convergence guarantee.</summary>
    [JsonIgnore] public string RotationStatus { get; }
    /// <summary>Gets the reported active slot, or null when omitted.</summary>
    [JsonIgnore] public double? ActiveIndex { get; }
    /// <summary>Gets the reported automatic-rotation switch, or null when omitted.</summary>
    [JsonIgnore] public bool? IsAutoRotationEnabled { get; }
    /// <summary>Gets the reported manual-rotation flag, or null when omitted.</summary>
    [JsonIgnore] public bool? IsLastRotationManual { get; }
    /// <summary>Gets description text, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Description { get; }
    /// <summary>Gets the last-job identifier; it does not attribute a previous trigger.</summary>
    [JsonIgnore] public ProjectField<string> LastRotationJobId { get; }
    /// <summary>Gets the protected native message, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastRotationMessage { get; }
    /// <summary>Gets the reported next timestamp, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> NextRotationAt { get; }
    /// <summary>Gets the returned UTC schedule fields.</summary>
    [JsonIgnore] public SqlRotationTime RotateAtUtc { get; }
    /// <summary>Gets the native returned rotation interval, not an SDK schedule.</summary>
    [JsonIgnore] public double RotationInterval { get; }
    /// <summary>Gets returned secret key mappings, not generated credential values.</summary>
    [JsonIgnore] public SqlRotationSecretsMapping SecretsMapping { get; }
    /// <summary>Gets owned returned parameters; statement material is disposed with this summary.</summary>
    [JsonIgnore] public SqlRotationParameters Parameters { get; }
    /// <summary>Disposes owned parameter statement material without changing provider configuration.</summary>
    public void Dispose() => Parameters.Dispose();
    /// <summary>Returns a marker without native status details, coordinates or statements.</summary>
    public override string ToString() => "[SqlSecretRotationSummary]";
}

/// <summary>Disposable list owns every selected single-dialect result; mixed catalogs remain explicitly partial.</summary>
public sealed class SqlSecretRotationList : IDisposable
{
    internal SqlSecretRotationList(IEnumerable<SqlSecretRotationSummary> items, bool complete)
    {
        Items = Array.AsReadOnly(items.ToArray());
        IsComplete = complete;
    }
    /// <summary>Gets selected owned rotation summaries; dispose the list to release all material.</summary>
    [JsonIgnore] public IReadOnlyList<SqlSecretRotationSummary> Items { get; }
    /// <summary>Gets whether the listing is complete; a profile subset of a mixed catalog remains incomplete.</summary>
    public bool IsComplete { get; }
    /// <summary>Disposes every owned selected rotation summary.</summary>
    public void Dispose() { foreach (var item in Items) item.Dispose(); }
    /// <summary>Returns a marker without rotation inventory contents.</summary>
    public override string ToString() => "[SqlSecretRotationList]";
}
