using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Known audit metadata only; arbitrary actor/event metadata is not exported.</summary>
public sealed class AuditEntry
{
    internal AuditEntry(ListOrganizationAuditLogsResultAuditLogsItem value)
    {
        Id = value.Id;
        ProjectId = GroupText.Optional(value.ProjectId);
        CreatedAt = value.CreatedAt;
        ActorType = CloudAuthJson.Text(value.Actor.Type);
        EventType = CloudAuthJson.Text(value.Event.Type);
        EventClass = GovernanceOperations.ParseClass(value.Event.Class);
        ExpiresAt = Field(value.ExpiresAt);
        IpAddress = Field(value.IpAddress);
        ProjectName = Field(value.ProjectName);
        UpdatedAt = ProjectField<string>.Present(value.UpdatedAt);
        UserAgent = Field(value.UserAgent);
        UserAgentType = Field(value.UserAgentType);
    }

    private static ProjectField<string> Field(WireOptional<string> value) => value.HasValue
        ? ProjectField<string>.Present(CloudAuthJson.Text(value.Value)) : value.IsNull ? ProjectField<string>.Null() : default;
    /// <summary>Gets the returned audit-entry identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project coordinate, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? ProjectId { get; }
    /// <summary>Gets the returned event creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the native actor discriminator without arbitrary actor metadata.</summary>
    [JsonIgnore] public string ActorType { get; }
    /// <summary>Gets the native event-type discriminator without arbitrary event metadata.</summary>
    [JsonIgnore] public string EventType { get; }
    /// <summary>Gets the returned known audit category.</summary>
    public AuditEventClass EventClass { get; }
    /// <summary>Gets expiry timestamp presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ExpiresAt { get; }
    /// <summary>Gets protected IP-address presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> IpAddress { get; }
    /// <summary>Gets project-name presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ProjectName { get; }
    /// <summary>Gets the required returned update timestamp with presence information.</summary>
    [JsonIgnore] public ProjectField<string> UpdatedAt { get; }
    /// <summary>Gets protected user-agent presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> UserAgent { get; }
    /// <summary>Gets native agent-type presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> UserAgentType { get; }
    /// <summary>Returns a marker without audit contents or coordinates.</summary>
    public override string ToString() => "[AuditEntry]";
}

/// <summary>Stable response ordinal, including rows whose scope or contract failed validation.</summary>
public sealed class AuditRow
{
    internal AuditRow(int ordinal, SecretOutcome<AuditEntry> outcome)
    {
        Ordinal = ordinal;
        Outcome = outcome;
    }
    /// <summary>Gets the response ordinal including the requested offset; failed rows retain their positions.</summary>
    public int Ordinal { get; }
    /// <summary>Gets this row's validated outcome without discarding neighboring rows.</summary>
    public SecretOutcome<AuditEntry> Outcome { get; }
    /// <summary>Returns a marker without audit row contents.</summary>
    public override string ToString() => "[AuditRow]";
}
