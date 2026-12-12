using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Constructs disposable audit-setting and inventory requests under independently approved authority.</summary>
public static class GovernanceOperations
{
    /// <summary>Builds organization audit-setting inspection; inspection does not establish logging or rights.</summary>
    public static ManagementRequest<AuditSettings> GetOrganizationAuditSettings(string organizationId) =>
        AuditConfiguration(org: organizationId, project: null, settings: null);

    /// <summary>Builds organization audit-setting update requiring authentication and authorization exactly once.</summary>
    public static ManagementRequest<AuditSettings> SetOrganizationAuditSettings(string organizationId,
        IReadOnlyList<AuditClassSetting> settings) =>
        AuditConfiguration(org: organizationId, null, settings ?? throw new ArgumentNullException(nameof(settings)));

    /// <summary>Builds project audit-setting inspection for the explicit project UUID.</summary>
    public static ManagementRequest<AuditSettings> GetProjectAuditSettings(string organizationId, string projectId) =>
        AuditConfiguration(org: organizationId, project: projectId ?? throw new ArgumentNullException(nameof(projectId)), null);

    /// <summary>Builds project audit-setting update requiring both writable categories exactly once.</summary>
    public static ManagementRequest<AuditSettings> SetProjectAuditSettings(string organizationId, string projectId,
        IReadOnlyList<AuditClassSetting> settings) =>
        AuditConfiguration(org: organizationId, project: projectId ?? throw new ArgumentNullException(nameof(projectId)),
            settings ?? throw new ArgumentNullException(nameof(settings)));

    /// <summary>Builds independent approval intent for the complete category-switch body and exact scope.</summary>
    public static ManagementTarget AuditSettingsTarget(string organizationId,
        IReadOnlyList<AuditClassSetting> settings, string? projectId = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        using var request = AuditConfiguration(org: organizationId, project: projectId, settings);
        return request.Target;
    }

    /// <summary>Builds bounded audit inventory over an ordered time window; each row retains its validation outcome.</summary>
    public static ManagementRequest<ManagementPage<AuditRow>> ReadAudit(string organizationId,
        DateTimeOffset from, DateTimeOffset until, string? projectId = null, int offset = 0, int limit = 100,
        AuditSelectors? selectors = null)
    {
        var (query, page) = AuditQuery(from, until, projectId, offset, limit, selectors);
        var scope = AuditTarget(organizationId, projectId, query, selectors);
        string path = "/api/v1/organization/audit-logs?" + query;
        var (classes, types) = selectors?.CopyFilters() ?? default;
        return ManagementRequest<ManagementPage<AuditRow>>.Create<ListOrganizationAuditLogsEvidence>(
            ManagementDescriptors.GovernanceOperations.ReadAudit, _ => ManagementWire.ListOrganizationAuditLogs(
                offset: page.OffsetText, limit: page.LimitText,
                startDate: from.ToString("O", CultureInfo.InvariantCulture), endDate: until.ToString("O", CultureInfo.InvariantCulture),
                projectId: projectId, actor: selectors?.Actor, actorType: selectors?.ActorToken, environment: selectors?.Environment,
                eventMetadata: selectors?.EventMetadata, secretKey: selectors?.SecretKey, secretPath: selectors?.SecretPath,
                userAgentType: selectors?.UserAgentToken, eventClass: classes, eventType: types, inventoryOrder: true), path, scope, null,
            (wire, _) => wire.Page(scope, page));
    }

    /// <summary>Builds independent approval intent for exact time bounds, paging and selector shapes.</summary>
    public static ManagementTarget AuditReadTarget(string organizationId, DateTimeOffset from, DateTimeOffset until,
        string? projectId = null, int offset = 0, int limit = 100, AuditSelectors? selectors = null) =>
        AuditTarget(organizationId, projectId, AuditQuery(from, until, projectId, offset, limit, selectors).Query, selectors);

    private static (string Query, ManagementPageWindow Page) AuditQuery(DateTimeOffset from, DateTimeOffset until, string? projectId,
        int offset, int limit, AuditSelectors? selectors)
    {
        if (until <= from) throw new ArgumentException("An ordered audit time window is required.");
        var page = new ManagementPageWindow(offset, limit);
        string query = page.Query +
            "&startDate=" + Uri.EscapeDataString(from.ToString("O", CultureInfo.InvariantCulture)) +
            "&endDate=" + Uri.EscapeDataString(until.ToString("O", CultureInfo.InvariantCulture)) +
            (projectId is null ? "" : "&projectId=" + ManagementJson.Escape(projectId)) + selectors?.Query();
        if (query.Length > 60000) throw new ArgumentException("The audit query exceeds its local URI budget.");
        return (query, page);
    }

    private static ManagementTarget AuditTarget(string organizationId, string? projectId, string query, AuditSelectors? selectors)
    {
        return new(organizationId, projectId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "query", value: query);
            if (selectors?.EventClass?.IsArray is { } classArray) writer.WriteBoolean("classArray", classArray);
            else writer.WriteNull("classArray");
            if (selectors?.EventType?.IsArray is { } typeArray) writer.WriteBoolean("typeArray", typeArray);
            else writer.WriteNull("typeArray");
            writer.WriteEndObject();
        }));
    }

    private static ManagementRequest<AuditSettings> AuditConfiguration(string org, string? project,
        IReadOnlyList<AuditClassSetting>? settings)
    {
        if (project is not null) ManagementJson.UuidInput(project);
        AuditClassSetting[]? copy = settings is null ? null : CopySettings(settings);
        string route = project is null ? "/api/v1/organization" : "/api/v1/projects/" + ManagementJson.Escape(project);
        void Write(Utf8JsonWriter writer)
        {
            writer.WriteStartObject();
            writer.WriteStartArray("eventClasses");
            foreach (AuditClassSetting item in copy!)
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "eventClass", value: ClassName(item.EventClass));
                writer.WriteBoolean("isEnabled", item.IsEnabled);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        string path = route + "/audit-log-settings";
        if (copy is null)
            return project is null
                ? ManagementRequest<AuditSettings>.Create<GetOrganizationAuditLogSettingsResult>(ManagementDescriptors.GovernanceOperations.GetOrganizationAuditSettings,
                    _ => ManagementWire.GetOrganizationAuditLogSettings(), path, new(org), null,
                    static (wire, _) => new(wire.AuditLogSettings))
                : ManagementRequest<AuditSettings>.Create<GetProjectAuditLogSettingsResult>(ManagementDescriptors.GovernanceOperations.GetProjectAuditSettings,
                    _ => ManagementWire.GetProjectAuditLogSettings(project), path, new(organizationId: org, projectId: project), null,
                    static (wire, _) => new(wire.AuditLogSettings));
        ManagementTarget target = ProjectWire.Intent(organizationId: org, projectId: project, null, Write);
        return project is null
            ? ManagementRequest<AuditSettings>.Create<UpdateOrganizationAuditLogSettingsResult>(ManagementDescriptors.GovernanceOperations.SetOrganizationAuditSettings,
                body => ManagementWire.UpdateOrganizationAuditLogSettings(body!), path, target, Write,
                static (wire, _) => new(wire.AuditLogSettings))
            : ManagementRequest<AuditSettings>.Create<UpdateProjectAuditLogSettingsResult>(ManagementDescriptors.GovernanceOperations.SetProjectAuditSettings,
                body => ManagementWire.UpdateProjectAuditLogSettings(project, body!), path, target, Write,
                static (wire, _) => new(wire.AuditLogSettings));
    }

    private static AuditClassSetting[] CopySettings(IReadOnlyList<AuditClassSetting> settings)
    {
        var copy = settings.Take(3).ToArray();
        if (copy.Length != 2 ||
            copy.Any(item => item is null || item.EventClass is not (AuditEventClass.Authentication or AuditEventClass.Authorization)) ||
            copy.Select(item => item.EventClass).Distinct().Count() != copy.Length)
            throw new ArgumentException("Authentication and authorization audit settings are each required exactly once.", nameof(settings));
        return copy;
    }

    internal static string ClassName(AuditEventClass value) => value switch
    {
        AuditEventClass.Management => "management",
        AuditEventClass.Authentication => "authentication",
        AuditEventClass.Authorization => "authorization",
        AuditEventClass.DataAccess => "data-access",
        _ => throw new ArgumentException("Invalid audit class.")
    };

    internal static AuditEventClass ParseClass(string value) => value switch
    {
        "management" => AuditEventClass.Management,
        "authentication" => AuditEventClass.Authentication,
        "authorization" => AuditEventClass.Authorization,
        "data-access" => AuditEventClass.DataAccess,
        _ => throw new ManagementContractException(SecretErrorCode.Unknown)
    };
}
