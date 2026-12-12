using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Audit;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management;

/// <summary>Closed scalar or copied-array audit selection; array values use the native catalog.</summary>
public sealed class AuditEventFilter
{
    private readonly string[] _values;
    internal enum Field { EventClass, EventType }
    private AuditEventFilter(Field parameter, string[] values, bool array)
    {
        Parameter = parameter;
        _values = values;
        IsArray = array;
    }
    internal Field Parameter { get; }
    internal bool IsArray { get; }
    /// <summary>Selects one bounded native event-class string without expanding it into an array.</summary>
    public static AuditEventFilter Class(string value) =>
        new(Field.EventClass, [Text(value, 51)], array: false);
    /// <summary>Selects one bounded native event-type string without requiring catalog membership.</summary>
    public static AuditEventFilter Type(string value) =>
        new(Field.EventType, [Text(value, 17467)], array: false);
    /// <summary>Copies up to four known event classes for repeated native query selectors.</summary>
    public static AuditEventFilter Classes(IReadOnlyList<AuditEventClass> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        string[] copy = values.Take(5).Select(value => value switch
        {
            AuditEventClass.Management => "management",
            AuditEventClass.Authentication => "authentication",
            AuditEventClass.Authorization => "authorization",
            AuditEventClass.DataAccess => "data-access",
            _ => throw new ArgumentOutOfRangeException(nameof(values))
        }).ToArray();
        if (copy.Length > 4) throw new ArgumentException("At most four event classes are supported.");
        return new(Field.EventClass, copy, array: true);
    }
    /// <summary>Copies at most 691 catalog-recognized event types; unknown entries are rejected.</summary>
    public static AuditEventFilter Types(IReadOnlyList<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        string[] copy = values.Take(692).ToArray();
        if (copy.Length > 691 || copy.Any(value => value is null || !AuditEventTypeNames.Contains(value)))
            throw new ArgumentException("Invalid native event type selection.");
        return new(Field.EventType, copy, array: true);
    }
    internal string Query()
    {
        string prefix = Parameter switch
        {
            Field.EventClass => "&eventClass=",
            Field.EventType => "&eventType=",
            _ => throw new InvalidOperationException()
        };
        return string.Concat(_values.Select(value => prefix + Uri.EscapeDataString(value)));
    }
    internal string[] CopyValues() => _values.ToArray();
    internal static string Text(string value, int maximum = 1024)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > maximum || !ManagementJson.IsValidText(value))
            throw new ArgumentException("Invalid protected audit filter.");
        return value;
    }
    /// <summary>Returns a marker without exposing filter values.</summary>
    public override string ToString() => "[AuditEventFilter]";
}

/// <summary>One exact native actor category for an audit query.</summary>
public sealed record AuditActorType
{
    private static readonly HashSet<string> ActorTypes = new(StringComparer.Ordinal)
    {
        "platform", "kmipClient", "user", "service", "identity", "scimClient",
        "acmeProfile", "acmeAccount", "estAccount", "scepAccount", "unknownUser",
        "gateway", "relay", "kmipServer", "agentVaultProxy"
    };
    /// <summary>Rejects missing or unrecognized actor categories.</summary>
    public AuditActorType(string value) => Value = ActorTypes.Contains(value)
        ? value : throw new ArgumentException("Invalid audit actor type.", nameof(value));

    internal string Value { get; }
    /// <summary>Returns a marker without disclosing the selection.</summary>
    public override string ToString() => "[AuditActorType]";
}

/// <summary>One exact native user-agent category for an audit query.</summary>
public sealed record AuditUserAgentType
{
    private static readonly HashSet<string> AgentTypes = new(StringComparer.Ordinal)
    {
        "web", "cli", "k8-operator", "terraform", "other", "InfisicalPythonSDK", "InfisicalNodeSDK"
    };
    /// <summary>Rejects missing or unrecognized user-agent categories.</summary>
    public AuditUserAgentType(string value) => Value = AgentTypes.Contains(value)
        ? value : throw new ArgumentException("Invalid audit user-agent type.", nameof(value));

    internal string Value { get; }
    /// <summary>Returns a marker without disclosing the selection.</summary>
    public override string ToString() => "[AuditUserAgentType]";
}

/// <summary>Protected fixed native audit fields, not arbitrary query parameters or permission evidence.</summary>
public sealed class AuditSelectors
{
    /// <summary>Captures fixed audit filters; null omits a selector and empty strings remain explicit selections.</summary>
    public AuditSelectors(string? actor = null, AuditActorType? actorType = null, string? environment = null,
        AuditEventFilter? eventClass = null, string? eventMetadata = null,
        AuditEventFilter? eventType = null, string? secretKey = null, string? secretPath = null,
        AuditUserAgentType? userAgentType = null)
    {
        if (eventClass is not null && eventClass.Parameter != AuditEventFilter.Field.EventClass ||
            eventType is not null && eventType.Parameter != AuditEventFilter.Field.EventType)
            throw new ArgumentException("Invalid native audit discriminator.");
        Actor = OptionalText(actor);
        ActorType = actorType;
        Environment = OptionalText(environment);
        EventClass = eventClass;
        EventMetadata = OptionalText(eventMetadata);
        EventType = eventType;
        SecretKey = OptionalText(secretKey);
        SecretPath = OptionalText(secretPath);
        UserAgentType = userAgentType;
    }

    private static string? OptionalText(string? value) => value is null ? null : AuditEventFilter.Text(value);

    internal (string[]? Classes, string[]? Types) CopyFilters() =>
        (EventClass?.CopyValues(), EventType?.CopyValues());

    /// <summary>Gets the selected actor coordinate, or null to omit actor filtering.</summary>
    [JsonIgnore] public string? Actor { get; }
    /// <summary>Gets the native actor discriminator, or null to omit it.</summary>
    [JsonIgnore] public AuditActorType? ActorType { get; }
    /// <summary>Gets the environment selector, or null to omit it.</summary>
    [JsonIgnore] public string? Environment { get; }
    /// <summary>Gets the scalar or repeated event-class selection, or null when omitted.</summary>
    [JsonIgnore] public AuditEventFilter? EventClass { get; }
    /// <summary>Gets the protected event-metadata selector, or null when omitted.</summary>
    [JsonIgnore] public string? EventMetadata { get; }
    /// <summary>Gets the scalar or repeated event-type selection, or null when omitted.</summary>
    [JsonIgnore] public AuditEventFilter? EventType { get; }
    /// <summary>Gets the protected secret-key selector, or null when omitted.</summary>
    [JsonIgnore] public string? SecretKey { get; }
    /// <summary>Gets the protected secret-path selector, or null when omitted.</summary>
    [JsonIgnore] public string? SecretPath { get; }
    /// <summary>Gets the native user-agent discriminator, or null to omit it.</summary>
    [JsonIgnore] public AuditUserAgentType? UserAgentType { get; }
    internal string? ActorToken => ActorType?.Value;
    internal string? UserAgentToken => UserAgentType?.Value;
    internal string Query()
    {
        string query = "";
        foreach ((string name, string? value) in new[]
        {
            ("actor", Actor), ("actorType", ActorToken), ("environment", Environment),
            ("eventMetadata", EventMetadata), ("secretKey", SecretKey), ("secretPath", SecretPath),
            ("userAgentType", UserAgentToken)
        })
            if (value is not null) query += "&" + name + "=" + Uri.EscapeDataString(value);
        return query + EventClass?.Query() + EventType?.Query();
    }
    /// <summary>Returns a marker without revealing audit selectors.</summary>
    public override string ToString() => "[AuditSelectors]";
}
