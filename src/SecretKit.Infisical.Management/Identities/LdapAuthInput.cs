using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native LDAP attribute predicate; no effective permission claim.</summary>
public sealed class LdapAuthAllowedField
{
    /// <summary>Captures a bounded native LDAP attribute predicate without evaluating directory access.</summary>
    public LdapAuthAllowedField(string key, string value)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(value);
        WorkloadAuthJson.Text(key);
        WorkloadAuthJson.Text(value);
        Key = key;
        Value = value;
    }
    /// <summary>Gets the selected LDAP attribute name.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>Gets the selected protected attribute value.</summary>
    [JsonIgnore] public string Value { get; }
    /// <summary>Returns a marker without LDAP predicates.</summary>
    public override string ToString() => "[LdapAuthAllowedField]";
}

/// <summary>Shared optional LDAP policy; omitted values never acquire server defaults.</summary>
public sealed class LdapAuthSettings
{
    /// <summary>Copies optional LDAP settings; null fields are omitted and empty predicate arrays remain explicit.</summary>
    public LdapAuthSettings(string? searchFilter = null, IEnumerable<LdapAuthAllowedField>? allowedFields = null,
        bool? lockoutEnabled = null, double? lockoutThreshold = null, double? lockoutDurationSeconds = null,
        double? lockoutCounterResetSeconds = null, WorkloadAuthTokenPolicy? policy = null)
    {
        ExternalAuthJson.Text(searchFilter, 1);
        ExternalAuthJson.Range(lockoutThreshold, minimum: 1, maximum: 30);
        ExternalAuthJson.Range(lockoutDurationSeconds, minimum: 30, maximum: 86400);
        ExternalAuthJson.Range(lockoutCounterResetSeconds, minimum: 5, maximum: 3600);
        var copy = allowedFields?.Take(101).ToArray();
        if (copy is not null && (copy.Length > 100 || copy.Any(field => field is null)))
            throw new ArgumentException("Invalid LDAP field budget.");
        SearchFilter = searchFilter;
        AllowedFields = copy is null ? null : Array.AsReadOnly(copy);
        LockoutEnabled = lockoutEnabled;
        LockoutThreshold = lockoutThreshold;
        LockoutDurationSeconds = lockoutDurationSeconds;
        LockoutCounterResetSeconds = lockoutCounterResetSeconds;
        Policy = policy ?? new();
    }
    /// <summary>Gets the optional search filter; null leaves it omitted.</summary>
    [JsonIgnore] public string? SearchFilter { get; }
    /// <summary>Gets copied allowed-field predicates, or null when omitted.</summary>
    [JsonIgnore] public IReadOnlyList<LdapAuthAllowedField>? AllowedFields { get; }
    /// <summary>Gets the explicit lockout switch, or null when omitted.</summary>
    [JsonIgnore] public bool? LockoutEnabled { get; }
    /// <summary>Gets the selected failed-attempt threshold, or null when omitted.</summary>
    [JsonIgnore] public double? LockoutThreshold { get; }
    /// <summary>Gets selected lockout duration seconds, or null when omitted.</summary>
    [JsonIgnore] public double? LockoutDurationSeconds { get; }
    /// <summary>Gets selected counter reset seconds, or null when omitted.</summary>
    [JsonIgnore] public double? LockoutCounterResetSeconds { get; }
    /// <summary>Gets selected token-policy fields without inferring defaults.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        WorkloadAuthJson.String(writer, field: "searchFilter", value: SearchFilter);
        if (AllowedFields is not null)
        {
            writer.WriteStartArray("allowedFields");
            foreach (var field in AllowedFields)
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "key", value: field.Key);
                writer.WriteString(propertyName: "value", field.Value);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        if (LockoutEnabled is { } enabled) writer.WriteBoolean("lockoutEnabled", enabled);
        ExternalAuthJson.Number(writer, "lockoutThreshold", LockoutThreshold);
        ExternalAuthJson.Number(writer, "lockoutDurationSeconds", LockoutDurationSeconds);
        ExternalAuthJson.Number(writer, "lockoutCounterResetSeconds", LockoutCounterResetSeconds);
        Policy.Write(writer);
    }
    /// <summary>Returns a marker without LDAP settings.</summary>
    public override string ToString() => "[LdapAuthSettings]";
}

/// <summary>Two established undiscriminated attachment alternatives. Owns copied bind material.</summary>
public sealed class LdapAuthConfigurationInput : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SecretMaterial? _bindPass;
    private readonly SecretMaterial? _certificate;
    private bool _disposed;
    private LdapAuthConfigurationInput(string? templateId, string? url, string? bindDN, SecretMaterial? bindPass,
        string? searchBase, SecretMaterial? ldapCaCertificate, LdapAuthSettings? settings, bool update)
    {
        ExternalAuthJson.Text(templateId);
        ExternalAuthJson.Text(url, update ? 1 : 0);
        ExternalAuthJson.Text(bindDN, update ? 1 : 0);
        ExternalAuthJson.Text(searchBase, update ? 1 : 0);
        ExternalAuthJson.Secret(ldapCaCertificate);
        ExternalAuthJson.Secret(bindPass, update ? 1 : 0);
        TemplateId = templateId;
        Url = url;
        BindDN = bindDN;
        SearchBase = searchBase;
        Settings = settings ?? new();
        if (!update) ExternalAuthJson.AttachPolicy(Settings.Policy);
        IsUpdate = update;
        _bindPass = bindPass?.Copy();
        try { _certificate = ldapCaCertificate?.Copy(); }
        catch { _bindPass?.Dispose(); throw; }
    }
    /// <summary>Creates attachment from a template and copies optional CA material; caller retains the originals.</summary>
    public static LdapAuthConfigurationInput FromTemplate(string templateId, SecretMaterial? ldapCaCertificate = null,
        LdapAuthSettings? settings = null)
    {
        ArgumentNullException.ThrowIfNull(templateId);
        return new(templateId, url: null, bindDN: null, bindPass: null, searchBase: null, ldapCaCertificate, settings, update: false);
    }
    /// <summary>Creates attachment from explicit connection fields, copying bind password and optional CA material.</summary>
    public static LdapAuthConfigurationInput FromConnection(string url, string bindDN, SecretMaterial bindPass,
        string searchBase, SecretMaterial? ldapCaCertificate = null, LdapAuthSettings? settings = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(bindDN);
        ArgumentNullException.ThrowIfNull(bindPass);
        ArgumentNullException.ThrowIfNull(searchBase);
        return new(null, url, bindDN, bindPass, searchBase, ldapCaCertificate, settings, update: false);
    }
    /// <summary>Creates update input; null fields omit changes and supplied bind material is copied.</summary>
    public static LdapAuthConfigurationInput Patch(string? templateId = null, string? url = null,
        string? bindDN = null, SecretMaterial? bindPass = null, string? searchBase = null,
        LdapAuthSettings? settings = null) => new(templateId, url, bindDN, bindPass, searchBase, null, settings, update: true);
    /// <summary>Gets the template selector, or null when omitted.</summary>
    [JsonIgnore] public string? TemplateId { get; }
    /// <summary>Gets the directory URL, or null when omitted.</summary>
    [JsonIgnore] public string? Url { get; }
    /// <summary>Gets the bind distinguished name, or null when omitted.</summary>
    [JsonIgnore] public string? BindDN { get; }
    /// <summary>Gets the search base, or null when omitted.</summary>
    [JsonIgnore] public string? SearchBase { get; }
    /// <summary>Gets selected LDAP policy and predicate settings.</summary>
    [JsonIgnore] public LdapAuthSettings Settings { get; }
    /// <summary>Gets whether this input is valid for the update path rather than attachment.</summary>
    [JsonIgnore] public bool IsUpdate { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            WorkloadAuthJson.String(writer, field: "templateId", value: TemplateId);
            WorkloadAuthJson.String(writer, field: "url", value: Url);
            WorkloadAuthJson.String(writer, field: "bindDN", value: BindDN);
            WorkloadAuthJson.WriteSecret(writer, "bindPass", _bindPass);
            WorkloadAuthJson.String(writer, field: "searchBase", value: SearchBase);
            WorkloadAuthJson.WriteSecret(writer, "ldapCaCertificate", _certificate);
            Settings.Write(writer);
        }
    }
    /// <summary>Disposes owned bind-password and certificate copies and prevents further serialization.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _bindPass?.Dispose();
            _certificate?.Dispose();
        }
    }
    /// <summary>Returns a marker without bind material or connection coordinates.</summary>
    public override string ToString() => "[LdapAuthConfigurationInput]";
}
