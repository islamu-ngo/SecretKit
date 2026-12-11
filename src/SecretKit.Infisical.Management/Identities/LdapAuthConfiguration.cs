using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>LDAP response metadata owning optional returned CA material; dispose after inspection.</summary>
public sealed class LdapAuthConfiguration : WorkloadAuthConfiguration, IDisposable
{
    internal LdapAuthConfiguration(IIdentityLdapAuth value)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        Url = CloudAuthJson.Text(value.Url);
        SearchBase = CloudAuthJson.Text(value.SearchBase);
        SearchFilter = CloudAuthJson.Text(value.SearchFilter);
        TemplateId = CloudAuthJson.NullableText(value.TemplateId);
        AuthenticationJson.Uuid(TemplateId);
        AccessTokenPeriod = CloudAuthJson.Number(value.AccessTokenPeriod);
        LockoutEnabled = value.LockoutEnabled.HasValue ? value.LockoutEnabled.Value : null;
        LockoutThreshold = CloudAuthJson.Number(value.LockoutThreshold);
        LockoutDurationSeconds = CloudAuthJson.Number(value.LockoutDurationSeconds);
        LockoutCounterResetSeconds = CloudAuthJson.Number(value.LockoutCounterResetSeconds);
        AllowedFields = CloudAuthJson.TrustedIps(value.AllowedFields);
    }

    internal LdapAuthConfiguration(GetLdapAuthResultIdentityLdapAuth value, WireMaterialScope scope) : this(value)
    {
        BindDN = CloudAuthJson.Text(value.BindDN);
        if (value.LdapCaCertificate.HasValue)
        {
            LdapCaCertificate = ExternalAuthJson.BoundedMaterial(value.LdapCaCertificate.Value);
            scope.Transfer(LdapCaCertificate);
        }
    }
    /// <summary>Gets the returned directory URL.</summary>
    [JsonIgnore] public string Url { get; }
    /// <summary>Gets the returned directory search base.</summary>
    [JsonIgnore] public string SearchBase { get; }
    /// <summary>Gets the returned search filter.</summary>
    [JsonIgnore] public string SearchFilter { get; }
    /// <summary>Gets template presence, retaining explicit null and omission.</summary>
    [JsonIgnore] public ProjectField<string> TemplateId { get; }
    /// <summary>Gets reported token period seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenPeriod { get; }
    /// <summary>Gets reported lockout switch, or null when absent.</summary>
    [JsonIgnore] public bool? LockoutEnabled { get; }
    /// <summary>Gets reported failed-attempt threshold, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? LockoutThreshold { get; }
    /// <summary>Gets reported lockout duration seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? LockoutDurationSeconds { get; }
    /// <summary>Gets reported counter reset seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? LockoutCounterResetSeconds { get; }
    /// <summary>Gets detached allowed-fields JSON, preserving omission and null without interpreting directory predicates.</summary>
    /// <remarks>Value explicitly exposes a GC-owned JSON snapshot, not evidence of directory matching or effective access.</remarks>
    [JsonIgnore] public ProjectField<JsonElement> AllowedFields { get; }
    /// <summary>Gets returned bind DN for inspection responses; other operations leave it null.</summary>
    [JsonIgnore] public string? BindDN { get; }
    /// <summary>Gets owned returned LDAP CA material, or null when not returned.</summary>
    [JsonIgnore] public SecretMaterial? LdapCaCertificate { get; }
    /// <summary>Disposes returned LDAP CA material, not remote directory credentials.</summary>
    public void Dispose() => LdapCaCertificate?.Dispose();
}

/// <summary>Native LDAP lockout-clear acknowledgement, not evidence of subsequent authentication.</summary>
public sealed class LdapAuthLockoutResult
{
    internal LdapAuthLockoutResult(ManagementNumber deleted) => Deleted = deleted;
    /// <summary>Gets the provider-reported deleted lockout count.</summary>
    [JsonIgnore] public ManagementNumber Deleted { get; }
    /// <summary>Returns a marker without identity or directory details.</summary>
    public override string ToString() => "[LdapAuthLockoutResult]";
}
