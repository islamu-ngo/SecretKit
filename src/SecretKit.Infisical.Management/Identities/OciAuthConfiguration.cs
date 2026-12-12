using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>OCI authentication input with explicit tenancy and nullable username constraints.</summary>
public sealed class OciAuthConfigurationInput
{
    /// <summary>Captures tenancy and optional username intent; a Null wrapper explicitly sends JSON null.</summary>
    public OciAuthConfigurationInput(string tenancyOcid, WorkloadAuthNullableText? allowedUsernames = null,
        WorkloadAuthTokenPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(tenancyOcid);
        ExternalAuthJson.Text(tenancyOcid, 1);
        ExternalAuthJson.Text(allowedUsernames?.Value, maximum: 500);
        TenancyOcid = tenancyOcid;
        AllowedUsernames = allowedUsernames;
        Policy = policy ?? new();
    }
    /// <summary>Gets the selected tenancy OCID.</summary>
    [JsonIgnore] public string TenancyOcid { get; }
    /// <summary>Gets username selection; null omits, while a Null wrapper sends explicit null.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? AllowedUsernames { get; }
    /// <summary>Gets selected token-policy fields.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteString(propertyName: "tenancyOcid", value: TenancyOcid);
        WorkloadAuthJson.Nullable(writer, "allowedUsernames", AllowedUsernames);
        Policy.Write(writer);
    }
    /// <summary>Returns a marker without tenancy or username selectors.</summary>
    public override string ToString() => "[OciAuthConfigurationInput]";
}

/// <summary>Returned OCI authentication metadata without inferred permissions.</summary>
public sealed class OciAuthConfiguration : WorkloadAuthConfiguration
{
    internal OciAuthConfiguration(AttachOciAuthResultIdentityOciAuth value)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        TenancyOcid = CloudAuthJson.Text(value.TenancyOcid);
        Type = CloudAuthJson.Text(value.Type);
        AllowedUsernames = CloudAuthJson.NullableText(value.AllowedUsernames);
        AccessTokenPeriod = CloudAuthJson.Number(value.AccessTokenPeriod);
    }
    /// <summary>Gets the returned tenancy OCID.</summary>
    [JsonIgnore] public string TenancyOcid { get; }
    /// <summary>Gets the native returned authentication type.</summary>
    [JsonIgnore] public string Type { get; }
    /// <summary>Gets username-constraint presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> AllowedUsernames { get; }
    /// <summary>Gets reported token period seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenPeriod { get; }
}
