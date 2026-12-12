using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native metadata and uninterpreted returned JSON, never a provider permission attestation.</summary>
public abstract class WorkloadAuthConfiguration
{
    private protected WorkloadAuthConfiguration(string id, string identityId,
        DateTimeOffset createdAt, DateTimeOffset updatedAt, ManagementNumber? ttl, ManagementNumber? maxTtl,
        ManagementNumber? uses, ProjectField<JsonElement> trustedIps)
    {
        Id = id;
        IdentityId = identityId;
        CreatedAt = createdAt;
        UpdatedAt = updatedAt;
        AccessTokenTTL = ttl;
        AccessTokenMaxTTL = maxTtl;
        AccessTokenNumUsesLimit = uses;
        AccessTokenTrustedIps = trustedIps;
    }

    private protected WorkloadAuthConfiguration(JsonElement value, string identityId)
    {
        ManagementJson.RequireEqual(value, field: "identityId", expected: identityId);
        Id = ManagementJson.Required(value, "id");
        IdentityId = ManagementJson.Required(value, "identityId");
        AuthenticationJson.Uuid(Id);
        AuthenticationJson.Uuid(IdentityId);
        CreatedAt = AuthenticationJson.Date(value, "createdAt")!.Value;
        UpdatedAt = AuthenticationJson.Date(value, "updatedAt")!.Value;
        AccessTokenTTL = WorkloadAuthJson.Number(value, "accessTokenTTL");
        AccessTokenMaxTTL = WorkloadAuthJson.Number(value, "accessTokenMaxTTL");
        AccessTokenNumUsesLimit = WorkloadAuthJson.Number(value, "accessTokenNumUsesLimit");
        AccessTokenTrustedIps = AuthenticationJson.JsonField(value, "accessTokenTrustedIps");
    }
    /// <summary>Gets the returned authentication-configuration identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned identity identifier matched to the selection.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the returned configuration creation time.</summary>
    [JsonIgnore] public DateTimeOffset CreatedAt { get; }
    /// <summary>Gets the returned configuration update time.</summary>
    [JsonIgnore] public DateTimeOffset UpdatedAt { get; }
    /// <summary>Gets reported TTL seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenTTL { get; }
    /// <summary>Gets reported maximum TTL seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenMaxTTL { get; }
    /// <summary>Gets reported token-use limit, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenNumUsesLimit { get; }
    /// <summary>Gets detached returned JSON, preserving omission and null without interpreting trusted-IP policy.</summary>
    /// <remarks>Value explicitly exposes a GC-owned JSON snapshot; it is not clearable secret storage or authorization proof.</remarks>
    [JsonIgnore] public ProjectField<JsonElement> AccessTokenTrustedIps { get; }
    /// <summary>Returns a marker without identity configuration details.</summary>
    public override string ToString() => "[WorkloadAuthConfiguration]";
}
