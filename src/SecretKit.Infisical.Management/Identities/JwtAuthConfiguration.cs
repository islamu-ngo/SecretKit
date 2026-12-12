using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native JWT verification configuration selection.</summary>
public enum JwtAuthConfigurationType { /** <summary>Uses a remote JSON Web Key Set.</summary> */ Jwks, /** <summary>Uses explicitly supplied public keys.</summary> */ Static }

/// <summary>Both native discriminators retain every established optional field.</summary>
public sealed class JwtAuthConfigurationInput
{
    /// <summary>Copies JWT settings; JWKS requires an absolute URL and static mode requires public keys.</summary>
    public JwtAuthConfigurationInput(JwtAuthConfigurationType configurationType, string? jwksUrl = null,
        IEnumerable<string>? publicKeys = null, IReadOnlyDictionary<string, string>? boundClaims = null,
        string? jwksCaCert = null, string? boundIssuer = null, string? boundAudiences = null,
        string? boundSubject = null, WorkloadAuthTokenPolicy? policy = null)
    {
        if (!Enum.IsDefined(configurationType)) throw new ArgumentException("Invalid JWT configuration type.");
        ConfigurationType = configurationType;
        WorkloadAuthJson.Text(jwksUrl);
        WorkloadAuthJson.Text(jwksCaCert);
        WorkloadAuthJson.Text(boundIssuer);
        WorkloadAuthJson.Text(boundAudiences);
        WorkloadAuthJson.Text(boundSubject);
        PublicKeys = WorkloadAuthJson.Strings(publicKeys, configurationType == JwtAuthConfigurationType.Static);
        if (configurationType == JwtAuthConfigurationType.Jwks) WorkloadAuthJson.Uri(jwksUrl);
        else if (PublicKeys is null) throw new ArgumentException("Static JWT configuration requires public keys.");
        JwksUrl = jwksUrl;
        JwksCaCert = jwksCaCert;
        BoundIssuer = boundIssuer;
        BoundAudiences = boundAudiences;
        BoundSubject = boundSubject;
        BoundClaims = WorkloadAuthJson.Map(boundClaims);
        Policy = policy ?? new();
    }
    /// <summary>Gets the explicit JWKS/static discriminator.</summary>
    [JsonIgnore] public JwtAuthConfigurationType ConfigurationType { get; }
    /// <summary>Gets the selected JWKS URL, or null when omitted.</summary>
    [JsonIgnore] public string? JwksUrl { get; }
    /// <summary>Gets selected JWKS CA text, or null when omitted.</summary>
    [JsonIgnore] public string? JwksCaCert { get; }
    /// <summary>Gets copied public keys, or null when omitted.</summary>
    [JsonIgnore] public IReadOnlyList<string>? PublicKeys { get; }
    /// <summary>Gets copied bound claims; attachment requires presence, distinct from an empty map.</summary>
    [JsonIgnore] public IReadOnlyDictionary<string, string>? BoundClaims { get; }
    /// <summary>Gets the bound issuer, or null when omitted.</summary>
    [JsonIgnore] public string? BoundIssuer { get; }
    /// <summary>Gets native bound audiences, or null when omitted.</summary>
    [JsonIgnore] public string? BoundAudiences { get; }
    /// <summary>Gets the bound subject, or null when omitted.</summary>
    [JsonIgnore] public string? BoundSubject { get; }
    /// <summary>Gets selected token-policy fields, not provider defaults.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void ValidateAttach()
    {
        if (BoundClaims is null) throw new ArgumentException("JWT attachment requires bound claims.");
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteString(propertyName: "configurationType", value: ConfigurationType == JwtAuthConfigurationType.Jwks ? "jwks" : "static");
        WorkloadAuthJson.String(writer, field: "jwksUrl", value: JwksUrl);
        WorkloadAuthJson.String(writer, field: "jwksCaCert", value: JwksCaCert);
        WorkloadAuthJson.Strings(writer, "publicKeys", PublicKeys);
        WorkloadAuthJson.Map(writer, "boundClaims", BoundClaims);
        WorkloadAuthJson.String(writer, field: "boundIssuer", value: BoundIssuer);
        WorkloadAuthJson.String(writer, field: "boundAudiences", value: BoundAudiences);
        WorkloadAuthJson.String(writer, field: "boundSubject", value: BoundSubject);
        Policy.Write(writer);
    }
    /// <summary>Returns a marker without JWT settings.</summary>
    public override string ToString() => "[JwtAuthConfigurationInput]";
}

/// <summary>Returned JWT metadata; does not verify a workload proof.</summary>
public sealed class JwtAuthConfiguration : WorkloadAuthConfiguration
{
    internal JwtAuthConfiguration(IIdentityJwtAuth value)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        ConfigurationType = CloudAuthJson.Text(value.ConfigurationType);
        JwksUrl = CloudAuthJson.Text(value.JwksUrl);
        BoundIssuer = CloudAuthJson.Text(value.BoundIssuer);
        BoundAudiences = CloudAuthJson.Text(value.BoundAudiences);
        BoundSubject = CloudAuthJson.Text(value.BoundSubject);
        BoundClaims = CloudAuthJson.TrustedIps(value.BoundClaims);
        AccessTokenPeriod = CloudAuthJson.Number(value.AccessTokenPeriod);
    }

    internal JwtAuthConfiguration(AttachJwtAuthResultIdentityJwtAuth value) : this((IIdentityJwtAuth)value)
    {
        JwksCaCert = CloudAuthJson.Text(value.JwksCaCert);
        if (value.PublicKeys.Length > 100 || value.PublicKeys.Any(key => key is null || key.Length > 16384))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        PublicKeys = Array.AsReadOnly(value.PublicKeys);
    }
    /// <summary>Gets the native returned verification discriminator.</summary>
    [JsonIgnore] public string ConfigurationType { get; }
    /// <summary>Gets the returned JWKS URL.</summary>
    [JsonIgnore] public string JwksUrl { get; }
    /// <summary>Gets returned JWKS CA text; deletion responses leave it null.</summary>
    [JsonIgnore] public string? JwksCaCert { get; }
    /// <summary>Gets returned public keys; deletion responses leave them null.</summary>
    [JsonIgnore] public IReadOnlyList<string>? PublicKeys { get; }
    /// <summary>Gets the returned issuer constraint.</summary>
    [JsonIgnore] public string BoundIssuer { get; }
    /// <summary>Gets the returned audience constraints.</summary>
    [JsonIgnore] public string BoundAudiences { get; }
    /// <summary>Gets the returned subject constraint.</summary>
    [JsonIgnore] public string BoundSubject { get; }
    /// <summary>Gets reported token period seconds, or null when absent.</summary>
    [JsonIgnore] public ManagementNumber? AccessTokenPeriod { get; }
    /// <summary>Gets detached bound-claims JSON, preserving omission and null without input-schema or matching assumptions.</summary>
    /// <remarks>Value explicitly exposes a GC-owned JSON snapshot, not evidence that an issuer proof is accepted.</remarks>
    [JsonIgnore] public ProjectField<JsonElement> BoundClaims { get; }
}
