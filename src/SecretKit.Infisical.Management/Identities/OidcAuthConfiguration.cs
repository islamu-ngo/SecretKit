using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Copied OIDC configuration fields with explicit nullable template selection.</summary>
public sealed class OidcAuthConfigurationInput
{
    /// <summary>Copies bounded OIDC fields; attachment validation is performed by its operation factory.</summary>
    public OidcAuthConfigurationInput(IReadOnlyDictionary<string, string>? boundClaims = null,
        string? oidcDiscoveryUrl = null, string? boundIssuer = null, string? boundAudiences = null,
        string? boundSubject = null, string? caCert = null,
        IReadOnlyDictionary<string, string>? claimMetadataMapping = null,
        WorkloadAuthNullableText? templateId = null, WorkloadAuthTokenPolicy? policy = null)
    {
        if (oidcDiscoveryUrl is not null) WorkloadAuthJson.Uri(oidcDiscoveryUrl);
        if (boundIssuer is not null && boundIssuer.Length == 0) throw new ArgumentException("Invalid bound issuer.");
        foreach (string? value in new[] { boundIssuer, boundAudiences, boundSubject, caCert })
            WorkloadAuthJson.Text(value);
        WorkloadAuthJson.Uuid(templateId);
        OidcDiscoveryUrl = oidcDiscoveryUrl;
        BoundIssuer = boundIssuer;
        BoundAudiences = boundAudiences;
        BoundSubject = boundSubject;
        CaCert = caCert;
        TemplateId = templateId;
        BoundClaims = WorkloadAuthJson.Map(boundClaims);
        ClaimMetadataMapping = WorkloadAuthJson.Map(claimMetadataMapping);
        Policy = policy ?? new();
    }
    /// <summary>Gets discovery URL selection, or null when omitted.</summary>
    [JsonIgnore] public string? OidcDiscoveryUrl { get; }
    /// <summary>Gets issuer selection, or null when omitted.</summary>
    [JsonIgnore] public string? BoundIssuer { get; }
    /// <summary>Gets audience selection, or null when omitted.</summary>
    [JsonIgnore] public string? BoundAudiences { get; }
    /// <summary>Gets subject selection, or null when omitted.</summary>
    [JsonIgnore] public string? BoundSubject { get; }
    /// <summary>Gets CA certificate text, or null when omitted.</summary>
    [JsonIgnore] public string? CaCert { get; }
    /// <summary>Gets template selection; null omits and a Null wrapper explicitly clears on update.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? TemplateId { get; }
    /// <summary>Gets copied bound claims; null omits the map.</summary>
    [JsonIgnore] public IReadOnlyDictionary<string, string>? BoundClaims { get; }
    /// <summary>Gets copied claim-to-metadata mappings; null omits the map.</summary>
    [JsonIgnore] public IReadOnlyDictionary<string, string>? ClaimMetadataMapping { get; }
    /// <summary>Gets selected token-policy fields.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void ValidateAttach()
    {
        if (BoundClaims is null) throw new ArgumentException("OIDC attachment requires bound claims.");
        if (TemplateId is { Value: null }) throw new ArgumentException("OIDC attachment does not accept null template ID.");
    }
    internal void Write(Utf8JsonWriter writer)
    {
        WorkloadAuthJson.String(writer, field: "oidcDiscoveryUrl", value: OidcDiscoveryUrl);
        WorkloadAuthJson.String(writer, field: "boundIssuer", value: BoundIssuer);
        WorkloadAuthJson.String(writer, field: "boundAudiences", value: BoundAudiences);
        WorkloadAuthJson.String(writer, field: "boundSubject", value: BoundSubject);
        WorkloadAuthJson.String(writer, field: "caCert", value: CaCert);
        WorkloadAuthJson.Nullable(writer, "templateId", TemplateId);
        WorkloadAuthJson.Map(writer, "boundClaims", BoundClaims);
        WorkloadAuthJson.Map(writer, "claimMetadataMapping", ClaimMetadataMapping);
        Policy.Write(writer);
    }
    /// <summary>Returns a marker without OIDC selectors.</summary>
    public override string ToString() => "[OidcAuthConfigurationInput]";
}

/// <summary>Returned OIDC metadata without guessed bound-claim or mapping shapes.</summary>
public sealed class OidcAuthConfiguration : WorkloadAuthConfiguration
{
    internal OidcAuthConfiguration(IIdentityOidcAuth value)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        OidcDiscoveryUrl = CloudAuthJson.Text(value.OidcDiscoveryUrl);
        BoundIssuer = CloudAuthJson.Text(value.BoundIssuer);
        BoundAudiences = CloudAuthJson.Text(value.BoundAudiences);
        BoundSubject = CloudAuthJson.NullableText(value.BoundSubject);
        TemplateId = CloudAuthJson.NullableText(value.TemplateId);
        BoundClaims = CloudAuthJson.TrustedIps(value.BoundClaims);
        ClaimMetadataMapping = CloudAuthJson.TrustedIps(value.ClaimMetadataMapping);
    }

    internal OidcAuthConfiguration(AttachOidcAuthResultIdentityOidcAuth value) : this((IIdentityOidcAuth)value)
    {
        CaCert = WorkloadAuthJson.Certificate(value.CaCert);
    }
    /// <summary>Gets the returned discovery URL.</summary>
    [JsonIgnore] public string OidcDiscoveryUrl { get; }
    /// <summary>Gets the returned issuer constraint.</summary>
    [JsonIgnore] public string BoundIssuer { get; }
    /// <summary>Gets the returned audience constraints.</summary>
    [JsonIgnore] public string BoundAudiences { get; }
    /// <summary>Gets subject presence, retaining omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> BoundSubject { get; }
    /// <summary>Gets template presence, retaining omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> TemplateId { get; }
    /// <summary>Gets returned CA text; deletion responses leave it null.</summary>
    [JsonIgnore] public string? CaCert { get; }
    /// <summary>Gets detached bound-claims JSON, preserving omission and null without input-schema or matching assumptions.</summary>
    /// <remarks>Value explicitly exposes a GC-owned JSON snapshot, not evidence that an issuer proof is accepted.</remarks>
    [JsonIgnore] public ProjectField<JsonElement> BoundClaims { get; }
    /// <summary>Gets detached claim-mapping JSON, preserving omission and null without interpreting mapping semantics.</summary>
    /// <remarks>Value explicitly exposes a GC-owned JSON snapshot, not effective identity metadata or permission proof.</remarks>
    [JsonIgnore] public ProjectField<JsonElement> ClaimMetadataMapping { get; }
}
