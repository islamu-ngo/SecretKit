using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Protected stored settings, not stored credentials or issuer acceptance.</summary>
public sealed class IdentityTemplateConfigurationSummary
{
    internal IdentityTemplateConfigurationSummary(CreateIdentityAuthTemplateResultVariant1TemplateFields fields)
    {
        Url = Text(fields.Url);
        BindDn = Text(fields.BindDN);
        SearchBase = Text(fields.SearchBase);
        LdapCaCertificate = Certificate(fields.LdapCaCertificate, 16384);
    }

    internal IdentityTemplateConfigurationSummary(CreateIdentityAuthTemplateResultVariant2TemplateFields fields)
    {
        HasKubernetesHost = fields.KubernetesHost.HasValue || fields.KubernetesHost.IsNull;
        HasGatewayId = fields.GatewayId.HasValue || fields.GatewayId.IsNull;
        HasGatewayPoolId = fields.GatewayPoolId.HasValue || fields.GatewayPoolId.IsNull;
        KubernetesHost = Text(fields.KubernetesHost, 255);
        GatewayId = Text(fields.GatewayId);
        GatewayPoolId = Text(fields.GatewayPoolId);
        CaCertificate = Certificate(fields.CaCert, 102400);
        AllowedAudience = Text(fields.AllowedAudience, 1000);
        TokenReviewMode = Text(fields.TokenReviewMode);
        VerifyTlsCertificate = fields.VerifyTlsCertificate.HasValue ? fields.VerifyTlsCertificate.Value : null;
    }

    internal IdentityTemplateConfigurationSummary(CreateIdentityAuthTemplateResultVariant3TemplateFields fields)
    {
        OidcDiscoveryUrl = CloudAuthJson.Text(fields.OidcDiscoveryUrl);
        BoundIssuer = fields.BoundIssuer.Length <= 2048 ? fields.BoundIssuer : throw new ManagementContractException(SecretStatus.Unknown);
        BoundAudiences = Text(fields.BoundAudiences);
        CaCertificate = Certificate(fields.CaCert, 102400);
    }

    /// <summary>Gets returned LDAP URL, or null when absent or not an LDAP template.</summary>
    [JsonIgnore] public string? Url { get; }
    /// <summary>Gets returned LDAP bind DN, or null when not supplied.</summary>
    [JsonIgnore] public string? BindDn { get; }
    /// <summary>Gets returned LDAP search base, or null when not supplied.</summary>
    [JsonIgnore] public string? SearchBase { get; }
    /// <summary>Gets returned LDAP CA certificate text, or null when not supplied; no bind credential is exported.</summary>
    [JsonIgnore] public string? LdapCaCertificate { get; }
    /// <summary>Gets returned OIDC discovery URL, or null for another method.</summary>
    [JsonIgnore] public string? OidcDiscoveryUrl { get; }
    /// <summary>Gets returned OIDC issuer constraint, or null for another method.</summary>
    [JsonIgnore] public string? BoundIssuer { get; }
    /// <summary>Gets returned OIDC audience constraints, or null when absent.</summary>
    [JsonIgnore] public string? BoundAudiences { get; }
    /// <summary>Gets returned OIDC or Kubernetes CA text, or null when absent.</summary>
    [JsonIgnore] public string? CaCertificate { get; }
    /// <summary>Gets whether a Kubernetes host field was returned, even if explicitly null.</summary>
    [JsonIgnore] public bool HasKubernetesHost { get; }
    /// <summary>Gets returned Kubernetes host text; use HasKubernetesHost to distinguish absent from null.</summary>
    [JsonIgnore] public string? KubernetesHost { get; }
    /// <summary>Gets whether a gateway identifier field was returned, even if null.</summary>
    [JsonIgnore] public bool HasGatewayId { get; }
    /// <summary>Gets returned gateway identifier; use HasGatewayId to distinguish absence.</summary>
    [JsonIgnore] public string? GatewayId { get; }
    /// <summary>Gets whether a gateway-pool identifier field was returned, even if null.</summary>
    [JsonIgnore] public bool HasGatewayPoolId { get; }
    /// <summary>Gets returned gateway-pool identifier; use HasGatewayPoolId to distinguish absence.</summary>
    [JsonIgnore] public string? GatewayPoolId { get; }
    /// <summary>Gets returned Kubernetes audience constraint, or null when absent.</summary>
    [JsonIgnore] public string? AllowedAudience { get; }
    /// <summary>Gets returned API/gateway review mode, or null when absent.</summary>
    [JsonIgnore] public string? TokenReviewMode { get; }
    /// <summary>Gets reported provider-side TLS-verification state, or null when absent.</summary>
    [JsonIgnore] public bool? VerifyTlsCertificate { get; }
    /// <summary>Returns a marker without template configuration details.</summary>
    public override string ToString() => "[IdentityTemplateConfigurationSummary]";

    private static string? Text(WireOptional<string> field, int maximum = 16384) => !field.HasValue ? null :
        field.Value.Length <= maximum ? field.Value : throw new ManagementContractException(SecretStatus.Unknown);

    // Certificate text is explicitly exposed by this public metadata contract. Custody keeps the wire owner.
    private static string? Certificate(WireOptional<SecretMaterial> field, int maximum) => !field.HasValue ? null :
        field.Value.Use(maximum, static (text, limit) => text.Length <= limit ? new string(text) :
            throw new ManagementContractException(SecretStatus.Unknown));
}
