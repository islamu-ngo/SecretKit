using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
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
        KubernetesHost = TextField(fields.KubernetesHost, 255);
        GatewayId = TextField(fields.GatewayId);
        GatewayPoolId = TextField(fields.GatewayPoolId);
        CaCertificate = Certificate(fields.CaCert, 102400);
        AllowedAudience = Text(fields.AllowedAudience, 1000);
        TokenReviewMode = Text(fields.TokenReviewMode);
        VerifyTlsCertificate = fields.VerifyTlsCertificate.HasValue ? fields.VerifyTlsCertificate.Value : null;
    }

    internal IdentityTemplateConfigurationSummary(CreateIdentityAuthTemplateResultVariant3TemplateFields fields)
    {
        OidcDiscoveryUrl = CloudAuthJson.Text(fields.OidcDiscoveryUrl);
        BoundIssuer = fields.BoundIssuer.Length <= 2048 ? fields.BoundIssuer : throw new ManagementContractException(SecretErrorCode.Unknown);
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
    /// <summary>Gets returned Kubernetes host text, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> KubernetesHost { get; }
    /// <summary>Gets returned gateway identifier, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> GatewayId { get; }
    /// <summary>Gets returned gateway-pool identifier, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> GatewayPoolId { get; }
    /// <summary>Gets returned Kubernetes audience constraint, or null when absent.</summary>
    [JsonIgnore] public string? AllowedAudience { get; }
    /// <summary>Gets returned API/gateway review mode, or null when absent.</summary>
    [JsonIgnore] public string? TokenReviewMode { get; }
    /// <summary>Gets reported provider-side TLS-verification state, or null when absent.</summary>
    [JsonIgnore] public bool? VerifyTlsCertificate { get; }
    /// <summary>Returns a marker without template configuration details.</summary>
    public override string ToString() => "[IdentityTemplateConfigurationSummary]";

    private static string? Text(WireOptional<string> field, int maximum = 16384) => !field.HasValue ? null :
        field.Value.Length <= maximum ? field.Value : throw new ManagementContractException(SecretErrorCode.Unknown);

    private static ProjectField<string> TextField(WireOptional<string> field, int maximum = 16384) =>
        field.HasValue ? ProjectField<string>.Present(Text(field, maximum)!) :
        field.IsNull ? ProjectField<string>.Null() : default;

    // Certificate text is explicitly exposed by this public metadata contract. Custody keeps the wire owner.
    private static string? Certificate(WireOptional<SecretMaterial> field, int maximum) => !field.HasValue ? null :
        field.Value.Use(maximum, static (text, limit) => text.Length <= limit ? new string(text) :
            throw new ManagementContractException(SecretErrorCode.Unknown));
}
