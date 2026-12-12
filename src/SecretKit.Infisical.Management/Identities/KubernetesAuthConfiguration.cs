using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native Kubernetes token-review routing.</summary>
public enum KubernetesTokenReviewMode { /** <summary>Reviews tokens through the Kubernetes API.</summary> */ Api, /** <summary>Reviews tokens through a selected gateway.</summary> */ Gateway }

/// <summary>Provider-side verification of the Kubernetes API certificate. This does not change SDK transport trust.</summary>
public enum KubernetesCertificateVerification
{
    /// <summary>Require the provider to verify the API certificate.</summary>
    Required,
    /// <summary>Explicitly disable provider-side verification.</summary>
    Disabled
}

/// <summary>Host-selected reviewer or template configuration; owns a copy of reviewer material.</summary>
public sealed class KubernetesAuthConfigurationInput : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SecretMaterial? _reviewer;
    private bool _disposed;
    /// <summary>Copies optional reviewer material; caller retains the input material, and must dispose this independent copy.</summary>
    public KubernetesAuthConfigurationInput(string? allowedNames = null, string? allowedNamespaces = null,
        string? allowedAudience = null, string? caCert = null, WorkloadAuthNullableText? kubernetesHost = null,
        WorkloadAuthNullableText? gatewayId = null, WorkloadAuthNullableText? gatewayPoolId = null,
        WorkloadAuthNullableText? templateId = null, SecretMaterial? tokenReviewerJwt = null,
        bool clearTokenReviewerJwt = false, KubernetesTokenReviewMode? tokenReviewMode = null,
        KubernetesCertificateVerification? verifyTlsCertificate = null, WorkloadAuthTokenPolicy? policy = null)
    {
        WorkloadAuthJson.Text(allowedNames);
        WorkloadAuthJson.Text(allowedNamespaces);
        WorkloadAuthJson.Text(caCert);
        WorkloadAuthJson.Text(allowedAudience, 1000);
        if (kubernetesHost?.Value is { } host && (host.Length is < 1 or > 255))
            throw new ArgumentException("Invalid Kubernetes host.");
        WorkloadAuthJson.Uuid(gatewayId);
        WorkloadAuthJson.Uuid(gatewayPoolId);
        WorkloadAuthJson.Uuid(templateId);
        ValidateMode(tokenReviewMode, verifyTlsCertificate);
        if (clearTokenReviewerJwt && tokenReviewerJwt is not null) throw new ArgumentException("Conflicting reviewer inputs.");
        WorkloadAuthJson.Secret(tokenReviewerJwt);
        AllowedNames = allowedNames;
        AllowedNamespaces = allowedNamespaces;
        AllowedAudience = allowedAudience;
        CaCert = caCert;
        KubernetesHost = kubernetesHost;
        GatewayId = gatewayId;
        GatewayPoolId = gatewayPoolId;
        TemplateId = templateId;
        TokenReviewMode = tokenReviewMode;
        VerifyTlsCertificate = verifyTlsCertificate;
        ClearTokenReviewerJwt = clearTokenReviewerJwt;
        Policy = policy ?? new();
        _reviewer = tokenReviewerJwt?.Copy();
    }
    private static void ValidateMode(KubernetesTokenReviewMode? tokenReviewMode, KubernetesCertificateVerification? verifyTlsCertificate)
    {
        if (tokenReviewMode is { } mode && !Enum.IsDefined(mode)) throw new ArgumentException("Invalid review mode.");
        if (verifyTlsCertificate is { } verification && !Enum.IsDefined(verification))
            throw new ArgumentOutOfRangeException(nameof(verifyTlsCertificate));
    }

    /// <summary>Gets allowed service-account names, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedNames { get; }
    /// <summary>Gets allowed namespaces, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedNamespaces { get; }
    /// <summary>Gets allowed audience, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedAudience { get; }
    /// <summary>Gets CA certificate text, or null when omitted.</summary>
    [JsonIgnore] public string? CaCert { get; }
    /// <summary>Gets host selection; null omits and a Null wrapper sends JSON null.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? KubernetesHost { get; }
    /// <summary>Gets gateway selection, retaining explicit null versus omission.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? GatewayId { get; }
    /// <summary>Gets gateway-pool selection, retaining explicit null versus omission.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? GatewayPoolId { get; }
    /// <summary>Gets template selection; explicit null is rejected on attachment.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? TemplateId { get; }
    /// <summary>Gets review-mode selection, or null when omitted.</summary>
    [JsonIgnore] public KubernetesTokenReviewMode? TokenReviewMode { get; }
    /// <summary>Gets provider-side TLS-verification selection, or null when omitted; not the SDK transport policy.</summary>
    [JsonIgnore] public KubernetesCertificateVerification? VerifyTlsCertificate { get; }
    /// <summary>Gets whether update serialization explicitly clears the reviewer token.</summary>
    [JsonIgnore] public bool ClearTokenReviewerJwt { get; }
    /// <summary>Gets selected token-policy fields.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void ValidateAttach()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (AllowedNames is null || AllowedNamespaces is null)
                throw new ArgumentException("Kubernetes attachment requires names and namespaces.");
            if (TemplateId is { Value: null } || ClearTokenReviewerJwt)
                throw new ArgumentException("Kubernetes attachment does not accept null template or reviewer.");
        }
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            WorkloadAuthJson.String(writer, field: "allowedNames", value: AllowedNames);
            WorkloadAuthJson.String(writer, field: "allowedNamespaces", value: AllowedNamespaces);
            WorkloadAuthJson.String(writer, field: "allowedAudience", value: AllowedAudience);
            WorkloadAuthJson.String(writer, field: "caCert", value: CaCert);
            WorkloadAuthJson.Nullable(writer, "kubernetesHost", KubernetesHost);
            WorkloadAuthJson.Nullable(writer, "gatewayId", GatewayId);
            WorkloadAuthJson.Nullable(writer, "gatewayPoolId", GatewayPoolId);
            WorkloadAuthJson.Nullable(writer, "templateId", TemplateId);
            WorkloadAuthJson.WriteSecret(writer, "tokenReviewerJwt", _reviewer);
            if (_reviewer is null && ClearTokenReviewerJwt) writer.WriteNull("tokenReviewerJwt");
            if (TokenReviewMode is { } mode) writer.WriteString(propertyName: "tokenReviewMode", value: mode == KubernetesTokenReviewMode.Api ? "api" : "gateway");
            if (VerifyTlsCertificate is { } verify) writer.WriteBoolean("verifyTlsCertificate", verify == KubernetesCertificateVerification.Required);
            Policy.Write(writer);
        }
    }
    /// <summary>Disposes the independent reviewer copy and prevents further serialization of this input.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _reviewer?.Dispose();
        }
    }
    /// <summary>Returns a marker without reviewer material or selectors.</summary>
    public override string ToString() => "[KubernetesAuthConfigurationInput]";
}

/// <summary>Reviewer material is protected and disposable, not an SDK credential source.</summary>
public sealed class KubernetesAuthConfiguration : WorkloadAuthConfiguration, IDisposable
{
    internal KubernetesAuthConfiguration(IIdentityKubernetesAuth value)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        AllowedAudience = CloudAuthJson.Text(value.AllowedAudience);
        AllowedNames = CloudAuthJson.Text(value.AllowedNames);
        AllowedNamespaces = CloudAuthJson.Text(value.AllowedNamespaces);
        GatewayId = CloudAuthJson.NullableText(value.GatewayId);
        GatewayPoolId = CloudAuthJson.NullableText(value.GatewayPoolId);
        KubernetesHost = CloudAuthJson.NullableText(value.KubernetesHost);
        TemplateId = CloudAuthJson.NullableText(value.TemplateId);
        TokenReviewMode = value.TokenReviewMode.HasValue ? CloudAuthJson.Text(value.TokenReviewMode.Value) : null;
        VerifyTlsCertificate = value.VerifyTlsCertificate.HasValue ? value.VerifyTlsCertificate.Value : null;
        IsTokenReviewerJwtTemplateSourced = value.IsTokenReviewerJwtTemplateSourced.HasValue ? value.IsTokenReviewerJwtTemplateSourced.Value : null;
    }

    internal KubernetesAuthConfiguration(AttachKubernetesAuthResultIdentityKubernetesAuth value, WireMaterialScope scope) : this((IIdentityKubernetesAuth)value)
    {
        CaCert = WorkloadAuthJson.Certificate(value.CaCert);
        var reviewer = value.TokenReviewerJwt;
        if (reviewer.HasValue)
        {
            if (reviewer.Value.Use(static text => text.Length) > 16384)
                throw new ManagementContractException(SecretErrorCode.Unknown);
            TokenReviewerJwt = ProjectField<SecretMaterial>.Present(reviewer.Value);
            scope.Transfer(reviewer.Value); // Last step: only the completed result now owns it.
        }
        else if (reviewer.IsNull) TokenReviewerJwt = ProjectField<SecretMaterial>.Null();
    }
    /// <summary>Gets the returned audience constraint.</summary>
    [JsonIgnore] public string AllowedAudience { get; }
    /// <summary>Gets returned service-account name constraints.</summary>
    [JsonIgnore] public string AllowedNames { get; }
    /// <summary>Gets returned namespace constraints.</summary>
    [JsonIgnore] public string AllowedNamespaces { get; }
    /// <summary>Gets returned CA text; deletion responses leave it null.</summary>
    [JsonIgnore] public string? CaCert { get; }
    /// <summary>Gets gateway presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> GatewayId { get; }
    /// <summary>Gets gateway-pool presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> GatewayPoolId { get; }
    /// <summary>Gets Kubernetes host presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> KubernetesHost { get; }
    /// <summary>Gets template presence, preserving explicit null.</summary>
    [JsonIgnore] public ProjectField<string> TemplateId { get; }
    /// <summary>Gets the returned native review mode, or null when absent.</summary>
    [JsonIgnore] public string? TokenReviewMode { get; }
    /// <summary>Gets the returned provider-side TLS-verification flag, or null when absent.</summary>
    [JsonIgnore] public bool? VerifyTlsCertificate { get; }
    /// <summary>Gets the returned template-source flag, or null when absent.</summary>
    [JsonIgnore] public bool? IsTokenReviewerJwtTemplateSourced { get; }
    /// <summary>Gets reviewer-material presence; present nonnull material is owned by this result and must be disposed.</summary>
    [JsonIgnore] public ProjectField<SecretMaterial> TokenReviewerJwt { get; }
    /// <summary>Disposes returned reviewer material without revoking it or erasing exported plaintext strings.</summary>
    public void Dispose()
    {
        if (TokenReviewerJwt.IsPresent && !TokenReviewerJwt.IsNull) TokenReviewerJwt.Value.Dispose();
    }
}
