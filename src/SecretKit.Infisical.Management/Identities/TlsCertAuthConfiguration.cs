using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A null argument omits SANs; Null explicitly clears them; an empty array remains explicit.</summary>
public sealed class TlsAuthSubjectAltNames
{
    private TlsAuthSubjectAltNames(IReadOnlyList<string>? values) => Values = values;
    internal IReadOnlyList<string>? Values { get; }
    /// <summary>Selects explicit JSON null for SAN clearing rather than omission.</summary>
    public static TlsAuthSubjectAltNames Null() => new(null);
    /// <summary>Copies up to 100 nonempty SAN strings; an empty sequence remains an explicit array.</summary>
    public static TlsAuthSubjectAltNames FromValues(IEnumerable<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        return new(WorkloadAuthJson.Strings(values, nonempty: true));
    }
    /// <summary>Returns a marker without subject alternative names.</summary>
    public override string ToString() => "[TlsAuthSubjectAltNames]";
}

/// <summary>TLS-certificate authentication input owning an independent CA-material copy.</summary>
public sealed class TlsCertAuthConfigurationInput : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SecretMaterial? _certificate;
    private bool _disposed;
    /// <summary>Copies supplied CA material and captures nullable name constraints; attachment requires a CA.</summary>
    public TlsCertAuthConfigurationInput(SecretMaterial? caCertificate = null,
        WorkloadAuthNullableText? allowedCommonNames = null, TlsAuthSubjectAltNames? allowedSubjectAltNames = null,
        bool? verifyClientCertificateChain = null, WorkloadAuthTokenPolicy? policy = null)
    {
        ExternalAuthJson.Secret(caCertificate, minimum: 1, maximum: 10240);
        ExternalAuthJson.Text(allowedCommonNames?.Value, 1);
        AllowedCommonNames = allowedCommonNames;
        AllowedSubjectAltNames = allowedSubjectAltNames;
        VerifyClientCertificateChain = verifyClientCertificateChain;
        Policy = policy ?? new();
        _certificate = caCertificate?.Copy();
    }
    /// <summary>Gets common-name intent; null omits and a Null wrapper explicitly clears.</summary>
    [JsonIgnore] public WorkloadAuthNullableText? AllowedCommonNames { get; }
    /// <summary>Gets SAN intent; null omits, Null clears, and an empty array remains explicit.</summary>
    [JsonIgnore] public TlsAuthSubjectAltNames? AllowedSubjectAltNames { get; }
    /// <summary>Gets provider-side client-chain verification intent, or null when omitted.</summary>
    [JsonIgnore] public bool? VerifyClientCertificateChain { get; }
    /// <summary>Gets selected token-policy fields, not SDK transport policy.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void ValidateAttach()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_certificate is null) throw new ArgumentException("TLS attachment requires a CA certificate.");
            ExternalAuthJson.AttachPolicy(Policy);
        }
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            WorkloadAuthJson.WriteSecret(writer, "caCertificate", _certificate);
            WorkloadAuthJson.Nullable(writer, "allowedCommonNames", AllowedCommonNames);
            if (AllowedSubjectAltNames is not null)
            {
                if (AllowedSubjectAltNames.Values is null) writer.WriteNull("allowedSubjectAltNames");
                else WorkloadAuthJson.Strings(writer, "allowedSubjectAltNames", AllowedSubjectAltNames.Values);
            }
            if (VerifyClientCertificateChain is { } verify) writer.WriteBoolean("verifyClientCertificateChain", verify);
            Policy.Write(writer);
        }
    }
    /// <summary>Disposes the owned CA copy and prevents further serialization.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _certificate?.Dispose();
        }
    }
    /// <summary>Returns a marker without certificate material or name constraints.</summary>
    public override string ToString() => "[TlsCertAuthConfigurationInput]";
}

/// <summary>TLS-certificate response owning protected encrypted-CA JSON and any inspection CA material.</summary>
public sealed class TlsCertAuthConfiguration : WorkloadAuthConfiguration, IDisposable
{
    internal TlsCertAuthConfiguration(IIdentityTlsCertAuth value, WireMaterialScope scope)
        : this(value, null, scope) { }

    internal TlsCertAuthConfiguration(GetTlsCertAuthResultIdentityTlsCertAuth value, WireMaterialScope scope)
        : this(value, value.CaCertificate, scope) { }

    private TlsCertAuthConfiguration(IIdentityTlsCertAuth value, SecretMaterial? certificate, WireMaterialScope scope)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        AllowedCommonNames = CloudAuthJson.NullableText(value.AllowedCommonNames);
        AllowedSubjectAltNames = ReadNames(value.AllowedSubjectAltNames);
        VerifyClientCertificateChain = value.VerifyClientCertificateChain.HasValue ? value.VerifyClientCertificateChain.Value : null;
        CaCertificate = certificate is null ? null : ExternalAuthJson.BoundedMaterial(certificate);
        var encrypted = value.EncryptedCaCertificate.Material;
        EncryptedCaCertificate = encrypted is null ? ProjectField<SecretMaterial>.Null() : ProjectField<SecretMaterial>.Present(encrypted);
        if (encrypted is not null) scope.Transfer(encrypted);
        if (certificate is not null) scope.Transfer(certificate);
    }
    private static ProjectField<IReadOnlyList<string>> ReadNames(string[]? names)
    {
        if (names is null) return ProjectField<IReadOnlyList<string>>.Null();
        if (names.Length > 100 || names.Any(name => name is null || name.Length > 16384))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return ProjectField<IReadOnlyList<string>>.Present(Array.AsReadOnly(names));
    }

    /// <summary>Gets returned common-name presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> AllowedCommonNames { get; }
    /// <summary>Gets returned SAN presence; explicit null differs from an empty array.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> AllowedSubjectAltNames { get; }
    /// <summary>Gets reported provider-side chain-verification state, or null when absent.</summary>
    [JsonIgnore] public bool? VerifyClientCertificateChain { get; }
    /// <summary>Gets owned JSON text for the required encrypted-CA field, retaining explicit null without decoding ciphertext.</summary>
    /// <remarks>Dispose this result after use. Reveal exports JSON, including string quotes, not a plaintext CA or fingerprint.
    /// Exported strings and independently parsed JSON have lifetimes outside this owner.</remarks>
    [JsonIgnore] public ProjectField<SecretMaterial> EncryptedCaCertificate { get; }
    /// <summary>Gets owned returned CA material; non-inspection responses leave it null.</summary>
    [JsonIgnore] public SecretMaterial? CaCertificate { get; }
    /// <summary>Clears owned encrypted-CA JSON and returned CA material without revocation or erasing exported strings.</summary>
    public void Dispose()
    {
        if (EncryptedCaCertificate.IsPresent && !EncryptedCaCertificate.IsNull)
            EncryptedCaCertificate.Value.Dispose();
        CaCertificate?.Dispose();
    }
}
