using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Host-supplied bundle distribution, never bundle acquisition or issuer provisioning.</summary>
public sealed class SpiffeTrustBundleInput : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SecretMaterial? _bundle;
    private readonly SecretMaterial? _caCert;
    private bool _disposed;
    private SpiffeTrustBundleInput(SecretMaterial? bundle, string? endpointUrl, SecretMaterial? caCert,
        long? refreshHintSeconds)
    {
        ExternalAuthJson.Secret(bundle, 1);
        if (endpointUrl is not null) ValidateEndpoint(endpointUrl);
        ExternalAuthJson.Secret(caCert);
        if (refreshHintSeconds < 0) throw new ArgumentException("Invalid bundle refresh hint.");
        EndpointUrl = endpointUrl;
        RefreshHintSeconds = refreshHintSeconds;
        _bundle = bundle?.Copy();
        try { _caCert = caCert?.Copy(); }
        catch { _bundle?.Dispose(); throw; }
    }
    /// <summary>Copies a supplied static bundle; the caller retains ownership of the original material.</summary>
    public static SpiffeTrustBundleInput Static(SecretMaterial bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        return new(bundle, endpointUrl: null, caCert: null, refreshHintSeconds: null);
    }
    /// <summary>Selects an absolute HTTPS endpoint without user information or a fragment and copies optional CA material.</summary>
    public static SpiffeTrustBundleInput HttpsWebBundle(string endpointUrl, SecretMaterial? caCert = null,
        long? refreshHintSeconds = null)
    {
        ArgumentNullException.ThrowIfNull(endpointUrl);
        return new(null, endpointUrl, caCert, refreshHintSeconds);
    }

    private static void ValidateEndpoint(string endpointUrl)
    {
        WorkloadAuthJson.Text(endpointUrl);
        if (!Uri.TryCreate(endpointUrl, UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme != Uri.UriSchemeHttps || endpoint.Host.Length == 0 || !endpoint.IsWellFormedOriginalString() ||
            endpoint.UserInfo.Length != 0 || endpointUrl.StartsWith("https://@", StringComparison.OrdinalIgnoreCase) ||
            endpointUrl.Contains('#') || endpointUrl.Any(char.IsWhiteSpace))
            throw new ArgumentException("Invalid SPIFFE HTTPS bundle endpoint.");
    }

    /// <summary>Gets the selected distribution endpoint, or null for a static bundle.</summary>
    [JsonIgnore] public string? EndpointUrl { get; }
    /// <summary>Gets refresh hint seconds, or null when omitted; starts no SDK timer.</summary>
    [JsonIgnore] public long? RefreshHintSeconds { get; }
    internal SpiffeTrustBundleInput Copy()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new(_bundle, EndpointUrl, _caCert, RefreshHintSeconds);
        }
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            writer.WriteStartObject("trustBundleDistribution");
            writer.WriteString(propertyName: "profile", value: EndpointUrl is null ? "static" : "https_web_bundle");
            WorkloadAuthJson.WriteSecret(writer, "bundle", _bundle);
            WorkloadAuthJson.String(writer, field: "endpointUrl", value: EndpointUrl);
            WorkloadAuthJson.WriteSecret(writer, "caCert", _caCert);
            if (RefreshHintSeconds is { } hint) writer.WriteNumber("refreshHintSeconds", hint);
            writer.WriteEndObject();
        }
    }
    /// <summary>Disposes owned bundle and CA copies and prevents further serialization.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _bundle?.Dispose();
            _caCert?.Dispose();
        }
    }
    /// <summary>Returns a marker without bundle material or endpoint details.</summary>
    public override string ToString() => "[SpiffeTrustBundleInput]";
}

/// <summary>SPIFFE authentication input owning an independent copy of optional bundle distribution material.</summary>
public sealed class SpiffeAuthConfigurationInput : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SpiffeTrustBundleInput? _distribution;
    private bool _disposed;
    /// <summary>Copies supplied bundle distribution and captures optional selectors; attachment requires all trust fields.</summary>
    public SpiffeAuthConfigurationInput(string? trustDomain = null, string? allowedSpiffeIds = null,
        string? allowedAudiences = null, SpiffeTrustBundleInput? trustBundleDistribution = null,
        WorkloadAuthTokenPolicy? policy = null)
    {
        ExternalAuthJson.Text(trustDomain, 1);
        ExternalAuthJson.Text(allowedSpiffeIds, 1);
        ExternalAuthJson.Text(allowedAudiences, 1);
        TrustDomain = trustDomain;
        AllowedSpiffeIds = allowedSpiffeIds;
        AllowedAudiences = allowedAudiences;
        Policy = policy ?? new();
        _distribution = trustBundleDistribution?.Copy();
    }
    /// <summary>Gets the trust domain, or null when omitted.</summary>
    [JsonIgnore] public string? TrustDomain { get; }
    /// <summary>Gets allowed SPIFFE identifiers, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedSpiffeIds { get; }
    /// <summary>Gets allowed audiences, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedAudiences { get; }
    /// <summary>Gets selected token-policy fields.</summary>
    [JsonIgnore] public WorkloadAuthTokenPolicy Policy { get; }
    internal void ValidateAttach()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (TrustDomain is null || AllowedSpiffeIds is null || AllowedAudiences is null || _distribution is null)
                throw new ArgumentException("SPIFFE attachment requires trust domain, IDs, audiences and bundle distribution.");
        }
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            WorkloadAuthJson.String(writer, field: "trustDomain", value: TrustDomain);
            WorkloadAuthJson.String(writer, field: "allowedSpiffeIds", value: AllowedSpiffeIds);
            WorkloadAuthJson.String(writer, field: "allowedAudiences", value: AllowedAudiences);
            _distribution?.Write(writer);
            Policy.Write(writer);
        }
    }
    /// <summary>Disposes the independent distribution copy and prevents further serialization.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _distribution?.Dispose();
        }
    }
    /// <summary>Returns a marker without trust selectors or bundle material.</summary>
    public override string ToString() => "[SpiffeAuthConfigurationInput]";
}

/// <summary>Protected known bundle fields; unknown profile values fail closed.</summary>
public sealed class SpiffeTrustBundleConfiguration : IDisposable
{
    internal SpiffeTrustBundleConfiguration(AttachSpiffeAuthResultIdentitySpiffeAuthTrustBundleDistribution value)
    {
        if (value.Variant1 is { Profile: "static" } local)
        {
            Profile = local.Profile;
            Bundle = ExternalAuthJson.BoundedMaterial(local.Bundle);
        }
        else if (value.Variant2 is { Profile: "https_web_bundle" } remote)
        {
            Profile = remote.Profile;
            EndpointUrl = CloudAuthJson.Text(remote.EndpointUrl);
            RefreshHintSeconds = remote.RefreshHintSeconds;
            var cached = remote.CachedBundleLastRefreshedAt;
            CachedBundleLastRefreshedAt = cached.HasValue ? ProjectField<DateTimeOffset>.Present(cached.Value) :
                cached.IsNull ? ProjectField<DateTimeOffset>.Null() : default;
            CaCert = ExternalAuthJson.BoundedMaterial(remote.CaCert);
        }
        else throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    /// <summary>Gets the native static or HTTPS-web-bundle profile.</summary>
    [JsonIgnore] public string Profile { get; }
    /// <summary>Gets owned static bundle material, or null for endpoint distribution.</summary>
    [JsonIgnore] public SecretMaterial? Bundle { get; }
    /// <summary>Gets the returned distribution endpoint, or null for a static bundle.</summary>
    [JsonIgnore] public string? EndpointUrl { get; }
    /// <summary>Gets owned distribution CA material, or null for a static bundle.</summary>
    [JsonIgnore] public SecretMaterial? CaCert { get; }
    /// <summary>Gets returned refresh hint seconds, or null for a static bundle.</summary>
    [JsonIgnore] public ManagementNumber? RefreshHintSeconds { get; }
    /// <summary>Gets cached-refresh timestamp presence, preserving explicit null and omission.</summary>
    [JsonIgnore] public ProjectField<DateTimeOffset> CachedBundleLastRefreshedAt { get; }
    /// <summary>Disposes owned bundle and CA material; exported plaintext strings remain outside this lifetime.</summary>
    public void Dispose()
    {
        Bundle?.Dispose();
        CaCert?.Dispose();
    }
    /// <summary>Returns a marker without bundle contents or endpoint coordinates.</summary>
    public override string ToString() => "[SpiffeTrustBundleConfiguration]";
}

/// <summary>SPIFFE response metadata owning its returned trust-bundle distribution.</summary>
public sealed class SpiffeAuthConfiguration : WorkloadAuthConfiguration, IDisposable
{
    internal SpiffeAuthConfiguration(AttachSpiffeAuthResultIdentitySpiffeAuth value, WireMaterialScope scope)
        : base(value.Id, value.IdentityId, value.CreatedAt, value.UpdatedAt, CloudAuthJson.Number(value.AccessTokenTTL),
            CloudAuthJson.Number(value.AccessTokenMaxTTL), CloudAuthJson.Number(value.AccessTokenNumUsesLimit),
            CloudAuthJson.TrustedIps(value.AccessTokenTrustedIps))
    {
        TrustDomain = CloudAuthJson.Text(value.TrustDomain);
        AllowedSpiffeIds = CloudAuthJson.Text(value.AllowedSpiffeIds);
        AllowedAudiences = CloudAuthJson.Text(value.AllowedAudiences);
        TrustBundleDistribution = new(value.TrustBundleDistribution);
        scope.Transfer(TrustBundleDistribution.Bundle ?? TrustBundleDistribution.CaCert!);
    }
    /// <summary>Gets the returned trust domain.</summary>
    [JsonIgnore] public string TrustDomain { get; }
    /// <summary>Gets returned allowed SPIFFE identifiers.</summary>
    [JsonIgnore] public string AllowedSpiffeIds { get; }
    /// <summary>Gets returned allowed audiences.</summary>
    [JsonIgnore] public string AllowedAudiences { get; }
    /// <summary>Gets owned bundle distribution; dispose the containing result after use.</summary>
    [JsonIgnore] public SpiffeTrustBundleConfiguration TrustBundleDistribution { get; }
    /// <summary>Disposes the owned returned distribution without changing provider trust configuration.</summary>
    public void Dispose() => TrustBundleDistribution.Dispose();
}
