using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;

namespace SecretKit.Infisical;

/// <summary>Selects SDK-enforced networking or an explicitly host-controlled pipeline.</summary>
/// <remarks>Host-controlled pipelines may redirect, retry, log or relax TLS.
/// They may also buffer response content before exposing its stream; SDK response
/// limits bound reads from that stream, not allocations inside host-provided content.
/// The SDK cannot enforce networking policy inside them. Supplied resources remain host-owned.</remarks>
public sealed class InfisicalTransportOptions
{
    private readonly byte[][] _roots;
    /// <summary>Gets the borrowed host client, or null for a handler or SDK-safe selection.</summary>
    /// <remarks>The host retains ownership. Consumers must not dispose or reconfigure it.</remarks>
    [JsonIgnore]
    public HttpClient? Client { get; }
    /// <summary>Gets the borrowed host handler, or null for a client or SDK-safe selection.</summary>
    /// <remarks>The host retains ownership. Wrapping clients must use disposeHandler: false.</remarks>
    [JsonIgnore]
    public HttpMessageHandler? Handler { get; }
    /// <summary>Gets whether the host selected a pipeline whose networking policy it controls.</summary>
    [JsonIgnore]
    public bool IsHostControlled => Client is not null || Handler is not null;

    private InfisicalTransportOptions(HttpClient? client = null, HttpMessageHandler? handler = null,
        byte[][]? roots = null) => (Client, Handler, _roots) = (client, handler, roots ?? []);

    /// <summary>Uses normal system TLS trust, no redirects, cookies or ambient proxy.</summary>
    public static InfisicalTransportOptions SafeDefault { get; } = new();

    /// <summary>Uses only the selected private roots, retaining normal hostname and chain checks.</summary>
    /// <remarks>Copies public certificate data immediately. The caller retains certificate ownership.
    /// Replaces system roots and checks issuer, validity, usage and hostname. Revocation uses
    /// the handler default, NoCheck; this selection does not enable revocation checking.</remarks>
    public static InfisicalTransportOptions SafeWithPrivateTrust(params X509Certificate2[] roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        if (roots.Length == 0) throw new ArgumentException("Private trust requires at least one root.");
        return new(roots: roots.Select(root =>
        {
            ArgumentNullException.ThrowIfNull(root);
            return root.Export(X509ContentType.Cert);
        }).ToArray());
    }

    /// <summary>Borrows this client unchanged, including its networking and diagnostic policy.</summary>
    /// <remarks>HTTP, TLS, redirects, retries and logging are host-controlled, not SDK-enforced.
    /// Disposing an SDK consumer does not dispose this client.</remarks>
    public static InfisicalTransportOptions HostControlled(HttpClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        return new(client);
    }

    /// <summary>Borrows this handler through an SDK-owned client that does not dispose the handler.</summary>
    /// <remarks>The arbitrary host pipeline controls HTTP, TLS, retries and logging.
    /// Safe-mode restrictions cannot be enforced inside it.</remarks>
    public static InfisicalTransportOptions HostControlled(HttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        return new(handler: handler);
    }

    /// <summary>Creates owned copies of the selected public trust roots.</summary>
    /// <remarks>The caller must dispose every returned certificate. Copies contain no private keys
    /// and changing or disposing them does not alter this immutable selection.
    /// In SDK-safe mode an empty array selects system trust; host-controlled trust remains host policy.</remarks>
    public X509Certificate2[] CopyRoots()
    {
        var copies = new X509Certificate2[_roots.Length];
        int count = 0;
        try
        {
            for (; count < copies.Length; count++) copies[count] = X509CertificateLoader.LoadCertificate(_roots[count]);
            return copies;
        }
        catch
        {
            // The caller can only dispose a complete set. Reclaim any copies made before loading failed.
            for (int i = 0; i < count; i++) copies[i].Dispose();
            throw;
        }
    }

    /// <summary>Returns a material-free description, never pipeline or certificate details.</summary>
    public override string ToString() => "[InfisicalTransportOptions]";
}
