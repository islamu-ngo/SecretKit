using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace SecretKit.Internal;

// Immutable selection for a borrowed pipeline or an SDK-owned safe transport.
internal sealed record HttpTransportSettings
{
    internal required HttpClient? Client { get; init; }
    internal required HttpMessageHandler? Handler { get; init; }
    internal required Func<X509Certificate2[]> CopyRoots { get; init; }
    internal required IWebProxy? Proxy { get; init; }
    internal required bool AllowLoopbackDevelopmentHttp { get; init; }
    internal required int MaximumRequestBytes { get; init; }
    internal required TimeSpan OperationTimeout { get; init; }

    internal bool IsHostControlled => Client is not null || Handler is not null;

    public override string ToString() => "[HttpTransportSettings]";
}

// Request builders never send. A distinct lifetime-scoped client performs the
// single SDK handoff, without mutating or wrapping a borrowed HttpClient.
internal class HttpTransportBinding : IDisposable
{
    internal HttpClient Client { get; }
    internal HttpClient Requests { get; }
    private readonly bool _ownsClient;
    private readonly Uri _origin;

    internal static void ValidateOrigin(Uri origin, HttpTransportSettings network)
    {
        ArgumentNullException.ThrowIfNull(origin);
        ArgumentNullException.ThrowIfNull(network);
        if (!TransferLimits.IsValidByteBudget(network.MaximumRequestBytes) ||
            !TransferLimits.IsValidTimeout(network.OperationTimeout))
            throw new ArgumentException("Invalid request or operation budget.", nameof(network));
        ProviderHttpPolicy policy = network.IsHostControlled
            ? ProviderHttpPolicy.HostControlled
            : network.AllowLoopbackDevelopmentHttp ? ProviderHttpPolicy.LoopbackDevelopment : ProviderHttpPolicy.HttpsOnly;
        OriginPolicy.ValidateProviderOrigin(origin, policy);
        if (network.IsHostControlled && network.Proxy is not null)
            throw new ArgumentException("Explicit proxy selection requires SDK-safe transport.");
    }

    internal HttpTransportBinding(Uri origin, HttpTransportSettings network,
        HttpMessageHandler? testHandler = null, bool ownsTestHandler = true)
    {
        ValidateOrigin(origin, network);
        _origin = origin;
        if (testHandler is not null)
        {
            Client = new HttpClient(testHandler, ownsTestHandler) { Timeout = Timeout.InfiniteTimeSpan };
            _ownsClient = true;
        }
        else if (network.Client is { } client)
            Client = client;
        else
        {
            HttpMessageHandler handler;
            bool ownsHandler;
            if (network.Handler is { } borrowed)
            {
                handler = borrowed;
                ownsHandler = false;
            }
            else
            {
                handler = CreateSafePrimary(origin, network);
                ownsHandler = true;
            }
            Client = new HttpClient(handler, ownsHandler) { Timeout = Timeout.InfiniteTimeSpan };
            _ownsClient = true;
        }
        Requests = new HttpClient(new RequestBuilderOnlyHandler())
        {
            BaseAddress = origin,
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    internal static HttpMessageHandler CreateSafePrimary(Uri origin, HttpTransportSettings network)
    {
        ValidateOrigin(origin, network);
        if (network.IsHostControlled)
            throw new InvalidOperationException("A host-controlled transport cannot select an SDK primary.");
        var safe = SecretKitSocketsHandlerFactory.Create(network.Proxy);
        X509Certificate2[] roots = [];
        try
        {
            roots = network.CopyRoots();
            if (roots.Length == 0) return safe;
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck
            };
            policy.CustomTrustStore.AddRange(roots);
            safe.SslOptions.CertificateChainPolicy = policy;
            return new RootOwner(safe, roots);
        }
        catch
        {
            // Until RootOwner is returned, this factory owns both the handler and the copied roots.
            safe.Dispose();
            foreach (var root in roots) root.Dispose();
            throw;
        }
    }

    private sealed class RootOwner(HttpMessageHandler primary, X509Certificate2[] roots) : DelegatingHandler(primary)
    {
        protected override void Dispose(bool disposing)
        {
            try { base.Dispose(disposing); }
            finally { if (disposing) foreach (var root in roots) root.Dispose(); }
        }
    }

    internal void BindRequest(HttpRequestMessage request)
    {
        if (request.RequestUri is not { } selected)
            throw new InvalidOperationException("A selected request destination is required.");
        Uri absolute = new(baseUri: _origin, relativeUri: selected);
        if (absolute.Scheme != _origin.Scheme || absolute.Host != _origin.Host ||
            absolute.Port != _origin.Port || absolute.UserInfo.Length != 0 || absolute.Fragment.Length != 0)
            throw new InvalidOperationException("The request must remain within the selected origin.");
        request.RequestUri = absolute;
    }

    public void Dispose()
    {
        Requests.Dispose();
        if (_ownsClient) Client.Dispose();
    }

    private sealed class RequestBuilderOnlyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Request builders cannot dispatch.");
    }
}
