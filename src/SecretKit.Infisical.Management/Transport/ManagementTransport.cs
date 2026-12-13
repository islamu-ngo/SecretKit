using System.Net;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Internal;

namespace SecretKit.Infisical.Management;

/// <summary>
/// Fixed-origin administrative transport disposed by its owner, never by clients.
/// Safe modes enforce network safeguards; an explicitly host-controlled pipeline
/// retains the host's policies and ownership.
/// </summary>
public sealed class ManagementTransport : IDisposable
{
    private readonly HttpClient _http;
    private readonly HttpTransportBinding _binding;
    private readonly Uri _origin;
    internal int ResponseLimit { get; }
    internal int RequestLimit { get; }
    internal TimeSpan OperationTimeout { get; }

    /// <summary>Creates a bounded transport for the selected origin and network policy; null selects safe defaults.</summary>
    public ManagementTransport(Uri origin, InfisicalNetworkOptions? network = null)
        : this(origin, network ?? new(), null)
    {
    }

    internal ManagementTransport(Uri origin, int maximumResponseBytes, IWebProxy? proxy,
        bool allowLoopbackDevelopmentHttp, HttpMessageHandler? handler)
        : this(origin, new InfisicalNetworkOptions
        {
            MaximumResponseBytes = maximumResponseBytes,
            Proxy = proxy,
            AllowLoopbackDevelopmentHttp = allowLoopbackDevelopmentHttp
        }, handler)
    {
    }

    private ManagementTransport(Uri origin, InfisicalNetworkOptions network, HttpMessageHandler? handler)
    {
        ArgumentNullException.ThrowIfNull(origin);
        ArgumentNullException.ThrowIfNull(network.Transport);
        var selection = new HttpTransportSettings
        {
            Client = network.Transport.Client,
            Handler = network.Transport.Handler,
            CopyRoots = network.Transport.CopyRoots,
            Proxy = network.Proxy,
            AllowLoopbackDevelopmentHttp = network.AllowLoopbackDevelopmentHttp,
            MaximumRequestBytes = network.MaximumRequestBytes,
            OperationTimeout = network.OperationTimeout
        };
        HttpTransportBinding.ValidateOrigin(origin, selection);
        if (!TransferLimits.IsValidByteBudget(network.MaximumResponseBytes))
        {
            throw new ArgumentException("Invalid response byte budget.");
        }
        ResponseLimit = network.MaximumResponseBytes;
        RequestLimit = network.MaximumRequestBytes;
        OperationTimeout = network.OperationTimeout;
        _binding = new(origin, selection, handler);
        _http = _binding.Client;
        _origin = _binding.Requests.BaseAddress!;
    }

    internal async Task<HttpRequestMessage> BuildAsync<T>(ManagementRequest<T> request,
        HttpContent? body, CancellationToken cancellationToken) where T : notnull
    {
        Uri expected = new(_origin, request.Path);
        Dictionary<string, List<string>> repeatedValues = request.RepeatedQueryKeys.ToDictionary(
            key => key, _ => new List<string>(), StringComparer.Ordinal);
        Dictionary<string, string> query = Query(expected, repeatedValues);
        HttpRequestMessage message = await request.Build(body, cancellationToken).ConfigureAwait(false);

        // Independently verify typed construction before the selected credential is attached.
        try
        {
            Uri? actual = message.RequestUri;
            if (actual is not null && !actual.IsAbsoluteUri)
            {
                actual = new Uri(baseUri: _origin, relativeUri: actual);
                message.RequestUri = actual;
            }
            Dictionary<string, List<string>> actualRepeatedValues = request.RepeatedQueryKeys.ToDictionary(
                key => key, _ => new List<string>(), StringComparer.Ordinal);
            if (actual is null || !MatchesOrigin(expected) || !MatchesOrigin(actual) ||
                actual.AbsolutePath != expected.AbsolutePath || message.Method != request.Method ||
                !Query(actual, actualRepeatedValues).OrderBy(pair => pair.Key, StringComparer.Ordinal)
                    .SequenceEqual(query.OrderBy(pair => pair.Key, StringComparer.Ordinal)) ||
                repeatedValues.Any(pair => !pair.Value.SequenceEqual(actualRepeatedValues[pair.Key])))
                throw new ManagementContractException(SecretErrorCode.Invalid);
            return message;
        }
        catch
        {
            // A rejected builder result has no caller to dispose it.
            message.Dispose();
            throw;
        }
    }

    private bool MatchesOrigin(Uri uri) =>
        uri.Scheme == _origin.Scheme && uri.Authority == _origin.Authority &&
        uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;

    private static Dictionary<string, string> Query(Uri uri, Dictionary<string, List<string>> repeatedValues)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string component in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] pair = component.Split('=', 2);
            string key = Uri.UnescapeDataString(pair[0]);
            string value = pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : "";
            if (repeatedValues.TryGetValue(key, out List<string>? repeated))
            {
                repeated.Add(value);
                continue;
            }
            if (!values.TryAdd(key, value)) throw new ManagementContractException(SecretErrorCode.Invalid);
        }
        return values;
    }

    internal Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

    /// <summary>Releases owned transport resources without disposing borrowed host clients or handlers.</summary>
    public void Dispose() => _binding.Dispose();
    /// <summary>Returns a redacted marker without origin or transport configuration.</summary>
    public override string ToString() => "[ManagementTransport]";
}
