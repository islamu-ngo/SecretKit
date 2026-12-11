using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Transport;

// The connection owns the binding. Operation clients can bind and send, but cannot dispose it.
internal sealed class InfisicalRequestChannel(Uri origin, InfisicalTransportBinding binding, int requestLimit, int responseLimit)
{
    private readonly RuntimeWire _wire = new(binding.Client);
    internal Uri Origin { get; } = origin;
    internal int RequestLimit { get; } = requestLimit;
    internal int ResponseLimit { get; } = responseLimit;
    internal void Bind(HttpRequestMessage request) => binding.BindRequest(request);
    internal Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        binding.Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
    internal Task<HttpResponseMessage> SendTypedAsync(HttpRequestMessage request, CancellationToken token) =>
        _wire.SendAsync(request, token);
}
