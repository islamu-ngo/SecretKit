using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Transport;

// Provider configuration is projected once; ownership and dispatch-free construction are neutral.
internal sealed class InfisicalTransportBinding(Uri origin, InfisicalNetworkOptions network,
    HttpMessageHandler? testHandler = null, bool ownsTestHandler = true)
    : HttpTransportBinding(origin, Select(network), testHandler, ownsTestHandler)
{
    internal static void ValidateOrigin(Uri origin, InfisicalNetworkOptions network) =>
        HttpTransportBinding.ValidateOrigin(origin, Select(network));

    internal static HttpMessageHandler CreateSafePrimary(Uri origin, InfisicalNetworkOptions network) =>
        HttpTransportBinding.CreateSafePrimary(origin, Select(network));

    private static HttpTransportSettings Select(InfisicalNetworkOptions network)
    {
        ArgumentNullException.ThrowIfNull(network);
        ArgumentNullException.ThrowIfNull(network.Transport);
        return new()
        {
            Client = network.Transport.Client,
            Handler = network.Transport.Handler,
            CopyRoots = network.Transport.CopyRoots,
            Proxy = network.Proxy,
            AllowLoopbackDevelopmentHttp = network.AllowLoopbackDevelopmentHttp,
            MaximumRequestBytes = network.MaximumRequestBytes,
            OperationTimeout = network.OperationTimeout
        };
    }
}
