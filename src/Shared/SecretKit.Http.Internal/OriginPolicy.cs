using System.Net;
using System.Net.Sockets;

namespace SecretKit.Internal;

internal enum ProviderHttpPolicy
{
    HttpsOnly,
    LoopbackDevelopment,
    HostControlled
}

internal static class OriginPolicy
{
    internal static void ValidateProviderOrigin(Uri origin, ProviderHttpPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(origin);
        if (!origin.IsAbsoluteUri || !AllowsScheme(origin, policy) ||
            origin.UserInfo.Length != 0 || origin.Fragment.Length != 0 || !HasBarePath(origin))
            throw new ArgumentException("A fixed HTTP(S) origin with an admitted transport is required.");
    }

    private static bool AllowsScheme(Uri origin, ProviderHttpPolicy policy) =>
        origin.Scheme == Uri.UriSchemeHttps ||
        origin.Scheme == Uri.UriSchemeHttp &&
        (policy == ProviderHttpPolicy.HostControlled ||
            policy == ProviderHttpPolicy.LoopbackDevelopment && origin.IsLoopback);

    internal static void ValidatePublicWebhookEndpoint(Uri endpoint) => ValidateHttpsEndpoint(endpoint, allowPrivate: false);

    internal static void ValidateDownstreamEndpoint(Uri? endpoint, Uri? trustedEndpointOrigin)
    {
        if (trustedEndpointOrigin is not null)
            ValidateTrustedOrigin(trustedEndpointOrigin);
        if (endpoint is not null)
        {
            bool matches = trustedEndpointOrigin is not null && endpoint.IsAbsoluteUri &&
                endpoint.IdnHost.Equals(trustedEndpointOrigin.IdnHost, StringComparison.OrdinalIgnoreCase) &&
                endpoint.Port == trustedEndpointOrigin.Port;
            ValidateHttpsEndpoint(endpoint, matches);
        }
    }

    private static void ValidateTrustedOrigin(Uri origin)
    {
        ValidateHttpsEndpoint(origin, allowPrivate: true);
        if (!HasBarePath(origin))
            throw new ArgumentException("A bare trusted HTTPS origin is required.");
    }

    private static bool HasBarePath(Uri origin)
    {
        if (origin.AbsolutePath != "/" || origin.Query.Length != 0 || !origin.IsWellFormedOriginalString())
            return false;
        // AbsolutePath collapses dot segments. The original authority may have only a trailing slash.
        var authorityAndPath = origin.OriginalString.AsSpan(origin.Scheme.Length + Uri.SchemeDelimiter.Length);
        int slash = authorityAndPath.IndexOf('/');
        return slash < 0 || slash == authorityAndPath.Length - 1;
    }

    private static void ValidateHttpsEndpoint(Uri endpoint, bool allowPrivate)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps ||
            (!allowPrivate && !endpoint.IsDefaultPort) || endpoint.UserInfo.Length != 0 || endpoint.Fragment.Length != 0 ||
            endpoint.Host.Length == 0 || endpoint.IsLoopback || !IsAdmittedHost(endpoint, allowPrivate))
            throw new ArgumentException("An admitted HTTPS endpoint is required.");
    }

    private static bool IsAdmittedHost(Uri endpoint, bool allowPrivate)
    {
        string host = endpoint.IdnHost.TrimEnd('.');
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            return false;
        // This validates literal destinations, not DNS answers. The operator
        // still owns trusted DNS, proxy selection and network egress policy.
        if (!IPAddress.TryParse(host, out IPAddress? address)) return true;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
            return false;
        return address.AddressFamily == AddressFamily.InterNetwork
            ? IsAdmittedIpv4(address.GetAddressBytes(), allowPrivate)
            : IsAdmittedIpv6(address, allowPrivate);
    }

    private static bool IsAdmittedIpv4(ReadOnlySpan<byte> bytes, bool allowPrivate) =>
        bytes[0] is not (0 or 127) && bytes[0] < 224 &&
        !(bytes[0] == 169 && bytes[1] == 254) && (allowPrivate || !IsPrivateIpv4(bytes));

    private static bool IsPrivateIpv4(ReadOnlySpan<byte> bytes) =>
        bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
        bytes[0] == 192 && bytes[1] == 168;

    private static bool IsAdmittedIpv6(IPAddress address, bool allowPrivate) =>
        !address.IsIPv6LinkLocal && !address.IsIPv6SiteLocal && !address.IsIPv6Multicast &&
        (allowPrivate || (address.GetAddressBytes()[0] & 0xfe) != 0xfc);
}
