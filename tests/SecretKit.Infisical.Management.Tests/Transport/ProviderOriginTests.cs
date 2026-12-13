using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ProviderOriginTests
{
    [Test]
    [Arguments("https://provider.test")]
    [Arguments("http://127.0.0.1:8080/")]
    [Arguments("http://provider.test:8080/")]
    public async Task RuntimeAndManagementRequireAnOriginallyBareOrigin(string address)
    {
        var origin = new Uri(address);
        using var handler = new SocketsHttpHandler();
        var network = new InfisicalNetworkOptions
        {
            AllowLoopbackDevelopmentHttp = origin.IsLoopback,
            Transport = origin.Scheme == Uri.UriSchemeHttp && !origin.IsLoopback
                ? InfisicalTransportOptions.HostControlled(handler)
                : InfisicalTransportOptions.SafeDefault
        };
        var tokens = new ForbiddenTokens();
        await using var runtime = new InfisicalConnection(origin, tokens, network);
        using var management = new ManagementTransport(origin, network);

        foreach (string suffix in new[] { "/discard/..", "/%2e%2e/" })
        {
            var alias = new Uri(address.TrimEnd('/') + suffix);
            await Assert.That(alias.AbsolutePath).IsEqualTo("/");
            await Assert.That(() => new InfisicalConnection(alias, tokens, network)).Throws<ArgumentException>();
            await Assert.That(() => new ManagementTransport(alias, network)).Throws<ArgumentException>();
        }
    }

    private sealed class ForbiddenTokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Origin selection must not acquire credentials.");
    }
}
