using System.Net;
using SecretKit.Core;
using SecretKit.Infisical.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class BearerAdmissionTests
{
    [Test]
    [Arguments("token-canary", true)]
    [Arguments("aZ09-._~+/", true)]
    [Arguments("dG9rZW4=", true)]
    [Arguments("dG9rZQ==", true)]
    [Arguments("", false)]
    [Arguments("=", false)]
    [Arguments("ab=cd", false)]
    [Arguments("token canary", false)]
    [Arguments("token\r\nX-Injected: 1", false)]
    [Arguments("token\u0000", false)]
    [Arguments("t\u00f6ken", false)]
    [Arguments("\"token\"", false)]
    public async Task OnlyRfc6750TokensAreAdmitted(string token, bool admitted)
    {
        await Assert.That(InfisicalBearer.IsValid(token)).IsEqualTo(admitted);
    }

    [Test]
    public async Task LengthBoundIsInclusive()
    {
        await Assert.That(InfisicalBearer.IsValid(new string('a', InfisicalBearer.MaximumLength))).IsTrue();
        await Assert.That(InfisicalBearer.IsValid(new string('a', InfisicalBearer.MaximumLength + 1))).IsFalse();
    }

    [Test]
    [Arguments("token canary")]
    [Arguments("token\r\ncanary")]
    public async Task RuntimeReadRejectsMalformedTokenBeforeDispatch(string token)
    {
        using var wire = new CountingWire();
        await using var client = new InfisicalConnection(new("https://api.test"), new FixedTokens(token),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });

        var outcome = await new InfisicalSecretClient(client).ReadAsync(
            new SecretReference(client.Authority, new InfisicalSecretAddress(projectId: "p", environment: "e", folder: "/", key: "k")));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.CredentialUnavailable);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    private sealed class FixedTokens(string token) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText(token))));
    }

    [Test]
    public async Task RuntimeReadPreservesCallbackErrorWithoutDispatch()
    {
        var error = new SecretError(SecretErrorCode.Throttled, TimeSpan.FromSeconds(7));
        using var wire = new CountingWire();
        await using var connection = new InfisicalConnection(new("https://api.test"), new RejectingTokens(error),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });

        var result = await new InfisicalSecretClient(connection).ReadAsync(
            new SecretReference(connection.Authority, new InfisicalSecretAddress(projectId: "p", environment: "e", folder: "/", key: "k")));

        await Assert.That(result.Error).IsSameReferenceAs(error);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    private sealed class RejectingTokens(SecretError error) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Failure(error));
    }

    private sealed class CountingWire : HttpMessageHandler
    {
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
        }
    }
}
