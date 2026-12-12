using Azure;
using Azure.Core;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class StatusMappingTests
{
    [Test]
    [Arguments(null)]
    [Arguments("1234567890abcdef1234567890abcdef")]
    public async Task OnlyTheSelectedAuthorizedReadReportsAbsence(string? version)
    {
        string path = $"/secrets/selected/{version}";
        var wire = new WireTransport((request, _) => Task.FromResult(request.Headers.Authorization is null
            ? WireTransport.Challenge()
            : WireTransport.Json(request.Method == HttpMethod.Get && request.RequestUri?.AbsolutePath == path ? 404 : 400, "{}")));
        var client = new AzureKeyVaultClient(new Uri("https://selected.vault.azure.net"), new TestCredential(), wire);

        var outcome = await client.ReadAsync(new(client.Authority, new AzureSecretAddress(name: "selected", version)));

        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Absent);
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Absent);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task AChallengeOnlyNotFoundCannotEstablishAbsence()
    {
        var wire = new WireTransport((_, _) => Task.FromResult(WireTransport.Json(404, "{}")));
        var client = new AzureKeyVaultClient(new Uri("https://challenge-only.vault.azure.net"), new TestCredential(), wire);

        var outcome = await client.ReadAsync(new(client.Authority, new AzureSecretAddress("selected")));

        await Assert.That(wire.Authorized.SequenceEqual([false])).IsTrue();
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Unknown);
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CredentialNotFoundCannotEstablishAbsence(bool exactNative)
    {
        var wire = new WireTransport((_, _) => Task.FromResult(WireTransport.Challenge()));
        using var client = new AzureKeyVaultClient(new Uri($"https://credential-fault-{exactNative}.vault.azure.net"), new MissingCredential(), wire);

        var target = new SecretReference(client.Authority, new AzureSecretAddress(name: "selected",
            version: exactNative ? "1234567890abcdef1234567890abcdef" : null));
        var outcome = exactNative ? await client.GetSecretVersionAsync(target) : await client.ReadAsync(target);

        await Assert.That(wire.Authorized.SequenceEqual([false])).IsTrue();
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Unknown);
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    public async Task TransportExceptionInsteadOfAVaultResponseCannotEstablishAbsence()
    {
        var wire = new WireTransport((request, _) => request.Headers.Authorization is null
            ? Task.FromResult(WireTransport.Challenge())
            : throw new RequestFailedException(404, "Offline dependency failure."));
        var client = new AzureKeyVaultClient(new Uri("https://upstream-fault.vault.azure.net"), new TestCredential(), wire);

        var outcome = await client.ReadAsync(new(client.Authority, new AzureSecretAddress("selected")));

        await Assert.That(wire.Authorized.SequenceEqual([false, true])).IsTrue();
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Unknown);
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    private sealed class MissingCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Async only.");

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new RequestFailedException(404, "Offline credential failure.");
    }
}
