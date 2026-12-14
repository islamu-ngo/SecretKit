using System.Net;
using SecretKit.Core;
using SecretKit.Extensions.Configuration;
using SecretKit.Infisical;

namespace SecretKit.Consumer.Tests;

public sealed class InfisicalAmbiguityTests
{
    [Test]
    public async Task PreparedConfigurationPreservesProtectedProviderFailureContext()
    {
        using var wire = new Wire { Reject = true };
        await using var client = new InfisicalConnection(new("https://api.test"), new Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
        var clientSecrets = new InfisicalSecretClient(client);
        var reference = new SecretReference(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
        using var loader = new SecretSnapshotLoader(
            [new SecretSelection("selected", clientSecrets, reference, SecretPresencePolicy.Optional)]);
        var collected = await loader.RefreshAsync();
        await Assert.That(collected.Error?.CorrelationId?.Reveal()).IsEqualTo("prepared-correlation");

        var result = await PreparedSecretConfiguration.PrepareAsync(
            [new SecretSelection("selected", clientSecrets, reference, SecretPresencePolicy.Optional)]);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.PermissionDenied);
        await Assert.That(result.Error?.CorrelationId?.Reveal()).IsEqualTo("prepared-correlation");
    }

    [Test]
    public async Task Concealed404CannotPublishOptionalAbsenceOrReplaceValidGeneration()
    {
        using var wire = new Wire();
        await using var client = new InfisicalConnection(new("https://api.test"), new Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
        var reference = new SecretReference(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
        var reader = new InfisicalSecretClient(client);
        var required = new SecretReference(client.Authority, new InfisicalSecretAddress(
            projectId: "project", environment: "test", folder: "/", key: "required"));
        using var loader = new SecretSnapshotLoader([
            new SecretSelection("required", reader, required, SecretPresencePolicy.Required),
            new SecretSelection("selected", reader, reference, SecretPresencePolicy.Optional)]);
        await loader.RefreshAsync();
        using var previous = loader.Acquire();
        wire.Conceal = true;

        var result = await loader.RefreshAsync();

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        using var current = loader.Acquire();
        await Assert.That(current.Generation).IsEqualTo(previous.Generation);
        using var retained = current.Read("selected");
        await Assert.That(retained.Material.Reveal()).IsEqualTo("valid-generation");
        using var retainedRequired = current.Read("required");
        await Assert.That(retainedRequired.Material.Reveal()).IsEqualTo("initial-required");
        wire.Conceal = false;
        wire.Replace = true;
        await Assert.That((await loader.RefreshAsync()).IsSuccess).IsTrue();
        using var replacement = loader.Acquire();
        using var fresh = replacement.Read("required");
        using var pinned = previous.Read("required");
        await Assert.That(fresh.Material.Reveal()).IsEqualTo("updated-required");
        await Assert.That(pinned.Material.Reveal()).IsEqualTo("initial-required");
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("token"))));
    }

    private sealed class Wire : HttpMessageHandler
    {
        internal bool Conceal { get; set; }
        internal bool Replace { get; set; }
        internal bool Reject { get; init; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            bool required = request.RequestUri!.AbsolutePath.EndsWith("/required", StringComparison.Ordinal);
            bool hidden = Conceal && !required;
            string key = required ? "required" : "key";
            string value = required ? (Conceal || Replace ? "updated-required" : "initial-required") : "valid-generation";
            return Task.FromResult(new HttpResponseMessage(Reject ? HttpStatusCode.Forbidden : hidden ? HttpStatusCode.NotFound : HttpStatusCode.OK)
            {
                Content = new StringContent(Reject
                    ? """{"error":"ForbiddenError","reqId":"prepared-correlation"}"""
                    : hidden
                    ? """{"statusCode":404,"error":"NotFound"}"""
                    : $$$"""{"secret":{"id":"resource","_id":"resource","workspace":"project","environment":"test","secretPath":"/","type":"shared","version":1,"secretKey":"{{{key}}}","secretValueHidden":false,"secretValue":"{{{value}}}","secretComment":"","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}}""")
            });
        }
    }
}
