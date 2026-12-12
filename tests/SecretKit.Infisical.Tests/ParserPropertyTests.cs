using System.Net;
using System.Text.Json;
using System.Web;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class ParserPropertyTests
{
    [Test]
    public async Task EveryIncompleteUtf8EnvelopeRejectsMaterialAndTheNextCompleteReadSucceeds()
    {
        byte[] body = """
            {"secret":{"secretValue":"fixture-canary🔐\n","secretValueHidden":false,
            "_id":"resource","id":"resource","secretComment":"","workspace":"project",
            "createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z",
            "environment":"test","secretPath":"/","type":"shared","secretKey":"key","version":1}}
            """u8.ToArray();
        int length = 0;
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(body, offset: 0, count: length)
        });
        await using InfisicalConnection connection = Connect(wire);
        InfisicalSecretScope scope = connection.CreateScope(projectId: "project", environment: "test");

        for (; length < body.Length; length++)
        {
            SecretOutcome<SecretRead> result = await scope.ReadAsync("key");
            using SecretRead? unexpected = result.IsSuccess ? result.Value : null;
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.InvalidResponse)
                .Because($"the envelope ended at byte {length} of {body.Length}");
            await Assert.That(JsonSerializer.Serialize(result).Contains("fixture-canary", StringComparison.Ordinal)).IsFalse();
        }

        using SecretRead complete = (await scope.ReadAsync("key")).Value;
        await Assert.That(complete.Material.UseUtf8(bytes => bytes.SequenceEqual("fixture-canary🔐\n"u8))).IsTrue();
    }

    [Test]
    [Arguments("")]
    [Arguments(".")]
    [Arguments("..")]
    [Arguments(" ")]
    [Arguments("a\\b")]
    [Arguments("a%2Fb")]
    [Arguments("a\nb")]
    public async Task NoncanonicalSegmentsAreRejectedAtEveryFolderDepth(string segment)
    {
        var authority = new SecretAuthority();
        for (int position = 0; position < 3; position++)
        {
            string[] parts = ["alpha", "beta", "gamma"];
            parts[position] = segment;
            string folder = "/" + string.Join('/', parts);
            await Assert.That(() => new InfisicalSecretAddress(projectId: "project", environment: "dev", folder, key: "key")).Throws<ArgumentException>();
            await Assert.That(() => new InfisicalInventoryScope(authority, projectId: "project", environment: "dev", folder)).Throws<ArgumentException>();
        }
    }

    [Test]
    public async Task CoordinatesRoundTripWithoutChangingTheOriginOrReadPolicy()
    {
        Uri? destination = null;
        using var wire = new FailureEvidenceTests.Wire(request =>
        {
            destination = request.RequestUri;
            return new(HttpStatusCode.Forbidden);
        });
        await using InfisicalConnection connection = Connect(wire);
        string[] atoms = [" ", "+", "&", "=", "?", "#", "é", "🔐"];
        foreach (string first in atoms)
        {
            foreach (string second in atoms)
            {
                string key = $"key{first}{second}";
                string project = $"p{second}{first}";
                string environment = $"e{first}{second}";
                string folder = $"/a{first}/b{second}";
                SecretOutcome<SecretRead> result = await connection.CreateScope(projectId: project, environment, folder).ReadAsync(key);
                await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
                await Assert.That(destination!.GetLeftPart(UriPartial.Authority)).IsEqualTo("https://infisical.test");
                await Assert.That(destination.Fragment).IsEmpty();
                await Assert.That(Uri.UnescapeDataString(destination.AbsolutePath)).IsEqualTo("/api/v4/secrets/" + key);
                var query = HttpUtility.ParseQueryString(destination.Query);
                await Assert.That(query.Count).IsEqualTo(7);
                await Assert.That(query["projectId"]).IsEqualTo(project);
                await Assert.That(query["environment"]).IsEqualTo(environment);
                await Assert.That(query["secretPath"]).IsEqualTo(folder);
                await Assert.That(query["type"]).IsEqualTo("shared");
                await Assert.That(query["viewSecretValue"]).IsEqualTo("true");
                await Assert.That(query["expandSecretReferences"]).IsEqualTo("false");
                await Assert.That(query["includeImports"]).IsEqualTo("false");
            }
        }
    }

    private static InfisicalConnection Connect(HttpMessageHandler wire) =>
        new(new("https://infisical.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
}
