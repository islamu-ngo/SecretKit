using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalRevisionTests
{
    [Test]
    [Arguments(0, 1, false)]
    [Arguments(1, 0, true)]
    [Arguments(255, 1020, true)]
    [Arguments(256, 0, false)]
    [Arguments(1, 1021, false)]
    public async Task MetadataLengthsFollowTheSelectedContract(int keyLength, int valueLength, bool accepted)
    {
        var wire = new Wire();
        wire.Fields["secretMetadata"] = new[]
        {
            new { key = new string('k', keyLength), value = new string('v', valueLength) }
        };
        await using InfisicalConnection client = Client(wire);
        var result = await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client));
        using var material = result.IsSuccess ? result.Value : null;
        await Assert.That(result.IsSuccess).IsEqualTo(accepted);
        if (!accepted) await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    [Arguments("secretComment", null)]
    [Arguments("unexpected", "\"protected-canary\"")]
    [Arguments("tags", "null")]
    [Arguments("createdAt", "\"2026-01-01T12:00:00\"")]
    [Arguments("updatedAt", "\"2026-01-01T12:00:00\"")]
    [Arguments("rotationId", "\"not-a-uuid\"")]
    [Arguments("tags", "[{\"id\":\"not-a-uuid\",\"slug\":\"tag\",\"name\":\"tag\"}]")]
    public async Task MalformedNamedResponseNeverPublishesMaterial(string field, string? encoded)
    {
        var wire = new Wire();
        if (encoded is null) wire.Fields.Remove(field);
        else wire.Fields[field] = JsonSerializer.Deserialize<JsonElement>(encoded);
        await using InfisicalConnection client = Client(wire);
        var result = await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client));
        using var unexpected = result.IsSuccess ? result.Value : null;
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    [Arguments("Z")]
    [Arguments("+02:00")]
    public async Task ZonedTimestampsPreserveSuccessfulRead(string offset)
    {
        var wire = new Wire();
        wire.Fields["createdAt"] = "2026-01-01T12:00:00" + offset;
        wire.Fields["updatedAt"] = "2026-01-01T12:00:00" + offset;
        await using InfisicalConnection client = Client(wire);
        using InfisicalSecretRead result = (await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Value;
        await Assert.That(result.Material.Reveal()).IsEqualTo("owned-material");
    }

    [Test]
    public async Task RevisionsSurviveClientReplacementButNotResourceRecreation()
    {
        var firstWire = new Wire();
        var secondWire = new Wire();
        await using InfisicalConnection first = Client(firstWire);
        await using InfisicalConnection second = Client(secondWire);
        using InfisicalSecretRead original = (await new InfisicalSecretClient(first).ReadNativeAsync(Reference(first))).Value;
        using InfisicalSecretRead afterRestart = (await new InfisicalSecretClient(second).ReadNativeAsync(Reference(second))).Value;
        await Assert.That(original.Revision == afterRestart.Revision).IsTrue();
        await Assert.That(original.Revision.GetHashCode()).IsEqualTo(afterRestart.Revision.GetHashCode());
        await Assert.That((await new InfisicalSecretClient(second).ReadNativeAsync(Reference(first))).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        secondWire.Fields["id"] = "recreated-resource";
        using InfisicalSecretRead recreated = (await new InfisicalSecretClient(second).ReadNativeAsync(Reference(second))).Value;
        await Assert.That(original.Revision == recreated.Revision).IsFalse();
        original.Dispose();
        await Assert.That(afterRestart.Material.Reveal()).IsEqualTo("owned-material");
        await Assert.That(recreated.Revision.Version).IsEqualTo(1);
        await Assert.That(firstWire.Requests).IsEqualTo(1);
        await Assert.That(secondWire.Requests).IsEqualTo(2);
    }

    [Test]
    [Arguments("id")]
    [Arguments("version")]
    [Arguments("workspace")]
    [Arguments("environment")]
    [Arguments("secretPath")]
    [Arguments("type")]
    [Arguments("secretKey")]
    [Arguments("secretValueHidden")]
    public async Task MissingEvidenceCannotProduceQualifiedMaterial(string field)
    {
        var wire = new Wire();
        wire.Fields.Remove(field);
        wire.Fields["_id"] = "legacy-identity-is-not-a-fallback";
        await using InfisicalConnection client = Client(wire);
        SecretOutcome<InfisicalSecretRead> result = await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(() => result.Value).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("0")]
    [Arguments("-1")]
    [Arguments("1.5")]
    [Arguments("\"1\"")]
    [Arguments("null")]
    [Arguments("2147483648")]
    public async Task OnlyPositiveNativeIntegralVersionsQualify(string encoded)
    {
        var wire = new Wire();
        wire.Fields["version"] = JsonSerializer.Deserialize<JsonElement>(encoded);
        await using InfisicalConnection client = Client(wire);
        var result = await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    [Arguments("id", "\"\"")]
    [Arguments("id", "null")]
    [Arguments("id", "12")]
    [Arguments("workspace", "null")]
    [Arguments("environment", "[]")]
    [Arguments("secretPath", "false")]
    [Arguments("type", "0")]
    public async Task MalformedEvidenceCannotProduceQualifiedMaterial(string field, string encoded)
    {
        var wire = new Wire();
        wire.Fields[field] = JsonSerializer.Deserialize<JsonElement>(encoded);
        await using InfisicalConnection client = Client(wire);
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    [Arguments("workspace", "foreign-project")]
    [Arguments("environment", "foreign-environment")]
    [Arguments("secretPath", "/foreign-folder")]
    [Arguments("type", "personal")]
    [Arguments("secretKey", "foreign-key")]
    public async Task ContradictoryReturnedCoordinatesAreInvalid(string field, string foreign)
    {
        var wire = new Wire();
        wire.Fields[field] = foreign;
        await using InfisicalConnection client = Client(wire);
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments(InfisicalResolution.Raw, true)]
    [Arguments(InfisicalResolution.ExpandedReferences, false)]
    [Arguments(InfisicalResolution.ExpandedReferences, true)]
    public async Task ResolvedOrImportedMaterialHasNoResourceOnlyRevision(InfisicalResolution resolution, bool imports)
    {
        var wire = new Wire();
        await using InfisicalConnection client = Client(wire, forbidCredentials: true);
        var reference = new SecretReference(client.Authority, new InfisicalSecretAddress(
            projectId: "project-canary", environment: "environment-canary", folder: "/folder-canary", key: "key-canary",
            resolution: resolution, includeImports: imports));
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(reference)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments("environment", "source-environment", null)]
    [Arguments("secretPath", "/source-folder", null)]
    [Arguments("workspace", "foreign-project", SecretErrorCategory.Invalid)]
    [Arguments("type", "personal", SecretErrorCategory.Invalid)]
    public async Task ImportedReadsAcceptResolvedSourceButNotForeignProjectOrPersonalValue(
        string field, string returned, SecretErrorCategory? expected)
    {
        var wire = new Wire();
        wire.Fields[field] = returned;
        await using InfisicalConnection client = Client(wire);
        var reference = new SecretReference(client.Authority, new InfisicalSecretAddress(
            projectId: "project-canary", environment: "environment-canary", folder: "/folder-canary", key: "key-canary", includeImports: true));
        SecretOutcome<SecretRead> result = await new InfisicalSecretClient(client).ReadAsync(reference);
        if (result.IsSuccess) result.Value.Dispose();
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
    }

    [Test]
    public async Task CommonAndNativeReadsHaveOneAcquisitionAndSeparateMaterialOwners()
    {
        var wire = new Wire();
        await using InfisicalConnection client = Client(wire);
        using SecretRead common = (await new InfisicalSecretClient(client).ReadAsync(Reference(client))).Value;
        using InfisicalSecretRead native = (await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Value;
        common.Dispose();
        await Assert.That(native.Material.Reveal()).IsEqualTo("owned-material");
        await Assert.That(wire.Requests).IsEqualTo(2);
        string output = JsonSerializer.Serialize(native) + native + native.Revision;
        foreach (string canary in new[]
        {
            "resource-canary", "project-canary", "environment-canary", "folder-canary",
            "key-canary", "owned-material", "token-canary"
        })
            await Assert.That(output.Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task HiddenMaterialRemainsDeniedAndSelectedVersionCannotBeSubstituted()
    {
        var wire = new Wire();
        await using InfisicalConnection client = Client(wire);
        wire.Fields["secretValueHidden"] = true;
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        wire.Fields["secretValueHidden"] = false;
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client, 2))).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task RevisionEqualityIncludesOriginNamespaceAndVersion()
    {
        var wire = new Wire();
        await using InfisicalConnection first = Client(wire);
        using InfisicalSecretRead original = (await new InfisicalSecretClient(first).ReadNativeAsync(Reference(first))).Value;
        wire.Fields["version"] = 2;
        using InfisicalSecretRead changed = (await new InfisicalSecretClient(first).ReadNativeAsync(Reference(first))).Value;
        await Assert.That(original.Revision == changed.Revision).IsFalse();
        await using var foreign = new InfisicalConnection(new("https://other-origin.test"),
            new Tokens(false), new(), null, new Wire());
        using InfisicalSecretRead foreignRead = (await new InfisicalSecretClient(foreign).ReadNativeAsync(Reference(foreign))).Value;
        await Assert.That(original.Revision == foreignRead.Revision).IsFalse();
        wire.Fields["version"] = 1;
        wire.Fields["environment"] = "other-environment";
        var otherNamespace = new SecretReference(first.Authority, new InfisicalSecretAddress(
            projectId: "project-canary", environment: "other-environment", folder: "/folder-canary", key: "key-canary"));
        using InfisicalSecretRead namespaced = (await new InfisicalSecretClient(first).ReadNativeAsync(otherNamespace)).Value;
        await Assert.That(original.Revision == namespaced.Revision).IsFalse();
    }

    private static SecretReference Reference(InfisicalConnection client, int? version = null) =>
        new(client.Authority, new InfisicalSecretAddress(
            projectId: "project-canary", environment: "environment-canary", folder: "/folder-canary", key: "key-canary", version));

    private static InfisicalConnection Client(Wire wire, bool forbidCredentials = false) =>
        new(new Uri("https://infisical.test"), new Tokens(forbidCredentials), new(), null, wire);

    private sealed class Tokens(bool forbidden) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (forbidden) throw new InvalidOperationException("Invalid selection acquired credentials.");
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new(SecretMaterial.FromText("token-canary"))));
        }
    }

    private sealed class Wire : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public Dictionary<string, object?> Fields { get; } = new()
        {
            ["id"] = "resource-canary",
            ["_id"] = "resource",
            ["secretComment"] = "",
            ["createdAt"] = "2026-01-01T00:00:00Z",
            ["updatedAt"] = "2026-01-01T00:00:00Z",
            ["workspace"] = "project-canary",
            ["environment"] = "environment-canary",
            ["secretPath"] = "/folder-canary",
            ["type"] = "shared",
            ["secretKey"] = "key-canary",
            ["version"] = 1,
            ["secretValue"] = "owned-material",
            ["secretValueHidden"] = false
        };

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests++;
            if (request.Method != HttpMethod.Get || request.RequestUri!.AbsolutePath != "/api/v4/secrets/key-canary")
                throw new InvalidOperationException("Unexpected revision request.");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { secret = Fields }), Encoding.UTF8,
                    "application/json")
            });
        }
    }
}
