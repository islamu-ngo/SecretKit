using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Tests;

public sealed class GeneratedManagementContractTests
{
    private const string Id = "10000000-0000-0000-0000-000000000001";
    private const string Date = "2026-11-28T00:00:00Z";
    private const string Canary = "owned-management-material";

    [Test]
    [Arguments("ldap", 1)]
    [Arguments("kubernetes", 2)]
    [Arguments("oidc", 3)]
    public async Task AuthenticationDiscriminatorsUseGeneratedMetadata(string method, int variant)
    {
        using var scope = new WireMaterialScope(64);
        GetIdentityAuthTemplateResult result = await Read<GetIdentityAuthTemplateResult>(Auth(method).ToJsonString(), scope);
        await Assert.That(result.Variant).IsEqualTo(variant);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        using JsonDocument written = JsonDocument.Parse(JsonSerializer.Serialize(result, context.GetIdentityAuthTemplateResult));
        await Assert.That(written.RootElement.GetProperty("authMethod").GetString()).IsEqualTo(method);
    }

    [Test]
    [Arguments("discriminator")]
    [Arguments("required")]
    [Arguments("unknown")]
    [Arguments("uuid")]
    [Arguments("date")]
    [Arguments("duplicate")]
    public async Task MalformedAuthenticationCannotSelectAWeakerBranch(string fault)
    {
        JsonObject value = Auth("ldap");
        switch (fault)
        {
            case "discriminator": value["authMethod"] = "unrecognized"; break;
            case "required": value.Remove("templateFields"); break;
            case "unknown": value["unexpected"] = true; break;
            case "uuid": value["id"] = "opaque-not-a-template-uuid"; break;
            case "date": value["createdAt"] = "2026-11-28T00:00:00"; break;
        }
        string json = value.ToJsonString();
        if (fault == "duplicate") json = json[..^1] + ",\"authMethod\":\"oidc\"}";
        using var scope = new WireMaterialScope(64);
        await Assert.That(async () => await Read<GetIdentityAuthTemplateResult>(json, scope)).Throws<JsonException>();
    }

    [Test]
    [Arguments("omitted")]
    [Arguments("null")]
    [Arguments("value")]
    public async Task PatchesPreservePresenceNullEmptyAndOwnedMaterial(string state)
    {
        using var material = SecretMaterial.FromText(Canary);
        using var scope = new WireMaterialScope(64);
        var input = new UpdateKubernetesAuthInput
        {
            TokenReviewerJwt = state switch
            {
                "null" => WireOptional<SecretMaterial>.Null,
                "value" => WireOptional<SecretMaterial>.From(material),
                _ => default
            },
            AllowedAudience = "",
            VerifyTlsCertificate = false
        };
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        using JsonDocument json = JsonDocument.Parse(JsonSerializer.Serialize(input, context.UpdateKubernetesAuthInput));
        await Assert.That(json.RootElement.TryGetProperty("tokenReviewerJwt", out JsonElement reviewer)).IsEqualTo(state != "omitted");
        if (state == "null") await Assert.That(reviewer.ValueKind).IsEqualTo(JsonValueKind.Null);
        if (state == "value") await Assert.That(reviewer.GetString()).IsEqualTo(Canary);
        await Assert.That(json.RootElement.GetProperty("allowedAudience").GetString()).IsEqualTo("");
        await Assert.That(json.RootElement.GetProperty("verifyTlsCertificate").GetBoolean()).IsFalse();
        await Assert.That(material.Reveal()).IsEqualTo(Canary);
    }

    [Test]
    public async Task ProjectCountIsRequiredAndAnEmptyInventoryRemainsRepresentable()
    {
        using var scope = new WireMaterialScope(64);
        ListProjectsResult result = await Read<ListProjectsResult>("""{"projects":[],"totalCount":0}""", scope);
        await Assert.That(result.Projects.Length).IsEqualTo(0);
        await Assert.That(result.TotalCount.TryGetInt64(out long count)).IsTrue();
        await Assert.That(count).IsEqualTo(0);
    }

    [Test]
    [Arguments("9007199254740993")]
    [Arguments("1.0000000000000000000000000001")]
    [Arguments("-0.00e+7")]
    [Arguments("1e-1000000")]
    public async Task WireNumbersRetainTheOriginalTokenWithoutRoundingOrNormalization(string token)
    {
        using var scope = new WireMaterialScope(64);
        ListProjectsResult result = await Read<ListProjectsResult>(
            "{\"projects\":[],\"totalCount\":" + token + "}", scope);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        using JsonDocument written = JsonDocument.Parse(JsonSerializer.Serialize(result, context.ListProjectsResult));
        await Assert.That(written.RootElement.GetProperty("totalCount").GetRawText()).IsEqualTo(token);
    }

    [Test]
    [Arguments("1e1000000", """{"type":"number"}""", true)]
    [Arguments("9007199254740993", """{"type":"number","enum":[9007199254740992]}""", false)]
    [Arguments("1.0000000000000000000000000001", """{"type":"number","maximum":1}""", false)]
    [Arguments("-1e-1000000", """{"type":"number","minimum":0}""", false)]
    [Arguments("-0.00e+7", """{"type":"number","enum":[0]}""", true)]
    [Arguments("10e-1", """{"type":"number","enum":[1]}""", true)]
    [Arguments("1e999999999999999999999", """{"type":"number","maximum":1e999999999999999999998}""", false)]
    [Arguments("10e999999999999999999998", """{"type":"number","enum":[1e999999999999999999999]}""", true)]
    [Arguments("10e-999999999999999999999", """{"type":"number","enum":[1e-999999999999999999998]}""", true)]
    [Arguments("0.01e2", """{"type":"number","enum":[1]}""", true)]
    [Arguments("1000e-3", """{"type":"number","enum":[1]}""", true)]
    [Arguments("1e+00001", """{"type":"number","enum":[10]}""", true)]
    [Arguments("-2", """{"type":"number","minimum":-1}""", false)]
    [Arguments("1", """{"type":"number","minimum":1,"exclusiveMinimum":true}""", false)]
    [Arguments("1.0", """{"type":"integer"}""", false)]
    public async Task NumericBranchValidationUsesExactValues(string token, string schema, bool expected)
    {
        using JsonDocument shape = JsonDocument.Parse(schema);
        using var scope = new WireMaterialScope(64);
        bool actual = MatchNumber(token, shape.RootElement, scope.Options);
        await Assert.That(actual).IsEqualTo(expected);
    }

    private static bool MatchNumber(string token, JsonElement shape, JsonSerializerOptions options)
    {
        var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(token));
        reader.Read();
        return WireShape.Matches(reader, shape, options);
    }

    [Test]
    [Arguments("""{"projects":[]}""")]
    [Arguments("""{"projects":[],"totalCount":null}""")]
    [Arguments("""{"projects":[],"totalCount":"0"}""")]
    [Arguments("""{"projects":[],"totalCount":0,"totalCount":1}""")]
    public async Task ProjectCountCannotBeMissingNullMistypedOrDuplicated(string json)
    {
        using var scope = new WireMaterialScope(64);
        await Assert.That(async () => await Read<ListProjectsResult>(json, scope)).Throws<JsonException>();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task ProjectIdsRemainOpaqueWhileOrganizationIdsRequireUuid(bool detail)
    {
        string project = $$"""
            {"id":"opaque-project","_id":"opaque-project","name":"fixture","type":"secret-manager",
             "slug":"fixture","orgId":"{{Id}}","createdAt":"{{Date}}","updatedAt":"{{Date}}",
             "environments":[],"deletedEnvironments":[]}
            """;
        string json = detail ? "{\"project\":" + project + "}" :
            "{\"projects\":[" + project + "],\"totalCount\":1}";
        using var scope = new WireMaterialScope(64);
        string id = detail
            ? (await Read<GetProjectByIdResult>(json, scope)).Project.Value.Id
            : (await Read<ListProjectsResult>(json, scope)).Projects.Single().Id;
        await Assert.That(id).IsEqualTo("opaque-project");
        string invalid = json.Replace(oldValue: Id, newValue: "not-an-organization-uuid", StringComparison.Ordinal);
        if (detail)
            await Assert.That(async () => await Read<GetProjectByIdResult>(invalid, scope)).Throws<JsonException>();
        else
            await Assert.That(async () => await Read<ListProjectsResult>(invalid, scope)).Throws<JsonException>();
    }

    [Test]
    public async Task RootArraysUseTheSameTypedValidation()
    {
        using var scope = new WireMaterialScope(64);
        ListGroupsResult result = await Read<ListGroupsResult>("[]", scope);
        await Assert.That(result.Value.Length).IsEqualTo(0);
        await Assert.That(async () => await Read<ListGroupsResult>("[{}]", scope)).Throws<JsonException>();
        await Assert.That(async () => await Read<ListGroupsResult>("{}", scope)).Throws<JsonException>();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task AcknowledgementMetadataRemainsAvailableToItsDomainOwner(bool template)
    {
        const string json = """{"message":"synthetic-acknowledgement"}""";
        using var scope = new WireMaterialScope(64);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        string encoded = template
            ? JsonSerializer.Serialize(await Read<DeleteIdentityAuthTemplateResult>(json, scope),
                context.DeleteIdentityAuthTemplateResult)
            : JsonSerializer.Serialize(await Read<RevokeTokenAuthTokenResult>(json, scope),
                context.RevokeTokenAuthTokenResult);
        using JsonDocument written = JsonDocument.Parse(encoded);
        await Assert.That(written.RootElement.GetProperty("message").GetString())
            .IsEqualTo("synthetic-acknowledgement");
    }

    [Test]
    public async Task GeneratedSqlCredentialsEnterOwnedMaterialDirectly()
    {
        using var scope = new WireMaterialScope(64);
        scope.Options.Converters.Add(new RejectCanaryString());
        string json = $$"""
            {"generatedCredentials":[{"username":"{{Canary}}","password":"{{Canary}}"}],
             "activeIndex":0,"rotationId":"{{Id}}","type":"postgres-credentials"}
            """;
        var result = await Read<GetPostgreSQLCredentialsRotationGeneratedCredentialsResult>(json, scope);
        await Assert.That(result.GeneratedCredentials.Single().Username.Reveal()).IsEqualTo(Canary);
        await Assert.That(result.GeneratedCredentials.Single().Password.Reveal()).IsEqualTo(Canary);
    }

    [Test]
    [Arguments("date")]
    [Arguments("duplicate")]
    [Arguments("syntax")]
    public async Task AFailedEnvelopeDisposesMaterialAllocatedBeforeItsTail(string fault)
    {
        var scope = new WireMaterialScope(64);
        var recording = new RecordingMaterial(scope);
        scope.Options.Converters.Insert(0, recording);
        string tail = fault switch
        {
            "date" => "\"expiresAt\":\"invalid-date\"}",
            "duplicate" => $"\"expiresAt\":\"{Date}\",\"expiresAt\":\"{Date}\"}}",
            _ => $"\"expiresAt\":\"{Date}\""
        };
        string json = $"{{\"token\":\"{Canary}\",{tail}";
        try
        {
            await Assert.That(async () => await Read<MintGatewayEnrollmentTokenResult>(json, scope)).Throws<JsonException>();
        }
        finally { scope.Dispose(); }
        // Serializer read-ahead may detect the tail before acquiring material.
        // Every owner that was actually acquired must nevertheless be disposed.
        foreach (SecretMaterial material in recording.Values)
            await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
        if (fault == "date") await Assert.That(recording.Values.Count).IsEqualTo(1);
    }

    [Test]
    public async Task RepeatedQueryValuesRetainOrderAndEscaping()
    {
        using HttpRequestMessage request = ManagementWire.ListOrganizationAuditLogs(
            projectId: null, environment: null, actorType: null, secretPath: null, secretKey: null, eventType: ["get-secret", "value&injection=true"],
            eventClass: ["management", "data-access"], userAgentType: null, eventMetadata: null, startDate: null, endDate: null, offset: null, limit: null, actor: null);
        await Assert.That(request.RequestUri!.OriginalString).IsEqualTo(
            "/api/v1/organization/audit-logs?eventType=get-secret&eventType=value%26injection%3Dtrue" +
            "&eventClass=management&eventClass=data-access");
    }

    private static async Task<T> Read<T>(string json, WireMaterialScope scope) where T : class, IWireResponse
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        var metadata = (JsonTypeInfo<T>)context.GetTypeInfo(typeof(T))!;
        return await WireMaterialScope.ReadAsync(response, 1024 * 1024, metadata, CancellationToken.None)
            ?? throw new JsonException("Missing generated response.");
    }

    private static JsonObject Auth(string method) => new()
    {
        ["id"] = Id,
        ["orgId"] = Id,
        ["name"] = "fixture",
        ["authMethod"] = method,
        ["createdAt"] = Date,
        ["updatedAt"] = Date,
        ["templateFields"] = method switch
        {
            "ldap" => new JsonObject { ["hasBindPass"] = true },
            "kubernetes" => new JsonObject { ["hasTokenReviewerJwt"] = true },
            _ => new JsonObject { ["oidcDiscoveryUrl"] = "https://issuer.test", ["boundIssuer"] = "issuer" }
        }
    };

    private sealed class RecordingMaterial(WireMaterialScope scope) : JsonConverter<SecretMaterial>
    {
        internal List<SecretMaterial> Values { get; } = [];
        public override SecretMaterial Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            SecretMaterial material = scope.Read(ref reader, type, options);
            Values.Add(material);
            return material;
        }
        public override void Write(Utf8JsonWriter writer, SecretMaterial value, JsonSerializerOptions options) =>
            scope.Write(writer, value, options);
    }

    private sealed class RejectCanaryString : JsonConverter<string>
    {
        public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
            reader.ValueTextEquals(Canary) ? throw new JsonException("Protected value reached string conversion.") : reader.GetString()!;
        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value);
    }
}
