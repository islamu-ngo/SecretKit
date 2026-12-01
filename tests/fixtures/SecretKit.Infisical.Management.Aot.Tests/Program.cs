using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

// This native variant of the existing test assembly consumes installed packages.
// It exercises private generated serialization and public operations over offline HTTP fixtures.
// Neither path qualifies a live provider or database.
try
{
    Require(!RuntimeFeature.IsDynamicCodeSupported && !JsonSerializer.IsReflectionEnabledByDefault, "native-mode");
    foreach ((string method, string fields, int variant) in new[]
    {
        ("ldap", """{"hasBindPass":true}""", 1),
        ("kubernetes", """{"hasTokenReviewerJwt":true}""", 2),
        ("oidc", """{"oidcDiscoveryUrl":"https://issuer.test","boundIssuer":"issuer"}""", 3)
    })
    {
        using var scope = new WireMaterialScope(32);
        string json = $$"""
            {"id":"10000000-0000-0000-0000-000000000001",
             "orgId":"10000000-0000-0000-0000-000000000002","name":"fixture",
             "authMethod":"{{method}}","templateFields":{{fields}},
             "createdAt":"2026-11-28T00:00:00Z","updatedAt":"2026-11-28T00:00:00Z"}
            """;
        var response = await Read<GetIdentityAuthTemplateResult>(json, scope);
        Require(response.Variant == variant, "auth-discriminator");
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        byte[] encoded = JsonSerializer.SerializeToUtf8Bytes(response, context.GetIdentityAuthTemplateResult);
        using JsonDocument roundTrip = JsonDocument.Parse(encoded);
        Require(roundTrip.RootElement.GetProperty("authMethod").ValueEquals(method), "auth-round-trip");
        await Reject<GetIdentityAuthTemplateResult>(json.Replace("\"name\":\"fixture\"", "\"unknown\":true",
            StringComparison.Ordinal), scope);
    }

    using (var scope = new WireMaterialScope(32))
    {
        var projects = await Read<ListProjectsResult>("""{"projects":[],"totalCount":0}""", scope);
        Require(projects.Projects.Length == 0 && projects.TotalCount.TryGetInt64(out long count) && count == 0, "project-count");
        await Reject<ListProjectsResult>("""{"projects":[]}""", scope);
        await Reject<ListProjectsResult>("""{"projects":[],"totalCount":0,"totalCount":1}""", scope);
        var groups = await Read<ListGroupsResult>("[]", scope);
        Require(groups.Value.Length == 0, "root-array");
        const string project = """
            {"id":"opaque-project","_id":"opaque-project","name":"fixture","type":"secret-manager",
             "slug":"fixture","orgId":"10000000-0000-0000-0000-000000000002",
             "createdAt":"2026-11-28T00:00:00Z","updatedAt":"2026-11-28T00:00:00Z",
             "environments":[],"deletedEnvironments":[]}
            """;
        var detail = await Read<GetProjectByIdResult>("{\"project\":" + project + "}", scope);
        Require(detail.Project.Value.Id == "opaque-project", "opaque-project-id");
        await Reject<GetProjectByIdResult>("{\"project\":" + project.Replace(
            "10000000-0000-0000-0000-000000000002", "not-an-organization-uuid", StringComparison.Ordinal) + "}", scope);
        var acknowledgement = await Read<DeleteIdentityAuthTemplateResult>(
            """{"message":"synthetic-acknowledgement"}""", scope);
        Require(acknowledgement.Message == "synthetic-acknowledgement", "acknowledgement-metadata");
    }

    foreach (string token in new[] { "9007199254740993", "1.0000000000000000000000000001", "-0.00e+7", "1e-1000000", "1e1000000" })
    {
        using var scope = new WireMaterialScope(32);
        var projects = await Read<ListProjectsResult>("{\"projects\":[],\"totalCount\":" + token + "}", scope);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        using JsonDocument roundTrip = JsonDocument.Parse(JsonSerializer.Serialize(projects, context.ListProjectsResult));
        Require(roundTrip.RootElement.GetProperty("totalCount").GetRawText() == token, "exact-number-token");
    }

    Require(MatchesNumber("1e1000000", """{"type":"number"}"""), "unbounded-number-branch");
    Require(!MatchesNumber("9007199254740993", """{"type":"number","enum":[9007199254740992]}"""),
        "exact-number-enum");
    Require(!MatchesNumber("-1e-1000000", """{"type":"number","minimum":0}"""), "exact-number-minimum");
    Require(MatchesNumber("10e999999999999999999998",
        """{"type":"number","enum":[1e999999999999999999999]}"""), "exact-exponent-carry");

    foreach (string profile in new[] { "postgres", "mysql", "mssql" })
    {
        using var scope = new WireMaterialScope(32);
        string json = $$"""
            {"generatedCredentials":[{"username":"synthetic-user","password":"synthetic-password"}],
             "activeIndex":0,"rotationId":"10000000-0000-0000-0000-000000000003",
             "type":"{{profile}}-credentials"}
            """;
        SecretMaterial username;
        SecretMaterial password;
        if (profile == "postgres")
        {
            var result = await Read<GetPostgreSQLCredentialsRotationGeneratedCredentialsResult>(json, scope);
            username = result.GeneratedCredentials.Single().Username;
            password = result.GeneratedCredentials.Single().Password;
        }
        else if (profile == "mysql")
        {
            var result = await Read<GetMySQLCredentialsRotationGeneratedCredentialsResult>(json, scope);
            username = result.GeneratedCredentials.Single().Username;
            password = result.GeneratedCredentials.Single().Password;
        }
        else
        {
            var result = await Read<GetMicrosoftSQLServerCredentialsRotationGeneratedCredentialsResult>(json, scope);
            username = result.GeneratedCredentials.Single().Username;
            password = result.GeneratedCredentials.Single().Password;
        }
        Require(username.Use(static value => value.SequenceEqual("synthetic-user")) &&
            password.Use(static value => value.SequenceEqual("synthetic-password")), "sql-material");
    }

    using (var borrowed = SecretMaterial.FromText("synthetic-reviewer"))
    using (var scope = new WireMaterialScope(32))
    {
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        foreach (int state in new[] { 0, 1, 2 })
        {
            var input = new UpdateKubernetesAuthInput
            {
                TokenReviewerJwt = state switch
                {
                    1 => WireOptional<SecretMaterial>.Null,
                    2 => WireOptional<SecretMaterial>.From(borrowed),
                    _ => default
                },
                AllowedAudience = "",
                VerifyTlsCertificate = false
            };
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(input, context.UpdateKubernetesAuthInput);
            try
            {
                using JsonDocument encoded = JsonDocument.Parse(bytes);
                Require(encoded.RootElement.TryGetProperty("tokenReviewerJwt", out JsonElement token) == (state != 0),
                    "patch-presence");
                if (state == 1) Require(token.ValueKind == JsonValueKind.Null, "patch-null");
                if (state == 2) Require(token.ValueEquals("synthetic-reviewer"), "patch-value");
                Require(encoded.RootElement.GetProperty("allowedAudience").ValueEquals("") &&
                    !encoded.RootElement.GetProperty("verifyTlsCertificate").GetBoolean(), "patch-empty-false");
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        Require(borrowed.Use(static value => value.SequenceEqual("synthetic-reviewer")), "borrowed-owner");
    }

    foreach (string tail in new[]
    {
        "\"expiresAt\":\"invalid-date\"}",
        "\"expiresAt\":\"2026-11-28T00:00:00Z\",\"expiresAt\":\"2026-11-28T00:00:00Z\"}"
    })
    {
        var scope = new WireMaterialScope(32);
        var recording = new RecordingMaterial(scope);
        scope.Options.Converters.Insert(0, recording);
        try { await Reject<MintGatewayEnrollmentTokenResult>("{\"token\":\"synthetic-token\"," + tail, scope); }
        finally { scope.Dispose(); }
        foreach (SecretMaterial material in recording.Values)
        {
            bool disposed = false;
            try { material.Use(static _ => { }); }
            catch (ObjectDisposedException) { disposed = true; }
            Require(disposed, "failed-parse-disposal");
        }
        if (tail.Contains("invalid-date", StringComparison.Ordinal))
            Require(recording.Values.Count == 1, "material-before-failed-tail");
    }
    await PublicManagementProbe.RunAsync();
    Console.WriteLine("Installed Management NativeAOT private serialization and public operation fixtures passed (offline; no native-provider qualification).");
    return 0;
}
catch (ProbeFailure failure)
{
    Console.Error.WriteLine("Installed Management NativeAOT contract failed: " + failure.Message);
    return 1;
}
catch
{
    Console.Error.WriteLine("Installed Management NativeAOT failed; protected diagnostics withheld.");
    return 1;
}

static void Require(bool condition, string contract)
{
    if (!condition) throw new ProbeFailure(contract);
}

static bool MatchesNumber(string token, string schema)
{
    using JsonDocument shape = JsonDocument.Parse(schema);
    using var scope = new WireMaterialScope(32);
    var reader = new Utf8JsonReader(Encoding.UTF8.GetBytes(token));
    reader.Read();
    return WireShape.Matches(reader, shape.RootElement, scope.Options);
}

static async Task<T> Read<T>(string json, WireMaterialScope scope) where T : class, IWireResponse
{
    using var response = new HttpResponseMessage(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
    };
    var context = InfisicalManagementJsonContext.WithCustody(scope);
    var metadata = (JsonTypeInfo<T>)context.GetTypeInfo(typeof(T))!;
    return await WireMaterialScope.ReadAsync(response, 1024 * 1024, metadata, CancellationToken.None)
        ?? throw new ProbeFailure("missing-response");
}

static async Task Reject<T>(string json, WireMaterialScope scope) where T : class, IWireResponse
{
    bool rejected = false;
    try { _ = await Read<T>(json, scope); }
    catch (JsonException) { rejected = true; }
    Require(rejected, "invalid-envelope-accepted");
}

internal sealed class ProbeFailure(string contract) : Exception(contract);

internal sealed class RecordingMaterial(WireMaterialScope scope) : JsonConverter<SecretMaterial>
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
