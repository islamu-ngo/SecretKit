using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Release.Tests;

public sealed class RuntimeGenerationTests
{
    private const string Coordinate = "left/right?x=#% {}";
    private const string EncodedCoordinate = "left%2Fright%3Fx%3D%23%25%20%7B%7D";
    private const string DynamicProvider = "CreateDynamicSecretInputProvider";
    private const string OpenRouter = """
        {"inputs":{"managementKey":"synthetic"},"type":"openrouter"}
        """;
    private delegate bool MatchShape(Utf8JsonReader reader, JsonElement schema, JsonSerializerOptions options);

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OptionalPresenceDistinguishesOmissionFromExplicitFalse(bool supplied)
    {
        using var custody = MaterialScope(out var options);
        var context = RuntimeContext(options);
        string json = """
            {"projectId":"11111111-1111-4111-8111-111111111111","environment":"dev"
            """ + (supplied ? ""","skipMultilineEncoding":false}""" : "}");

        object value = Deserialize(name: "UpdateSecretV4Input", json, context);

        await Assert.That(value.GetType().GetProperty("HasSkipMultilineEncoding",
            BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(value)).IsEqualTo(supplied);
        if (supplied)
            await Assert.That((bool)value.GetType().GetProperty("SkipMultilineEncoding")!.GetValue(value)!).IsFalse();
    }

    [Test]
    [Arguments("type")]
    [Arguments("skipMultilineEncoding")]
    public async Task OptionalNonnullableInputsRejectExplicitNull(string field)
    {
        using var custody = MaterialScope(out var options);
        var context = RuntimeContext(options);
        string json = """
            {"projectId":"11111111-1111-4111-8111-111111111111","environment":"dev",
            """ + "\"" + field + "\":null}";

        await Assert.That(() => Deserialize(name: "UpdateSecretV4Input", json, context)).Throws<JsonException>();
    }

    [Test]
    public async Task UnusedAcknowledgementAvoidsManagedStringConversion()
    {
        using var custody = MaterialScope(out var options);
        options.Converters.Add(new RejectStringConverter());
        var context = RuntimeContext(options);

        object acknowledgement = Deserialize(name: "RevokeIdentityAccessTokenResult",
            json: """{"message":"synthetic-response-canary"}""", context);

        await Assert.That(acknowledgement).IsNotNull();
        await Assert.That(() => Deserialize(name: "RevokeIdentityAccessTokenResult", json: """{"message":null}""", context))
            .Throws<JsonException>();
    }

    [Test]
    public async Task OptionalNullablePatchFieldsPreserveAbsenceAndExplicitClear()
    {
        using var custody = MaterialScope(out var options);
        var context = RuntimeContext(options);
        const string required = """
            {"projectId":"11111111-1111-4111-8111-111111111111","environment":"dev"}
            """;
        object absent = Deserialize(name: "UpdateSecretV4Input", json: required, context);
        object clearing = Deserialize(name: "UpdateSecretV4Input",
            json: required.TrimEnd()[..^1] + ""","secretReminderNote":null}""", context);
        using var absentJson = JsonDocument.Parse(JsonSerializer.Serialize(absent, context.GetTypeInfo(absent.GetType())!));
        using var clearingJson = JsonDocument.Parse(JsonSerializer.Serialize(clearing, context.GetTypeInfo(clearing.GetType())!));

        await Assert.That(string.Join(",", absentJson.RootElement.EnumerateObject()
            .Select(property => property.Name).Order(StringComparer.Ordinal))).IsEqualTo("environment,projectId");
        await Assert.That(clearingJson.RootElement.GetProperty("secretReminderNote").ValueKind).IsEqualTo(JsonValueKind.Null);
        await Assert.That(clearingJson.RootElement.TryGetProperty("secretReminderRepeatDays", out _)).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task NestedPatchPresenceSurvivesRoundTrip(bool clear)
    {
        using var custody = MaterialScope(out var options);
        var context = RuntimeContext(options);
        string item = clear ? """{"secretKey":"key","secretReminderNote":null}""" : """{"secretKey":"key"}""";
        string json = """{"projectId":"11111111-1111-4111-8111-111111111111","environment":"dev","secrets":[""" +
            item + "]}";
        object input = Deserialize(name: "UpdateManySecretsV4Input", json, context);
        using var encoded = JsonDocument.Parse(JsonSerializer.Serialize(input, context.GetTypeInfo(input.GetType())!));
        JsonElement result = encoded.RootElement.GetProperty("secrets")[0];

        await Assert.That(string.Join(",", result.EnumerateObject().Select(property => property.Name)
            .Order(StringComparer.Ordinal))).IsEqualTo(clear ? "secretKey,secretReminderNote" : "secretKey");
        if (clear) await Assert.That(result.GetProperty("secretReminderNote").ValueKind).IsEqualTo(JsonValueKind.Null);
    }

    [Test]
    public async Task SuppliedOptionalZeroAndMaterialKeepTheirValuesAndCustody()
    {
        using var custody = MaterialScope(out var options);
        var context = RuntimeContext(options);
        object input = Deserialize(name: "UpdateSecretV4Input", json: """
            {"projectId":"11111111-1111-4111-8111-111111111111","environment":"dev",
             "secretReminderNote":"synthetic","secretReminderRepeatDays":0}
            """, context);
        object optional = input.GetType().GetProperty("SecretReminderNote")!.GetValue(input)!;
        var material = (SecretMaterial)optional.GetType()
            .GetProperty("Value", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(optional)!;
        using var encoded = JsonDocument.Parse(JsonSerializer.Serialize(input, context.GetTypeInfo(input.GetType())!));

        await Assert.That(encoded.RootElement.GetProperty("secretReminderRepeatDays").GetDouble()).IsEqualTo(0);
        await Assert.That(encoded.RootElement.GetProperty("secretReminderNote").GetString()).IsEqualTo("synthetic");
        custody.Dispose();
        await Assert.That(() => material.GetUtf8ByteCount()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task EverySelectedOperationBuildsItsOwnEscapedRequest()
    {
        using var schema = JsonDocument.Parse(await File.ReadAllBytesAsync(SelectionPath()));
        var methods = typeof(InfisicalConnection).Assembly
            .GetType("SecretKit.Infisical.Wire.RuntimeWire", throwOnError: true)!
            .GetMethods(BindingFlags.Static | BindingFlags.NonPublic)
            .Where(method => method.ReturnType == typeof(HttpRequestMessage))
            .ToDictionary(method => method.Name, StringComparer.Ordinal);
        var operations = new HashSet<string>(StringComparer.Ordinal);

        foreach (var path in schema.RootElement.GetProperty("paths").EnumerateObject())
            foreach (var verb in path.Value.EnumerateObject())
            {
                var operation = verb.Value;
                string id = operation.GetProperty("operationId").GetString()!;
                string name = operation.GetProperty("x-secretkit-method-name").GetString()!;
                await Assert.That(operations.Add(id)).IsTrue();
                MethodInfo factory = methods[name];
                methods.Remove(name);
                int successStatus = int.Parse(operation.GetProperty("responses").EnumerateObject()
                    .Single(response => response.Name.StartsWith('2')).Name,
                    System.Globalization.CultureInfo.InvariantCulture);
                object? generatedStatus = WireType(name + "Result")
                    .GetProperty("SuccessStatus", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
                await Assert.That(generatedStatus).IsEqualTo(successStatus);

                var parameters = operation.TryGetProperty("parameters", out var values)
                    ? values.EnumerateArray().ToArray() : [];
                string route = path.Name;
                var arguments = new List<object?>();
                foreach (var parameter in parameters.Where(p => p.GetProperty("in").GetString() == "path"))
                {
                    string field = parameter.GetProperty("name").GetString()!;
                    route = route.Replace(oldValue: "{" + field + "}", newValue: EncodedCoordinate + field, StringComparison.Ordinal);
                    arguments.Add(Coordinate + field);
                }
                var query = new List<string>();
                foreach (var parameter in parameters.Where(p => p.GetProperty("in").GetString() == "query"))
                {
                    string field = parameter.GetProperty("name").GetString()!;
                    bool required = parameter.GetProperty("required").GetBoolean();
                    arguments.Add(required ? Coordinate + field : null);
                    if (required) query.Add(field + "=" + EncodedCoordinate + field);
                }
                if (query.Count > 0) route += "?" + string.Join('&', query);
                using var content = operation.TryGetProperty("requestBody", out _) ? new StringContent("{}") : null;
                if (content is not null) arguments.Add(content);

                using var request = (HttpRequestMessage)factory.Invoke(null, arguments.ToArray())!;
                await Assert.That(request.Method.Method).IsEqualTo(verb.Name.ToUpperInvariant());
                await Assert.That(request.RequestUri!.OriginalString).IsEqualTo(route);
                await Assert.That(ReferenceEquals(request.Content, content)).IsTrue();
            }

        await Assert.That(operations.Count).IsEqualTo(163);
        await Assert.That(methods.Count).IsEqualTo(0);
    }

    [Test]
    public async Task UnionDiscriminatorOrderDoesNotAffectMaterialCustody()
    {
        using var custody = MaterialScope(out var options);
        var context = UnionContext(options);

        object union = Deserialize(name: DynamicProvider, json: OpenRouter, context);
        object provider = union.GetType().GetProperty("Variant30", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(union)!;
        object inputs = provider.GetType().GetProperty("Inputs")!.GetValue(provider)!;
        var material = (SecretMaterial)inputs.GetType().GetProperty("ManagementKey")!.GetValue(inputs)!;
        using var encoded = JsonDocument.Parse(JsonSerializer.Serialize(union, context.GetTypeInfo(union.GetType())!));

        await Assert.That(material.Use(chars => chars.SequenceEqual("synthetic"))).IsTrue();
        await Assert.That(encoded.RootElement.GetProperty("type").GetString()).IsEqualTo("openrouter");
        custody.Dispose();
        await Assert.That(() => material.Use(chars => chars.Length)).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments("""{"type":"not-a-provider","inputs":{"managementKey":"synthetic"}}""")]
    [Arguments("""{"type":"openrouter","inputs":{"managementKey":""}}""")]
    [Arguments("""{"type":"openrouter","inputs":{"managementKey":"synthetic","unexpected":true}}""")]
    [Arguments("""{"type":"openrouter","inputs":{"managementKey":"synthetic","managementKey":"duplicate"}}""")]
    public async Task UnionRejectsUnknownTagsAndMalformedMatchingBranches(string json)
    {
        using var custody = MaterialScope(out var options);
        var context = UnionContext(options);

        await Assert.That(() => Deserialize(name: DynamicProvider, json, context)).Throws<JsonException>();
    }

    [Test]
    public async Task UnconstrainedVariantFieldRetainsStructuredValueAndRejectsDuplicateKeys()
    {
        using var custody = MaterialScope(out var options);
        var context = UnionContext(options);
        const string json = """
            {"payload":{"values":[true,null,{"count":7}]}}
            """;

        using var document = JsonDocument.Parse(json);
        var value = Deserialize(name: "WireOpenValue", json, context);
        var structured = (JsonElement)value.GetType().GetProperty("Value", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(value)!;

        await Assert.That(JsonElement.DeepEquals(element1: structured, element2: document.RootElement)).IsTrue();
        await Assert.That(() => Deserialize(name: "WireOpenValue", json: """{"nested":{"x":1,"x":2}}""", context))
            .Throws<JsonException>();
    }

    [Test]
    [Arguments("""{"data":{"x":1}}""", """{"type":"object","additionalProperties":true}""", true)]
    [Arguments("""{"data":1,"data":2}""", """{"type":"object","additionalProperties":true}""", false)]
    [Arguments("""{"data":1}""", """{"type":"object","additionalProperties":false}""", false)]
    [Arguments("\"2026-11-23T00:00:00Z\"", """{"type":"string","format":"date-time"}""", true)]
    [Arguments("\"2026-11-23T00:00:00\"", """{"type":"string","format":"date-time"}""", false)]
    [Arguments("\"opaque-id\"", """{"type":"string"}""", true)]
    [Arguments("\"not-a-uuid\"", """{"type":"string","format":"uuid"}""", false)]
    [Arguments("\"11111111-1111-4111-8111-111111111111\"", """{"type":"string","format":"uuid"}""", true)]
    [Arguments("\"abc_2-\"", """{"type":"string","pattern":"^[a-zA-Z0-9_-]+$"}""", true)]
    [Arguments("\"abc/2\"", """{"type":"string","pattern":"^[a-zA-Z0-9_-]+$"}""", false)]
    [Arguments("\"abc\"", """{"type":"string","pattern":"^[a-z0-9-]{1,60}$"}""", true)]
    [Arguments("\"abc\\n\"", """{"type":"string","pattern":"^[a-z0-9-]{1,60}$"}""", false)]
    public async Task BranchProbeMatchesTheProjectedWireShape(string json, string schema, bool expected)
    {
        await Assert.That(Matches(json, schema)).IsEqualTo(expected);
    }

    private static bool Matches(string json, string schema)
    {
        using var shape = JsonDocument.Parse(schema);
        var matcher = WireType("WireShape").GetMethod("Matches", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<MatchShape>();
        var reader = new Utf8JsonReader(System.Text.Encoding.UTF8.GetBytes(json));
        reader.Read();
        return matcher(reader, shape.RootElement, new JsonSerializerOptions());
    }

    private static Type WireType(string name) => typeof(InfisicalConnection).Assembly
        .GetType("SecretKit.Infisical.Wire." + name, throwOnError: true)!;

    private static IDisposable MaterialScope(out JsonSerializerOptions options)
    {
        var scope = (IDisposable)Activator.CreateInstance(WireType("WireMaterialScope"),
            BindingFlags.Instance | BindingFlags.NonPublic, binder: null, [64, false], culture: null)!;
        var scopeOptions = (JsonSerializerOptions)scope.GetType().GetProperty("Options", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(scope)!;
        options = new JsonSerializerOptions(scopeOptions);
        return scope;
    }

    private static JsonSerializerContext UnionContext(JsonSerializerOptions options) =>
        (JsonSerializerContext)Activator.CreateInstance(WireType("WireUnionContext"), options)!;

    private static JsonSerializerContext RuntimeContext(JsonSerializerOptions options) =>
        (JsonSerializerContext)Activator.CreateInstance(typeof(InfisicalConnection).Assembly
            .GetType("SecretKit.Infisical.Internal.RuntimeWireContext", throwOnError: true)!, options)!;

    private sealed class RejectStringConverter : JsonConverter<string>
    {
        public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
            throw new JsonException("Unexpected managed-string conversion.");
        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }

    private static object Deserialize(string name, string json, JsonSerializerContext context) =>
        JsonSerializer.Deserialize(json, context.GetTypeInfo(WireType(name))!)!;

    private static string SelectionPath()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            string path = Path.Combine(directory.FullName, "eng", "openapi", "infisical-wire-runtime.openapi.json");
            if (File.Exists(path)) return path;
        }
        throw new FileNotFoundException("The checked Runtime OpenAPI selection was not found.");
    }
}
