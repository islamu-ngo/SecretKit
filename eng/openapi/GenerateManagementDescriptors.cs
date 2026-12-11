#!/usr/bin/env dotnet
#:property PublishAot=false
#:include ManagementDescriptorTemplate.cs
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

const string baseline = "648cefb57b258a15cc359e8ad28de0ae823b4d02e54d28d7d683a31405b4bfef";
const string ns = "SecretKit.Infisical.Management";
if (args.Length != 4)
    throw new ArgumentException("Supply the approved descriptor matrix, owned wire selection, reviewed grant fixture, and output path.");

byte[] bytes = File.ReadAllBytes(args[0]);
JsonDocumentOptions json = new() { AllowDuplicateProperties = false };
using var matrix = JsonDocument.Parse(bytes, json);
using var wire = JsonDocument.Parse(File.ReadAllBytes(args[1]), json);
JsonElement root = matrix.RootElement;
if (root.GetProperty("schemaVersion").GetInt32() != 1)
    throw new InvalidDataException("Unsupported management descriptor schema.");
var grants = ReadGrants(args[2]);
JsonElement schemas = wire.RootElement.GetProperty("components").GetProperty("schemas");

var selected = new Dictionary<string, (string Method, string Path, JsonElement Operation)>(StringComparer.Ordinal);
var wireNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
foreach (var path in wire.RootElement.GetProperty("paths").EnumerateObject())
    foreach (var method in path.Value.EnumerateObject())
    {
        string id = Text(method.Value, "operationId");
        string name = Identifier(Text(method.Value, "x-secretkit-method-name"));
        if (!wireNames.Add(name) || !selected.TryAdd(id, (method.Name.ToUpperInvariant(), path.Name, method.Value)))
            throw new InvalidDataException("Ambiguous wire operation name.");
    }

var owners = new SortedDictionary<string, SortedDictionary<string, string>>(StringComparer.Ordinal);
var ownerNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
var edges = new HashSet<(string Id, string Key, string Selector)>();
int executors = 0;
foreach (var member in root.GetProperty("members").EnumerateArray())
{
    var branches = member.GetProperty("branches");
    switch (Text(member, "kind"))
    {
        case "executor" when branches.GetArrayLength() == 0:
            executors++;
            continue;
        case "factory" when branches.GetArrayLength() == 1 && member.GetProperty("genericArity").GetInt32() == 0:
            break;
        default:
            throw new InvalidDataException("Unsupported management member selection.");
    }

    string key = Text(member, "key");
    var names = Regex.Match(key, @"\ASecretKit\.Infisical\.Management\.(\w+)\.(\w+)\(");
    if (!names.Success)
        throw new InvalidDataException("Invalid factory member key.");
    string owner = Identifier(names.Groups[1].Value);
    string name = Identifier(names.Groups[2].Value);
    if (!owners.TryGetValue(owner, out var factory))
    {
        if (!ownerNames.Add(owner) || owner.Equals("ManagementDescriptors", StringComparison.OrdinalIgnoreCase) ||
            owner.Equals("BaselineSha256", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Case-insensitive descriptor name collision.");
        owners.Add(owner, factory = new(StringComparer.OrdinalIgnoreCase));
    }
    if (owner.Equals(name, StringComparison.OrdinalIgnoreCase) || factory.ContainsKey(name))
        throw new InvalidDataException("Case-insensitive descriptor name collision.");

    JsonElement branch = branches[0];
    string id = Text(branch, "wireId");
    string path = Text(branch, "path");
    string method = Text(branch, "method");
    if (!selected.TryGetValue(id, out var operation))
        throw new InvalidDataException("Unknown selected operation.");
    if (path != operation.Path || method != operation.Method ||
        Text(branch, "wireMethod") != Text(operation.Operation, "x-secretkit-method-name"))
        throw new InvalidDataException("Factory and owned wire selection disagree.");
    if (Text(branch, "selector") != "default" || !edges.Add((id, key, "default")))
        throw new InvalidDataException("Ambiguous management factory branch.");
    string verb = method switch
    {
        "DELETE" => "Delete", "GET" => "Get", "PATCH" => "Patch", "POST" => "Post", "PUT" => "Put",
        _ => throw new InvalidDataException("Unsupported management method.")
    };
    if (!Regex.IsMatch(path, @"\A/api(?:/(?:[A-Za-z0-9_-]+|\{[A-Za-z0-9_]+\}))+\z"))
        throw new InvalidDataException("Invalid wire path template.");

    if (!grants.Remove(key, out string? grant))
        throw new InvalidDataException($"Missing reviewed grant for {key}.");
    bool mutation = (Text(branch, "intent"), Text(branch, "receipt")) switch
    {
        ("read", "forbidden") => false,
        ("mutation", "fresh-exact-request") => true,
        _ => throw new InvalidDataException("Intent and receipt policy disagree.")
    };
    string[] repeat = Strings(branch.GetProperty("repeatedQueryKeys"));
    string[] expected = Strings(operation.Operation.GetProperty("x-secretkit-repeated-query"));
    if (!repeat.Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal), StringComparer.Ordinal) ||
        repeat.Distinct(StringComparer.Ordinal).Count() != repeat.Length)
        throw new InvalidDataException("Repeat-query allowance differs from the owned wire selection.");

    JsonElement response = branch.GetProperty("response");
    int status = response.GetProperty("status").GetInt32();
    var success = operation.Operation.GetProperty("responses").EnumerateObject().Where(p => p.Name.StartsWith('2')).Single();
    if (success.Name != status.ToString(System.Globalization.CultureInfo.InvariantCulture))
        throw new InvalidDataException("Success status differs from the owned wire selection.");
    string policy = (Text(response, "readPolicy"), mutation, status) switch
    {
        ("bounded-json", false, 200) => "BoundedJson",
        ("acknowledgement", true, 200) => "Acknowledgement",
        ("no-content", true, 204) => "NoContent",
        _ => throw new InvalidDataException("Unsupported management response policy.")
    };
    CheckSuccessRoot(response, success.Value, schemas, status, id);
    string evidence = Text(response, "readerType").Split('.').Last();
    Identifier(evidence);
    var evidenceModel = operation.Operation.GetProperty("x-secretkit-models").EnumerateArray()
        .SingleOrDefault(model => Text(model, "Name") == evidence);
    if (evidenceModel.ValueKind == JsonValueKind.Undefined)
        throw new InvalidDataException("Unknown management wire evidence type.");
    string type = Text(member, "returnType");
    string outer = ns + ".ManagementRequest<";
    if (!type.StartsWith(outer, StringComparison.Ordinal) || !type.EndsWith('>'))
        throw new InvalidDataException("Unsupported management projection type.");
    string projection = type[outer.Length..^1];
    if (!Regex.IsMatch(projection, @"\A[A-Za-z][A-Za-z0-9.<>, ]*\z"))
        throw new InvalidDataException("Invalid management projection type.");

    ValidateConfiguredReader(response.GetProperty("configuredReader"), evidenceModel, owner, policy);
    factory.Add(name,
        $"        internal static ManagementDescriptor<{projection}, {evidence}> {name} {{ get; }} =\n" +
        $"            new({Literal(id)}, {Literal(grant)}, HttpMethod.{verb}, {Literal(path)}, {status}, " +
        $"ManagementDescriptorReadPolicy.{policy}, [{string.Join(", ", repeat.Select(Literal))}]);\n");
}

foreach (var route in root.GetProperty("wire").EnumerateArray())
{
    string id = Text(route, "wireId");
    if (!selected.Remove(id, out var owner) || Text(route, "method") != owner.Method || Text(route, "path") != owner.Path)
        throw new InvalidDataException("Reverse route differs from owned wire selection.");
    foreach (var use in route.GetProperty("uses").EnumerateArray())
        if (!edges.Remove((id, Text(use, "key"), Text(use, "selector"))))
            throw new InvalidDataException("Unknown or duplicate reverse descriptor edge.");
}
if (selected.Count != 0 || edges.Count != 0 || executors != 1)
    throw new InvalidDataException("Incomplete management descriptor coverage.");
if (grants.Count != 0)
    throw new InvalidDataException("Unknown factory key in the reviewed grant fixture.");
string actualDigest = Convert.ToHexStringLower(SHA256.HashData(bytes));
if (actualDigest != baseline)
    throw new InvalidDataException("Management descriptor baseline digest is not approved.");

var output = new StringBuilder("""
    // <auto-generated />
    #nullable enable
    using System.Net.Http;
    using SecretKit.Infisical.Wire;

    namespace SecretKit.Infisical.Management;

    internal static class ManagementDescriptors
    {

    """);
output.Append($"    internal const string BaselineSha256 = {Literal(actualDigest)};\n");
foreach (var (owner, factories) in owners)
{
    output.Append($"\n    internal static class {owner}\n    {{\n");
    foreach (var declaration in factories.Values)
        output.Append(declaration);
    output.Append("    }\n");
}
output.Append("}\n").Append(ManagementDescriptorTemplate.Source);
string destination = Path.GetFullPath(args[3]);
string temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
try
{
    File.WriteAllText(temporary, output.ToString().ReplaceLineEndings("\n"), new UTF8Encoding(false));
    File.Move(temporary, destination, overwrite: true);
}
finally
{
    File.Delete(temporary);
}

static string Text(JsonElement node, string key) =>
    node.GetProperty(key).GetString() ?? throw new InvalidDataException("Missing descriptor string.");

static string Identifier(string value) =>
    Regex.IsMatch(value, @"\A[A-Z][A-Za-z0-9_]*\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) ? value :
        throw new InvalidDataException("Invalid descriptor identifier.");

static string[] Strings(JsonElement value) =>
    value.EnumerateArray().Select(v => v.GetString() ?? throw new InvalidDataException("Missing descriptor array value.")).ToArray();

static string Literal(string value) => JsonSerializer.Serialize(value);

static Dictionary<string, string> ReadGrants(string path)
{
    using var rows = File.ReadLines(path).GetEnumerator();
    if (!rows.MoveNext() || rows.Current != "factoryKey\tgrantOperationId\tprovenance")
        throw new InvalidDataException("Invalid grant fixture header.");
    var grants = new Dictionary<string, string>(StringComparer.Ordinal);
    while (rows.MoveNext())
    {
        string[] fields = rows.Current.Split('\t');
        if (fields is not [string key, string grant, "compiled-request" or "reviewed-literal"] ||
            !Regex.IsMatch(grant, @"\Ainfisical\.[A-Za-z0-9.]+\z") || !grants.TryAdd(key, grant))
            throw new InvalidDataException("Invalid or duplicate grant fixture row.");
    }
    return grants;
}

static void CheckSuccessRoot(JsonElement response, JsonElement success, JsonElement schemas, int status, string id)
{
    string? root = response.GetProperty("wireType").GetString();
    bool hasContent = success.TryGetProperty("content", out var content);
    if (root is null)
    {
        if (status != 204 || hasContent)
            throw new InvalidDataException($"Expected a bodyless success response for {id}.");
        return;
    }
    if (!hasContent || content.ValueKind != JsonValueKind.Object || !content.TryGetProperty("application/json", out var json) ||
        json.ValueKind != JsonValueKind.Object || !json.TryGetProperty("schema", out var reference) ||
        reference.ValueKind != JsonValueKind.Object || reference.EnumerateObject().Count() != 1 ||
        !reference.TryGetProperty("$ref", out var value) || value.ValueKind != JsonValueKind.String ||
        value.GetString() != "#/components/schemas/" + root || !schemas.TryGetProperty(root, out var schema))
        throw new InvalidDataException($"Success schema root differs from the descriptor matrix for {id}.");

    // DeriveWire records a synthetic empty-string marker for these 204s so
    // the wire evidence can carry SuccessStatus. It is not a response body.
    if (status == 204 && (content.EnumerateObject().Count() != 1 || json.EnumerateObject().Count() != 1 ||
        !JsonElement.DeepEquals(schema, EmptySuccessMarker())))
        throw new InvalidDataException($"204 success declares content beyond its empty marker for {id}.");
}

static JsonElement EmptySuccessMarker()
{
    using var marker = JsonDocument.Parse("""{"type":"string","minLength":0,"maxLength":0}""");
    return marker.RootElement.Clone();
}

static void ValidateConfiguredReader(JsonElement reader, JsonElement model, string owner, string policy)
{
    bool sqlSubset = model.TryGetProperty("SqlSubset", out var subset) && subset.GetBoolean();
    if (reader.ValueKind == JsonValueKind.Null)
    {
        if (sqlSubset)
            throw new InvalidDataException("SQL subset requires a dialect-bound converter.");
        return;
    }

    string evidence = Text(model, "Name");
    if (Text(reader, "type") != evidence + ".Reader")
        throw new InvalidDataException("Configured converter does not belong to the selected evidence.");
    bool approved = Strings(reader.GetProperty("arguments")) switch
    {
        ["offset", "limit"] => policy == "BoundedJson" && !sqlSubset,
        ["0", "100"] => policy == "Acknowledgement" && evidence == "UpdateProjectMembershipEvidence",
        ["CredentialType"] => policy == "BoundedJson" && sqlSubset && owner is
            "MsSqlSecretRotationOperations" or "MySqlSecretRotationOperations" or "PostgresSecretRotationOperations",
        _ => false
    };
    if (!approved)
        throw new InvalidDataException("Unapproved configured converter arguments.");
}
