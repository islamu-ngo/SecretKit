using System.Globalization;
using System.Reflection;
using System.Text.Json;
using SecretKit.Infisical.Management;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    private static readonly string Root = Path.GetFullPath("../../../../../", AppContext.BaseDirectory);
    private const string AdmissionPath = "docs/internal/releases/admission/infisical.json";
    private const string WirePath = "eng/openapi/infisical-wire-management.openapi.json";
    private const string ExecutorId = "i.management.ManagementClient.ExecuteAsync";
    private const string MatrixPath = "docs/internal/providers/infisical-management-descriptors.json";

    [Test]
    public async Task ManagementAdmissionCoversTheCompiledPublicFactoriesAndExecutor()
    {
        AdmissionRow[] admission = Admission();
        var (factories, executor) = PublicOperations();

        await Assert.That(factories.Length).IsEqualTo(234);
        await Assert.That(factories.Select(method => method.DeclaringType).Distinct().Count()).IsEqualTo(27);
        await Assert.That(executor.IsStatic).IsFalse();
        await Assert.That(executor.GetGenericArguments().Length).IsEqualTo(1);
        await Same("public admission members", factories.Append(executor).Select(MemberId),
            admission.Select(row => row.Member));
        await Same("executor factory selectors",
            admission.Where(row => row.Id != ExecutorId).Select(row => "factory." + row.Id),
            admission.Single(row => row.Id == ExecutorId).Variants);

        await Assert.That(admission.Select(row => row.Id).Distinct(StringComparer.Ordinal).Count()).IsEqualTo(235);
        await Assert.That(admission.Count(row => row.Contract == "implemented-subset")).IsEqualTo(149);
        await Assert.That(admission.Count(row => row.Contract == "contract-gap")).IsEqualTo(86);
        await Assert.That(admission.Sum(row => row.Variants.Length)).IsEqualTo(4_003);
        await Assert.That(admission.Sum(row => row.Variants.Length * row.RequiredCases.Length)).IsEqualTo(19_717);
        await Assert.That(string.Join("; ", admission.Where(row => !UniqueLabels(row.Variants) ||
            !UniqueLabels(row.RequiredCases)).Select(row => row.Id))).IsEqualTo("")
            .Because("each admission row must retain distinct, nonempty variant and case selectors");
    }

    private static bool UniqueLabels(string[] labels) => labels.Length > 0 &&
        labels.All(label => !string.IsNullOrWhiteSpace(label)) &&
        labels.Distinct(StringComparer.Ordinal).Count() == labels.Length;

    [Test]
    public async Task CompiledFactoriesReachSelectedWireBuildersWithoutExecutingRequests()
    {
        WireOperation[] selected = WireOperations();
        await Assert.That(selected.Length).IsEqualTo(224);
        await Assert.That(selected.Select(wire => wire.Id).Distinct(StringComparer.Ordinal).Count()).IsEqualTo(224);
        await Assert.That(selected.Select(wire => wire.Builder).Distinct(StringComparer.Ordinal).Count()).IsEqualTo(224);
        var (factories, _) = PublicOperations();
        Dictionary<string, string> links = await CompiledLinks(factories, selected);
        var uses = links.Values.GroupBy(id => id, StringComparer.Ordinal).ToArray();
        await Same("wire selections reached from public factories", selected.Select(wire => wire.Id),
            uses.Select(group => group.Key));
        await Assert.That(uses.Count(group => group.Count() > 1)).IsEqualTo(7);
    }

    private static async Task<Dictionary<string, string>> CompiledLinks(MethodInfo[] factories, WireOperation[] selected)
    {
        var byBuilder = selected.ToDictionary(wire => wire.Builder, StringComparer.Ordinal);
        var links = new Dictionary<string, string>(StringComparer.Ordinal);
        using var compiled = new CompiledWireEvidence(typeof(ManagementClient).Assembly.Location);
        foreach (MethodInfo method in factories)
        {
            WireOperation[] candidates = compiled.Builders(method).Select(builder => byBuilder[builder]).ToArray();
            Require(candidates.Length > 0, $"compiled factory has no selected builder: {MemberId(method)}");
            WireOperation selection = candidates.Length == 1 && ProjectIdentityBinding.For(method) is null
                ? candidates[0] : await ObserveSelection(method, candidates);
            links.Add(MemberId(method), selection.Id);
        }
        return links;
    }

    private static (MethodInfo[] Factories, MethodInfo Executor) PublicOperations()
    {
        MethodInfo[] methods = typeof(ManagementClient).Assembly.GetExportedTypes()
            .SelectMany(type => type.GetMethods(BindingFlags.Public | BindingFlags.Static |
                BindingFlags.Instance | BindingFlags.DeclaredOnly)).ToArray();
        MethodInfo[] factories = methods.Where(method => method.IsStatic && method.ReturnType.IsGenericType &&
            method.ReturnType.GetGenericTypeDefinition() == typeof(ManagementRequest<>)).ToArray();
        var executor = methods.Single(method => method.DeclaringType == typeof(ManagementClient) &&
            method.Name == nameof(ManagementClient.ExecuteAsync));
        return (factories, executor);
    }

    private static string MemberId(MethodInfo method) =>
        $"{method.DeclaringType!.FullName}.{method.Name}({string.Join(",", method.GetParameters().Select(p => TypeName(p.ParameterType)))})";

    private static string TypeName(Type type)
    {
        if (type.IsGenericParameter)
            return (type.DeclaringMethod is null ? "!" : "!!") + type.GenericParameterPosition;
        if (type.IsArray)
            return TypeName(type.GetElementType()!) + "[" + new string(',', type.GetArrayRank() - 1) + "]";
        if (!type.IsGenericType)
            return type.FullName!;
        string name = type.GetGenericTypeDefinition().FullName!.Split('`')[0];
        return $"{name}<{string.Join(",", type.GetGenericArguments().Select(TypeName))}>";
    }

    private static AdmissionRow[] Admission()
    {
        using JsonDocument document = Open(AdmissionPath);
        return document.RootElement.GetProperty("operations").EnumerateArray()
            .Where(row => Text(row, "id").StartsWith("i.management.", StringComparison.Ordinal))
            .Select(row => new AdmissionRow(Text(row, "id"), Text(row, "member"), Text(row, "contract"),
                Texts(row, "variants"), Texts(row, "requiredCases"))).ToArray();
    }

    private static WireOperation[] WireOperations()
    {
        using JsonDocument document = Open(WirePath);
        return (from path in document.RootElement.GetProperty("paths").EnumerateObject()
                from operation in path.Value.EnumerateObject()
                select WireSelection(path.Name, operation)).ToArray();
    }

    private static WireOperation WireSelection(string path, JsonProperty operation)
    {
        JsonElement row = operation.Value;
        JsonProperty success = row.GetProperty("responses").EnumerateObject()
            .Single(response => response.Name is ['2', _, _]);
        string? input = row.TryGetProperty("requestBody", out JsonElement body) ? WireType(body) : null;
        return new(Text(row, "operationId"), operation.Name.ToUpperInvariant(), path,
            Text(row, "x-secretkit-method-name"), int.Parse(success.Name, CultureInfo.InvariantCulture),
            input, WireType(success.Value), Texts(row, "x-secretkit-repeated-query"));
    }

    private static string WireType(JsonElement message) =>
        Text(message.GetProperty("content").GetProperty("application/json").GetProperty("schema"), "$ref")
            .Split('/')[^1];

    private static JsonDocument Open(string path) => JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, path)));

    private static string Text(JsonElement row, string property) =>
        row.GetProperty(property).GetString() ?? throw new InvalidDataException($"Missing {property}.");

    private static string[] Texts(JsonElement row, string property) =>
        row.GetProperty(property).EnumerateArray().Select(value =>
            value.GetString() ?? throw new InvalidDataException($"Null element in {property}.")).ToArray();

    private static async Task Same(string census, IEnumerable<string> expected, IEnumerable<string> actual) =>
        await Assert.That(Differences(expected, actual)).IsEqualTo("").Because(census);

    private static string Differences(IEnumerable<string> expected, IEnumerable<string> actual)
    {
        string[] wanted = expected.ToArray();
        string[] found = actual.ToArray();
        string[] differences = wanted.Except(found, StringComparer.Ordinal).Select(value => "missing " + value)
            .Concat(found.Except(wanted, StringComparer.Ordinal).Select(value => "unexpected " + value))
            .Concat(found.GroupBy(value => value, StringComparer.Ordinal)
                .Where(group => group.Count() > 1).Select(group => "duplicate " + group.Key))
            .Order(StringComparer.Ordinal).ToArray();
        return string.Join("; ", differences);
    }

    private sealed record AdmissionRow(string Id, string Member, string Contract, string[] Variants, string[] RequiredCases);
    private sealed record WireOperation(string Id, string Method, string Path, string Builder,
        int SuccessStatus, string? Input, string Output, string[] RepeatKeys);
}
