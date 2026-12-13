using System.Reflection.Metadata;
using System.Text.Json;
using System.Xml.Linq;

namespace SecretKit.Architecture.Tests;

[NotInParallel]
public sealed class ProjectInventoryTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
    private const string Analyzer = "SecretKit.CodeStyle.Analyzers";

    [Test]
    public async Task EvaluatedRolesAndDependenciesMatchReviewedGraph()
    {
        var projects = File.ReadLines(Path.Combine(Root, "eng/projects.tsv"))
            .Select(line => line.Split('\t')).ToDictionary(row => Path.GetFileNameWithoutExtension(row[2]), StringComparer.Ordinal);
        await Assert.That(projects.Count).IsEqualTo(51);
        await Assert.That(projects.Values.Count(p => p[0].Contains('M'))).IsEqualTo(41);
        await Assert.That(projects.Values.Count(p => p[0].Contains('C'))).IsEqualTo(10);
        await Assert.That(projects.Values.Count(p => p[0] == "MC")).IsEqualTo(8);
        await Assert.That(projects.Values.Count(p => p[0] == "-")).IsEqualTo(8);
        await Assert.That(projects.Values.Count(p => p[1] == "test")).IsEqualTo(17);
        await Assert.That(projects.Values.Count(p => p[1] == "package")).IsEqualTo(9);

        foreach (var (name, row) in projects)
        {
            using var result = await ProjectEvaluation.Items(project: row[2], item: "ProjectReference,PackageReference",
                properties: "IsPackable,IsTestProject,TargetFramework,AssemblyName");
            var properties = result.RootElement.GetProperty("Properties");
            bool Enabled(string key) => string.Equals(properties.GetProperty(key).GetString(), "true", StringComparison.OrdinalIgnoreCase);
            await Assert.That(Enabled("IsPackable")).IsEqualTo(row[1] == "package").Because(name);
            await Assert.That(Enabled("IsTestProject")).IsEqualTo(row[1] == "test").Because(name);
            string framework = name is Analyzer or "SecretKit.CodeStyle.CodeFixes" ? "netstandard2.0" : "net10.0";
            await Assert.That(properties.GetProperty("TargetFramework").GetString()).IsEqualTo(framework).Because(name);
            string assembly = name == "SecretKit.Infisical.Management.Aot.Tests" ? "SecretKit.Infisical.Management.Tests" : name;
            await Assert.That(properties.GetProperty("AssemblyName").GetString()).IsEqualTo(assembly);
            var items = result.RootElement.GetProperty("Items");
            var references = items.GetProperty("ProjectReference").EnumerateArray().ToArray();
            string[] expected = row[3] == "-" ? [] : row[3].Split(',');
            await Assert.That(Matches(references, expected.Select(key => projects[key][2]))).IsTrue().Because(name);
            await CheckReferenceKinds(name, references, items.GetProperty("PackageReference"), row[0] == "-");
            // Management consumes Core types through the Infisical runtime.
            if (row[1] == "package") await CheckEmittedReferences(name,
                name == "SecretKit.Infisical.Management" ? [.. expected, "SecretKit.Core"] : expected);
        }
    }

    [Test]
    [Arguments("SecretKit.Core", "SecretKit.Infisical")]
    [Arguments("SecretKit.AzureKeyVault.Management", "SecretKit.AzureKeyVault")]
    [Arguments("SecretKit.Extensions.Hosting.Infisical", Analyzer)]
    [Arguments(Analyzer, "Microsoft.CodeAnalysis.CSharp.Workspaces")]
    public async Task EvaluatedDriftIsRejected(string name, string dependency)
    {
        var rows = File.ReadLines(Path.Combine(Root, "eng/projects.tsv"))
            .Select(line => line.Split('\t')).ToDictionary(row => Path.GetFileNameWithoutExtension(row[2]), StringComparer.Ordinal);
        var directory = Directory.CreateTempSubdirectory("dependency-drift-");
        try
        {
            string overlay = Path.Combine(directory.FullName, "drift.targets");
            var change = name == Analyzer
                ? new XElement("PackageReference", new XAttribute("Include", dependency))
                : new XElement("ProjectReference", new XAttribute(dependency == Analyzer ? "Remove" : "Include",
                    Path.Combine(Root, rows[dependency][2])));
            new XDocument(new XElement("Project", new XElement("ItemGroup", change))).Save(overlay);
            using var result = await ProjectEvaluation.Items(project: rows[name][2],
                item: "ProjectReference,PackageReference", overlay);
            var items = result.RootElement.GetProperty("Items");
            if (name == Analyzer)
                await Assert.That(HasWorkspaceDependency(items.GetProperty("PackageReference"))).IsTrue();
            else
                await Assert.That(Matches(items.GetProperty("ProjectReference").EnumerateArray(),
                    rows[name][3].Split(',').Select(key => rows[key][2]))).IsFalse();
        }
        finally { directory.Delete(recursive: true); }
    }

    private static bool Matches(IEnumerable<JsonElement> references, IEnumerable<string> expected) =>
        references.Select(r => Path.GetRelativePath(Root, r.GetProperty("FullPath").GetString()!)
            .Replace(oldChar: '\\', newChar: '/')).Order(StringComparer.Ordinal)
            .SequenceEqual(expected.Order(StringComparer.Ordinal));

    private static bool HasWorkspaceDependency(JsonElement packages) =>
        packages.EnumerateArray().Any(item => item.GetProperty("Identity").GetString()!
            .Contains("Workspaces", StringComparison.OrdinalIgnoreCase));

    private static async Task CheckReferenceKinds(string name, JsonElement[] references, JsonElement packages, bool standalone)
    {
        foreach (var item in references)
        {
            string target = item.GetProperty("Filename").GetString()!;
            bool analyzer = target == Analyzer && name != "SecretKit.CodeStyle.Analyzers.Tests";
            bool buildOnly = analyzer || target is "DemoDiagnosticsHook" or "SecretKit.ConsumerBaseline";
            await Assert.That(item.TryGetProperty("ReferenceOutputAssembly", out var output) && output.GetString() == "false")
                .IsEqualTo(buildOnly).Because(name);
            if (!analyzer) continue;
            await Assert.That(item.GetProperty("OutputItemType").GetString()).IsEqualTo("Analyzer");
            await Assert.That(item.GetProperty("PrivateAssets").GetString()).IsEqualTo("all");
        }
        if (name == Analyzer) await Assert.That(HasWorkspaceDependency(packages)).IsFalse();
        foreach (var package in packages.EnumerateArray())
        {
            string id = package.GetProperty("Identity").GetString()!;
            if (!standalone) await Assert.That(id.StartsWith("SecretKit.", StringComparison.OrdinalIgnoreCase)).IsFalse();
        }
    }

    private static async Task CheckEmittedReferences(string name, string[] allowed)
    {
        using var assembly = CompiledAssembly.Open(name);
        var metadata = assembly.GetMetadataReader();
        var forbidden = metadata.AssemblyReferences.Select(h => metadata.GetString(metadata.GetAssemblyReference(h).Name))
            .Where(reference => reference.StartsWith("SecretKit.", StringComparison.OrdinalIgnoreCase) &&
                (reference == Analyzer || !allowed.Contains(reference, StringComparer.Ordinal)));
        await Assert.That(string.Join(',', forbidden)).IsEqualTo("").Because(name);
    }
}
