using System.Xml.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecretKit.Architecture.Tests;

public sealed class SecuritySuppressionTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);

    [Test]
    public async Task OnlyLocallyJustifiedLibrarySuppressionsAreAdmitted()
    {
        string[] approved =
        [
            "CA1000 SecretKit.Infisical.Management.ProjectTemplateCollection<T>.FromValues",
            "CA1000 SecretKit.Infisical.Management.ProjectTemplateCollection<T>.Null",
            "CA1711 SecretKit.AzureKeyVault.Management.NotificationDeliveryAttribute",
            "CA1711 SecretKit.AzureKeyVault.Management.SecretPermission",
            "CA1711 SecretKit.Infisical.Management.IdentityAttribute",
            "CA1711 SecretKit.Infisical.Management.LegacyPrivilegePermission",
            "CA1711 SecretKit.Infisical.Management.LegacySecretPrivilegePermission",
            "CA1711 SecretKit.Infisical.Management.MembershipIdentityAttribute",
            "CA1711 SecretKit.Infisical.Management.OrganizationRolePermission",
            "CA1711 SecretKit.Infisical.Management.ProjectRolePermission",
            "CA1711 SecretKit.Infisical.Management.ProjectTemplateCollection<T>",
            "CA1711 SecretKit.Infisical.Management.ProjectTemplatePermission",
            "CA2219 SecretKit.Infisical.InfisicalRuntimeSession.LoginOnceAsync",
        ];
        SyntaxTree[] trees = AuthoredFiles("*.cs")
            .Select(path => CSharpSyntaxTree.ParseText(File.ReadAllText(path),
                CSharpParseOptions.Default.WithPreprocessorSymbols("RELEASE", "NET10_0", "NET10_0_OR_GREATER"), path))
            .ToArray();
        await Assert.That(string.Join('\n', Suppressions(trees).Order(StringComparer.Ordinal)))
            .IsEqualTo(string.Join('\n', approved.Order(StringComparer.Ordinal)));
    }

    [Test]
    public async Task AliasedSuppressionsStillRequireReasonsAndPragmasCannotBypassReview()
    {
        SyntaxTree tree = CSharpSyntaxTree.ParseText(text: """
            using ExceptionRule = System.Diagnostics.CodeAnalysis.SuppressMessageAttribute;
            #pragma warning disable CA5394
            [ExceptionRule("Security", "CA5394", Justification = "  ")]
            class Fixture { }
            """, path: "fixture.cs");
        await Assert.That(string.Join('\n', Suppressions([tree])))
            .IsEqualTo("Unreviewed pragma in fixture.cs\nMissing justification: CA5394 Fixture");
    }

    [Test]
    public async Task BuildSettingsAllowOnlyReviewedFactoryAndNativeEvidenceExceptions()
    {
        string[] buildFiles = ["Directory.Build.props", "Directory.Build.targets", "eng/SecurityAnalyzers.props"];
        string[] files = [.. buildFiles.Select(name => Path.Combine(Root, name)),
            .. AuthoredFiles("*.csproj"), .. AuthoredFiles("*.props"), .. AuthoredFiles("*.targets")];
        foreach (string file in files)
        {
            string[] exempted = XDocument.Load(file).Descendants()
                .Where(e => e.Name.LocalName is "NoWarn" or "WarningsNotAsErrors" or "MSBuildWarningsAsMessages")
                .Select(e => $"{file}: {e}").ToArray();
            await Assert.That(string.Join('\n', exempted)).IsEqualTo("");
        }

        string[] configs = [Path.Combine(Root, ".editorconfig"), Path.Combine(Root, ".globalconfig"),
            .. AuthoredFiles("*.editorconfig"), .. AuthoredFiles("*.globalconfig")];
        var reviewed = new List<string>
        {
            ".editorconfig [src/SecretKit.Core/**/SecretOutcome.cs] dotnet_diagnostic.ca1000.severity"
        };
        foreach (string scope in new[]
        {
            "tests/SecretKit.{Infisical,AzureKeyVault}.Conformance.Tests/Admission/**/*.cs",
            "tests/fixtures/SecretKit.InfisicalConsumer/{NativeWorkflow,NativeLifetimeTrials}.cs"
        })
            foreach (int rule in Enumerable.Range(start: 1, count: 5))
                reviewed.Add($".editorconfig [{scope}] dotnet_diagnostic.sk000{rule}.severity");
        await Assert.That(string.Join('\n', configs.SelectMany(ConfigSuppressions)))
            .IsEqualTo(string.Join('\n', reviewed));
    }

    private static IEnumerable<string> AuthoredFiles(string pattern)
    {
        string directory = Path.Combine(Root, "src");
        return Directory.EnumerateFiles(path: directory, searchPattern: pattern, SearchOption.AllDirectories)
            .Where(file => !Path.GetRelativePath(relativeTo: directory, path: file).Split(Path.DirectorySeparatorChar)
                .Any(part => part is "bin" or "obj"));
    }

    private static IEnumerable<string> Suppressions(SyntaxTree[] trees)
    {
        var compilation = CSharpCompilation.Create("PolicyProbe", trees,
            [MetadataReference.CreateFromFile(typeof(object).Assembly.Location)]);
        foreach (SyntaxTree tree in trees)
        {
            SyntaxNode root = tree.GetRoot();
            foreach (var directive in root.DescendantTrivia().Select(t => t.GetStructure())
                .OfType<PragmaWarningDirectiveTriviaSyntax>())
                if (directive.DisableOrRestoreKeyword.IsKind(SyntaxKind.DisableKeyword))
                    yield return $"Unreviewed pragma in {tree.FilePath}";

            var model = compilation.GetSemanticModel(tree);
            foreach (var attribute in root.DescendantNodes().OfType<AttributeSyntax>())
            {
                if (model.GetTypeInfo(attribute).Type?.ToDisplayString() is not
                    ("System.Diagnostics.CodeAnalysis.SuppressMessageAttribute" or
                     "System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessageAttribute")) continue;
                yield return SuppressionScope(model, attribute);
            }
        }
    }

    private static string SuppressionScope(SemanticModel model, AttributeSyntax attribute)
    {
        if (attribute.ArgumentList is not { Arguments.Count: >= 2 } list ||
            attribute.Parent?.Parent is not MemberDeclarationSyntax member ||
            model.GetDeclaredSymbol(member) is not { } target ||
            model.GetConstantValue(list.Arguments[1].Expression).Value is not string rule)
            return $"Unreviewed scope in {attribute.SyntaxTree.FilePath}";
        string name = target is IMethodSymbol ? $"{target.ContainingType}.{target.Name}" : target.ToDisplayString();
        string scope = $"{rule.Split(':')[0]} {name}";
        var reason = list.Arguments.FirstOrDefault(arg => arg.NameEquals?.Name.Identifier.ValueText == "Justification");
        return reason == null || string.IsNullOrWhiteSpace(model.GetConstantValue(reason.Expression).Value as string)
            ? $"Missing justification: {scope}" : scope;
    }

    private static IEnumerable<string> ConfigSuppressions(string path)
    {
        string section = "";
        string previous = "";
        foreach (string line in File.ReadLines(path).Select(line => line.Trim()))
        {
            if (line.StartsWith('[')) section = line;
            string[] parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length == 2 && parts[0].EndsWith(".severity", StringComparison.OrdinalIgnoreCase) &&
                parts[1].ToLowerInvariant() is "silent" or "none" or "suggestion")
            {
                if (!previous.StartsWith('#') || string.IsNullOrWhiteSpace(previous[1..]))
                    yield return $"Missing justification in {path}";
                yield return $"{Path.GetRelativePath(relativeTo: Root, path)} {section} {parts[0].ToLowerInvariant()}";
            }
            previous = line;
        }
    }
}
