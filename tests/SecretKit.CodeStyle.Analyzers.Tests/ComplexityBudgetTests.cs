using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecretKit.CodeStyle.Analyzers.Tests;

public sealed class ComplexityBudgetTests
{
    private const int MethodLimit = 50;
    private const int TypeLimit = 300;

    private static readonly Dictionary<(string Owner, string Type), int> TypeAllowances = new()
    {
        // All ARM capabilities share one administrative identity, client and authority for caller-bound receipts.
        [("SecretKit.AzureKeyVault.Management", "SecretKit.AzureKeyVault.Management.VaultAdministration")] = 1085,
        // Keep the closed wire identifier catalog in one auditable table. Entries have no per-value logic.
        [("SecretKit.Infisical.Management", "SecretKit.Infisical.Management.Internal.Audit.AuditEventTypeNames")] = 699,
        // The coordinator owns publication and retirement of generations, including private per-attempt custody.
        [("SecretKit.Extensions.Configuration", "SecretKit.Extensions.Configuration.SecretGenerationCoordinator<TClient>")] = 427,
        // Both explicit and deferred opening share the session's single disposal and client ownership boundary.
        [("SecretKit.Infisical", "SecretKit.Infisical.InfisicalRuntimeSession")] = 413,
        // The active token, renewal task and shutdown transitions share a lock and one retirement signal.
        [("SecretKit.Infisical", "SecretKit.Infisical.InfisicalPeriodicTokenSession")] = 501
    };

    [Test]
    public async Task ProductionMethodsAndAggregateTypesStayWithinBudget()
    {
        string source = Path.GetFullPath("../../../../../src", AppContext.BaseDirectory);
        var trees = Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(source, path).Replace('\\', '/'))
            .Where(path => !path.Split('/').Any(part => part is "bin" or "obj"))
            .Order(StringComparer.Ordinal)
            .Select(path => Parse(File.ReadAllText(Path.Combine(source, path)), path))
            .ToArray();

        await Assert.That(trees).IsNotEmpty();
        var violations = Violations(trees, TypeAllowances);
        await Assert.That(violations.Count).IsEqualTo(0).Because(string.Join(Environment.NewLine, violations));
    }

    [Test]
    [Arguments(50, 0)]
    [Arguments(51, 1)]
    public async Task MethodSpansIncludeTheSignatureAndClosingBrace(int lines, int expected)
    {
        var tree = Parse("class C {\nvoid M() {\n" + new string('\n', lines - 2) + "}\n}", "Fixture/Method.cs");
        await Assert.That(Violations([tree], []).Count).IsEqualTo(expected);
    }

    [Test]
    [Arguments("C() {", "}")]
    [Arguments("int Property { get {", "return 1; } }")]
    [Arguments("System.Action callback = () => {", "};")]
    public async Task ConstructorsAccessorsAndLambdasHaveTheSameLimit(string start, string end)
    {
        var tree = Parse("class C { " + start + new string('\n', 50) + end + " }", "Fixture/Member.cs");
        await Assert.That(Violations([tree], []).Count).IsEqualTo(1);
    }

    [Test]
    [Arguments(150, 0)]
    [Arguments(151, 1)]
    public async Task PartialsShareABudgetButUnrelatedTypesDoNot(int lines, int expected)
    {
        var first = Parse(Part("Example", 150), "Fixture/First.cs");
        var second = Parse(Part("Example", lines), "Fixture/Second.cs");
        var other = Parse(Part("Other", 300), "Fixture/Other.cs");
        await Assert.That(Violations([first, second, other], []).Count).IsEqualTo(expected);
    }

    [Test]
    [Arguments(300, 1)]
    [Arguments(301, 0)]
    [Arguments(302, 1)]
    public async Task TypeAllowancesRejectStaleEntriesAndGrowth(int lines, int expected)
    {
        var tree = Parse(Part("Example", lines), "Fixture/Example.cs");
        var allowances = new Dictionary<(string, string), int> { [("Fixture", "Example.C")] = 301 };
        await Assert.That(Violations([tree], allowances).Count).IsEqualTo(expected);
    }

    [Test]
    public async Task TypeAllowancesDoNotCoverOtherOwnersOrLongMethods()
    {
        var first = Parse(Part("Example", 301), "Fixture/First.cs");
        var second = Parse(Part("Example", 301), "Other/Second.cs");
        var method = Parse("namespace Example; partial class C { void M() {" + new string('\n', 50) + "} }",
            "Fixture/Method.cs");
        var allowances = new Dictionary<(string, string), int> { [("Fixture", "Example.C")] = 352 };
        var violations = Violations([first, second, method], allowances);
        await Assert.That(violations.Count).IsEqualTo(2);
        await Assert.That(violations.Any(item => item.StartsWith("Other/Second.cs", StringComparison.Ordinal))).IsTrue();
        await Assert.That(violations.Any(item => item.StartsWith("Fixture/Method.cs", StringComparison.Ordinal))).IsTrue();
    }

    private static string Part(string space, int lines) =>
        $"namespace {space};\npartial class C {{\n" + new string('\n', lines - 2) + "}";

    private static SyntaxTree Parse(string source, string path) =>
        CSharpSyntaxTree.ParseText(source, path: path);

    private static List<string> Violations(SyntaxTree[] trees, Dictionary<(string Owner, string Type), int> allowances)
    {
        var violations = new List<string>();
        var unused = allowances.Keys.ToHashSet();
        // One compilation per owner keeps unrelated assemblies independent and linked files counted once.
        foreach (var owner in trees.GroupBy(tree => tree.FilePath.Split('/')[0], StringComparer.Ordinal))
        {
            var compilation = CSharpCompilation.Create(owner.Key, owner);
            foreach (var tree in owner) CheckMethods(tree, violations);

            foreach (var type in Types(compilation.Assembly.GlobalNamespace))
            {
                var declarations = type.DeclaringSyntaxReferences.Select(reference => reference.GetSyntax()).ToArray();
                int lines = declarations.Sum(Lines);
                if (lines <= TypeLimit) continue;
                string name = type.ToDisplayString();
                unused.Remove((owner.Key, name));
                int limit = allowances.GetValueOrDefault((owner.Key, name), TypeLimit);
                if (lines > limit)
                    violations.Add($"{Location(declarations[0])} {name} spans {lines} lines (limit {limit})");
            }
        }

        violations.AddRange(unused.Select(name => $"Remove stale type allowance for {name}"));
        return violations;
    }

    private static void CheckMethods(SyntaxTree tree, List<string> violations)
    {
        foreach (var member in tree.GetRoot().DescendantNodes().Where(IsMethod))
        {
            int lines = Lines(member);
            if (lines > MethodLimit)
                violations.Add($"{Location(member)} method spans {lines} lines (limit {MethodLimit})");
        }
    }

    private static IEnumerable<INamedTypeSymbol> Types(INamespaceOrTypeSymbol container)
    {
        foreach (var member in container.GetMembers().OfType<INamespaceOrTypeSymbol>())
        {
            if (member is INamedTypeSymbol type) yield return type;
            foreach (var nested in Types(member)) yield return nested;
        }
    }

    private static bool IsMethod(SyntaxNode node) => node is
        BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax or AccessorDeclarationSyntax or
        AnonymousFunctionExpressionSyntax or PropertyDeclarationSyntax { ExpressionBody: not null } or
        IndexerDeclarationSyntax { ExpressionBody: not null };

    private static int Lines(SyntaxNode node)
    {
        var span = node.GetLocation().GetLineSpan();
        return span.EndLinePosition.Line - span.StartLinePosition.Line + 1;
    }

    private static string Location(SyntaxNode node) =>
        $"{node.SyntaxTree.FilePath}({node.GetLocation().GetLineSpan().StartLinePosition.Line + 1})";
}
