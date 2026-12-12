using System.Collections.Immutable;
using System.Linq.Expressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CodeActions;
using Microsoft.CodeAnalysis.CodeFixes;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;

namespace SecretKit.CodeStyle.Analyzers.Tests;

public sealed class ReadabilityTests
{
    private static readonly MetadataReference[] References = new[]
    {
        typeof(object).Assembly, typeof(Expression).Assembly, System.Reflection.Assembly.Load("System.Runtime")
    }.Select(assembly => MetadataReference.CreateFromFile(assembly.Location)).ToArray();

    private static readonly CSharpCompilationOptions Options = new(OutputKind.DynamicallyLinkedLibrary);
    private static readonly ImmutableArray<DiagnosticAnalyzer> Analyzers = [new ReadabilityAnalyzer()];

    public static IEnumerable<(string Statement, string Expected)> Calls() =>
    [
        ("var x = new Fixture(1, true);", "SK0001"),
        ("Fixture x = new(1, false);", "SK0001"),
        ("Open(1, false);", "SK0001"),
        ("Open(1, true, null, default);", "SK0001 SK0002 SK0002"),
        ("Open(1, enabled: true, null, default(string));", "SK0002 SK0002"),
        ("Select(tenant, actor);", "SK0003 SK0003"),
        ("Select(actorId, tenant);", "SK0003"),
        ("Select(actorId: actorId, tenantId: tenantId);", "SK0004 SK0004"),
        ("Select(tenantId, actorId);", "SK0006"),
        ("Select((tenantId), ((actorId)));", "SK0006"),
        ("Select(tenantId!, actorId!);", "SK0006"),
        ("Select((this.TenantId!), (this.ActorId)!);", "SK0006"),
        ("Select((actorId!), (tenantId!));", ""),
        ("Select(actorId: (tenant), tenantId: (actor!));", ""),
        ("AuthorizeAsync(tenantId, actorId);", "SK0006"),
        ("AuthorizeAsync(tenantId, actorId, 1, 2);", "SK0006"),
        ("AuthorizeAsync(actorId, tenantId, 1, 2);", ""),
        ("Select(this.TenantId, this.ActorId);", "SK0006"),
        ("Select(actorId: tenantId, tenantId: actorId);", "SK0006"),
        ("Select(tenantId: tenantId, actorId: actorId);", ""),
        ("Choose(value: actorId);", ""),
        ("Choose(value: value);", ""),
        ("receiver?.ChooseInstance(value: value);", ""),
        ("receiver?.SelectInstance(actorId: actorId, tenantId);", "SK0004"),
        ("Combine(actorId: actorId, tenantId: tenantId);", ""),
        ("Scramble(tenantId: tenantId, actorId: actorId, value: value);", ""),
        ("Select(actorId, tenantId);", ""),
        ("Open(1, enabled: true);", ""),
        ("Open(1, enabled: true, null);", ""),
        ("Single(false);", ""),
        ("actor.SingleExtension(false);", ""),
        ("actor.MultiExtension(1, false);", "SK0001"),
        ("actor.MultiExtension(1, enabled: enabled);", "SK0004"),
        ("Collect(true, 1, 2, 3);", ""),
        ("Collect(true, new[] { 1, 2 });", "SK0001"),
        ("Expression<Func<bool>> e = () => Single(Open(1, true, null, null));", ""),
        ("Expression<Func<bool>> e = () => Select(tenantId, actorId);", "SK0006"),
        .. FrameworkCalls()
    ];

    private static IEnumerable<(string Statement, string Expected)> FrameworkCalls() =>
    [
        ("System.Threading.Tasks.Task.CompletedTask.ConfigureAwait(false);", ""),
        ("string.Equals(path1, path2, StringComparison.Ordinal);", ""),
        ("string.Compare(path1, path2, StringComparison.Ordinal);", "SK0003 SK0003"),
        ("StringComparer.Ordinal.Equals(a, b);", ""),
        ("object.ReferenceEquals(a, b);", ""),
        ("string.Concat(a, b);", ""),
        ("System.IO.Path.Combine(a, b);", ""),
        ("System.IO.Path.Join(a, b);", ""),
        ("System.IO.Path.Combine(path2, path1);", "SK0006"),
        ("var x = new ArgumentException(a, nameof(b));", ""),
        ("var x = new ArgumentException(a, b);", "SK0003 SK0003"),
        ("var x = new ArgumentException(nameof(a), b);", "SK0003 SK0003"),
        ("Path.Combine(a, b);", "SK0003 SK0003"),
        ("Strings.Concat(a, b);", "SK0003 SK0003"),
        ("Strings.Equals(a, b);", "SK0003 SK0003"),
        ("var x = new Local.ArgumentException(a, nameof(b));", "SK0003 SK0003")
    ];

    private static readonly Lazy<Task<Dictionary<string, string>>> Results = new(AnalyzeCalls);

    [Test]
    [MethodDataSource(nameof(Calls))]
    public async Task CallsUseBoundParameters(string statement, string expected) =>
        await Assert.That((await Results.Value)[statement]).IsEqualTo(expected);

    // One compilation keeps the overload set shared while each case has its own diagnostic locations.
    private static async Task<Dictionary<string, string>> AnalyzeCalls()
    {
        const string prefix = """
            using System;
            static class Path { public static string Combine(string path1, string path2) => ""; }
            static class Strings
            {
                public static string Concat(string str0, string str1) => "";
                public static bool Equals(string a1, string b1) => true;
            }
            namespace Local { class ArgumentException(string message, string paramName); }
            static class Extensions
            {
                public static bool SingleExtension(this Guid input, bool enabled) => true;
                public static bool MultiExtension(this Guid input, int index, bool enabled) => true;
            }
            partial class Fixture(int mode, bool enabled)
            {
                Guid ActorId, TenantId;
                Guid value;
                Fixture? receiver;
                void ChooseInstance(Guid value, int mode = 1) {}
                void ChooseInstance(Guid name) {}
                void SelectInstance(Guid actorId, Guid tenantId) {}
                static void Choose(Guid value, int mode = 1) {}
                static void Choose(Guid name) {}
                static void Combine(Guid actorId, Guid tenantId, int mode = 1) {}
                static void Combine(Guid a, Guid b) {}
                static void Scramble(Guid actorId, Guid tenantId, Guid value) {}
                static bool Select(Guid actorId, Guid tenantId) => true;
                static void AuthorizeAsync(Guid actorId, Guid tenantId, params int[] roles) {}
                static bool Open(int mode, bool enabled, string? user = null, string? role = null) => true;
                static bool Single(bool value) => true;
                static void Collect(bool on, params int[] items) {}
            }
            """;
        var fixture = CSharpSyntaxTree.ParseText(prefix, path: "Fixture.cs");
        var cases = Calls().Select((test, index) => (test.Statement, Tree: CallTree(test.Statement, index))).ToArray();
        var compilation = CSharpCompilation.Create("Calls", [fixture, .. cases.Select(test => test.Tree)], References, Options);
        await Assert.That(compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error)).IsEmpty();
        var actual = (await Diagnostics(compilation)).ToLookup(d => d.Location.SourceTree, d => d.Id);
        await Assert.That(actual[fixture]).IsEmpty();
        await Assert.That(actual[null]).IsEmpty();
        return cases.ToDictionary(test => test.Statement, test => string.Join(" ", actual[test.Tree]));
    }

    private static SyntaxTree CallTree(string statement, int index) => CSharpSyntaxTree.ParseText($$"""
        using System;
        using System.Linq.Expressions;
        partial class Fixture
        {
            void Run{{index}}(Guid actorId, Guid tenantId, Guid actor, Guid tenant, bool enabled,
                string a, string b, string path1, string path2) { {{statement}} }
        }
        """, path: $"Case{index}.cs");

    [Test]
    [Arguments("this(tenantId, actorId, true)", "SK0006")]
    [Arguments("base(tenantId, actorId)", "SK0006")]
    [Arguments("base((tenantId!), (actorId!))", "SK0006")]
    [Arguments("this(actorId, tenantId, true)", "")]
    [Arguments("base(tenantId: tenantId, actorId: actorId)", "")]
    [Arguments("base(actorId!, (tenantId))", "")]
    public async Task ConstructorInitializersOnlyReportSwaps(string initializer, string expected) =>
        await Check($$"""
            class Parent(string actorId, string tenantId);
            class Child : Parent
            {
                Child(string actorId, string tenantId, bool enabled) : base(actorId, tenantId) {}
                Child(string actorId, string tenantId) : {{initializer}} {}
            }
            """, expected);

    [Test]
    [Arguments("int A, int B, int C, int D, int E", "SK0005")]
    [Arguments("bool Active, bool Enabled, bool? Visible", "SK0005")]
    [Arguments("string? Name, int? Limit, bool? Check", "SK0005")]
    [Arguments("string Name = \"\", int Limit = 0, bool Check = false", "SK0005")]
    [Arguments("string? A, int? B, int C, bool? D", "")]
    [Arguments("object? A, object? B, object? C", "")]
    public async Task OnlyBloatedPositionalRecordsAreFlagged(string parameters, string expected) =>
        await Check($"record struct Input({parameters});", expected);

    [Test]
    public async Task GeneratedCodeIsExcluded() =>
        await Check("record Input(bool A, bool B, bool C);", "", "Wire.g.cs");

    [Test]
    public async Task UnboundCallsAreNotGuessed()
    {
        var compilation = CSharpCompilation.Create("Missing", [CSharpSyntaxTree.ParseText(
            "class C { void M() => Missing(1, true, null, null); }")], References, Options);
        await Assert.That(await Diagnostics(compilation)).IsEmpty();
    }

    [Test]
    public async Task OnlyNamingRulesCanBeFixed()
    {
        await Assert.That(string.Join(" ", new ArgumentNameFix().FixableDiagnosticIds.Order()))
            .IsEqualTo("SK0001 SK0002 SK0003 SK0004");
    }

    [Test]
    [Arguments("Open(1, /*keep*/ true)", "SK0001", "Open(1, /*keep*/ enabled: true)")]
    [Arguments("Open(1, enabled: true, null, default)", "SK0002", "Open(1, enabled: true, user: null, default)")]
    [Arguments("Pair(a, b)", "SK0003", "Pair(left: a, b)")]
    [Arguments("receiver?.With(a, b)", "SK0003", "receiver?.With(left: a, b)")]
    [Arguments("receiver?.Child.With(a, b)", "SK0003", "receiver?.Child.With(left: a, b)")]
    [Arguments("receiver?.With(left: left, right)", "SK0004", "receiver?.With(left, right)")]
    [Arguments("Pair(left: left, right)", "SK0004", "Pair(left, right)")]
    [Arguments("Pair(left: /*keep*/ left, right)", "SK0004", "Pair(/*keep*/ left, right)")]
    [Arguments("Pair(left: //keep\n left, right)", "SK0004", "Pair(//keep\n left, right)")]
    [Arguments("Pair(left: left, right: right)", "SK0004", "Pair(left, right: right)")]
    [Arguments("new Fixture(1, true)", "SK0001", "new Fixture(1, enabled: true)")]
    [Arguments("new(1, false)", "SK0001", "new(1, enabled: false)")]
    [Arguments("Open(1, enabled: true, user: null, null)", "SK0002", "Open(1, enabled: true, user: null, @class: null)")]
    [Arguments("Pair(right, left)", "SK0006", null)]
    [Arguments("Pair((right!), (left!))", "SK0006", null)]
    [Arguments("AuthorizeAsync(tenantId, actorId)", "SK0006", null)]
    public async Task FixesPreserveBindingAndNeverRepairSuspectedSwaps(string call, string id, string? replacement)
    {
        const string fixture = """
            class Fixture(int mode, bool enabled)
            {
                System.Guid actorId, tenantId;
                Fixture? receiver;
                Fixture Child => this;
                Fixture With(string left, string right) => this;
                static Fixture AuthorizeAsync(System.Guid actorId, System.Guid tenantId) => null!;
                static Fixture Pair(string left, string right) => null!;
                static Fixture Open(int mode, bool enabled, string? user = null, string? @class = null) => null!;
                Fixture Run(string a, string b, string left, string right, string value) =>
            """;
        Document document = FixProject.Value.AddDocument("Fix.cs", SourceText.From(fixture + call + ";}"));
        Compilation compilation = (await document.Project.GetCompilationAsync())!;
        Diagnostic diagnostic = (await Diagnostics(compilation)).First(d => d.Id == id);
        if (id == "SK0006") await Assert.That(diagnostic.AdditionalLocations.Count).IsEqualTo(1);
        var actions = new List<CodeAction>();
        await new ArgumentNameFix().RegisterCodeFixesAsync(new CodeFixContext(document, diagnostic,
            (action, _) => actions.Add(action), CancellationToken.None));
        if (replacement is null)
        {
            await Assert.That(actions).IsEmpty();
            return;
        }

        var edit = (await actions.Single().GetOperationsAsync(CancellationToken.None))
            .OfType<ApplyChangesOperation>().Single();
        Document changed = edit.ChangedSolution.GetDocument(document.Id)!;
        await Assert.That((await changed.GetTextAsync()).ToString()).IsEqualTo(fixture + replacement + ";}");
        await Assert.That((await changed.Project.GetCompilationAsync())!.GetDiagnostics()
            .Where(d => d.Severity == DiagnosticSeverity.Error)).IsEmpty();
    }

    private static readonly Lazy<Project> FixProject = new(() =>
        new AdhocWorkspace().AddProject("Fix", LanguageNames.CSharp)
            .WithCompilationOptions(Options).AddMetadataReferences(References));

    [Test]
    [Arguments("Pair(true, false)", "SK0001", "Pair(enabled: true, logged: false)")]
    [Arguments("Pair(null, default)", "SK0002", "Pair(left: null, right: default)")]
    [Arguments("Pair(a, b)", "SK0003", "Pair(left: a, right: b)")]
    [Arguments("Pair(left: left, right: right)", "SK0004", "Pair(left, right)")]
    public async Task FixAllIsStable(string call, string id, string replacement)
    {
        const string fixture = """
            class Fixture
            {
                static void Pair(string left, string right) {}
                static void Pair(bool enabled, bool logged) {}
                void Run(string a, string b, string left, string right) =>
            """;
        Document document = FixProject.Value.AddDocument("FixAll.cs", SourceText.From(fixture + call + ";}"));
        Diagnostic[] diagnostics = await Diagnostics((await document.Project.GetCompilationAsync())!);
        var fix = new ArgumentNameFix();
        var context = new FixAllContext(document, fix, FixAllScope.Document, id, [id],
            new BatchDiagnostics(diagnostics), CancellationToken.None);
        var action = await fix.GetFixAllProvider().GetFixAsync(context);
        var edit = (await action!.GetOperationsAsync(CancellationToken.None)).OfType<ApplyChangesOperation>().Single();
        Document changed = edit.ChangedSolution.GetDocument(document.Id)!;
        await Assert.That((await changed.GetTextAsync()).ToString()).IsEqualTo(fixture + replacement + ";}");
        Compilation compilation = (await changed.Project.GetCompilationAsync())!;
        await Assert.That(compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error)).IsEmpty();
        await Assert.That(await Diagnostics(compilation)).IsEmpty();
    }

    private sealed class BatchDiagnostics(IEnumerable<Diagnostic> diagnostics) : FixAllContext.DiagnosticProvider
    {
        public override Task<IEnumerable<Diagnostic>> GetDocumentDiagnosticsAsync(Document document, CancellationToken cancellationToken) =>
            Task.FromResult(diagnostics);

        public override Task<IEnumerable<Diagnostic>> GetProjectDiagnosticsAsync(Project project, CancellationToken cancellationToken) =>
            Task.FromResult(Enumerable.Empty<Diagnostic>());

        public override Task<IEnumerable<Diagnostic>> GetAllDiagnosticsAsync(Project project, CancellationToken cancellationToken) =>
            Task.FromResult(diagnostics);
    }

    private static async Task Check(string code, string expected, string file = "Fixture.cs")
    {
        var compilation = CSharpCompilation.Create("Test", [CSharpSyntaxTree.ParseText(code, path: file)], References, Options);
        await Assert.That(compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error)).IsEmpty();
        await Assert.That(string.Join(" ", (await Diagnostics(compilation)).Select(d => d.Id))).IsEqualTo(expected);
    }

    private static async Task<Diagnostic[]> Diagnostics(Compilation compilation) =>
        (await compilation.WithAnalyzers(Analyzers).GetAnalyzerDiagnosticsAsync())
            .OrderBy(d => d.Location.SourceSpan.Start).ToArray();
}
