using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;
using SecretKit.Core;

namespace SecretKit.Architecture.Tests;

public sealed class TestBoundaryTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
    private static readonly string[] Packages =
    [
        "SecretKit.Core", "SecretKit.Infisical", "SecretKit.Infisical.Management",
        "SecretKit.AzureKeyVault", "SecretKit.AzureKeyVault.Management", "SecretKit.Extensions.Configuration",
        "SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical",
        "SecretKit.Extensions.Hosting.AzureKeyVault",
    ];

    [Test]
    public async Task PackagedAssembliesGrantOnlyReviewedFriendIdentities()
    {
        List<string> failures = [];
        foreach (string package in Packages)
        {
            using PEReader image = CompiledAssembly.Open(package);
            failures.AddRange(FriendDrift(package, image.GetMetadataReader()));
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    [Arguments(false, "+ SecretKit.Infisical -> SecretKit.Unreviewed.Tests")]
    [Arguments(true, "- SecretKit.Infisical -> SecretKit.Hosting.Tests\n+ SecretKit.Infisical -> SecretKit.Unreviewed.Tests")]
    public async Task UnreviewedFriendDriftIsRejectedInIsolatedCompiledMetadata(bool replace, string expected)
    {
        const string package = "SecretKit.Infisical";
        var probe = new PersistedAssemblyBuilder(new AssemblyName(package), typeof(object).Assembly);
        probe.DefineDynamicModule("TestBoundaryProbe");
        ConstructorInfo constructor = typeof(InternalsVisibleToAttribute).GetConstructors().Single();
        foreach (string friend in new[] { "SecretKit.Infisical.Tests", "SecretKit.ProviderContract.Tests",
            replace ? "SecretKit.Unreviewed.Tests" : "SecretKit.Hosting.Tests" })
            probe.SetCustomAttribute(new CustomAttributeBuilder(constructor, [friend]));
        if (!replace)
            probe.SetCustomAttribute(new CustomAttributeBuilder(constructor, ["SecretKit.Unreviewed.Tests"]));
        using var stream = new MemoryStream();
        probe.Save(stream);
        stream.Position = 0;
        using var image = new PEReader(stream);

        await Assert.That(string.Join('\n', FriendDrift(package, image.GetMetadataReader()))).IsEqualTo(expected);
    }

    [Test]
    public async Task CoreTestsDoNotInspectNonPublicFields()
    {
        string directory = Path.Combine(Root, "tests", "SecretKit.Core.Tests");
        EnumerationOptions options = new() { RecurseSubdirectories = true };
        SyntaxTree[] sources = Directory.EnumerateFiles(path: directory, searchPattern: "*.cs", options)
            .Where(file => !Path.GetRelativePath(relativeTo: directory, path: file).Split(Path.DirectorySeparatorChar)
                .Any(part => part is "bin" or "obj"))
            .Select(file => CSharpSyntaxTree.ParseText(text: File.ReadAllText(file), path: file))
            .ToArray();
        await Assert.That(sources.Any(tree => Path.GetFileName(tree.FilePath) == "SecretMaterialOwnershipTests.cs")).IsTrue();

        string[] violations = PrivateFieldInspection(sources).Order(StringComparer.Ordinal).ToArray();
        await Assert.That(string.Join(Environment.NewLine, violations)).IsEqualTo("");
    }

    [Test]
    [Arguments("""info.GetDeclaredField("_gate")""")]
    [Arguments("info.DeclaredFields")]
    public async Task PrivateFieldGuardRejectsDeclaredFieldReflection(string expression)
    {
        SyntaxTree source = CSharpSyntaxTree.ParseText(text: $$"""
            using System.Reflection;
            class Fixture
            {
                static void Probe(TypeInfo info) => _ = {{expression}};
            }
            """, path: "Fixture.cs");

        await Assert.That(string.Join('\n', PrivateFieldInspection([source])))
            .IsEqualTo($"Fixture.cs:4: {expression}");
    }

    [Test]
    public async Task PrivateFieldGuardIgnoresPublicMetadataAndUnrelatedCalls()
    {
        SyntaxTree source = CSharpSyntaxTree.ParseText(text: """
            using System;
            using Flags = System.Reflection.BindingFlags;
            class Fixture
            {
                const Flags Hidden = Flags.Instance | Flags.NonPublic;
                static void Probe(Type t, Flags unknown)
                {
                    _ = t.GetField("_gate", bindingAttr: Hidden);
                    _ = t.GetFields(Flags.Public | Flags.Static);
                    _ = t.GetField("PublicField");
                    _ = t.GetProperty("AlsoNonPublic", Hidden);
                    _ = new Fixture().GetField(Hidden);
                    _ = t.GetField("PublicField", Flags.Public | Flags.Instance);
                    _ = new Fixture().GetDeclaredField("_gate");
                    _ = new Fixture().DeclaredFields;
                    _ = t.GetField("_gate", unknown);
                }
                int GetField(Flags flags) => 0;
                int GetDeclaredField(string name) => 0;
                int DeclaredFields => 0;
            }
            """, path: "Fixture.cs");

        await Assert.That(string.Join('\n', PrivateFieldInspection([source])))
            .IsEqualTo("""
                Fixture.cs:8: t.GetField("_gate", bindingAttr: Hidden)
                Fixture.cs:16: t.GetField("_gate", unknown)
                """);
    }

    private static IEnumerable<string> FriendDrift(string package, MetadataReader metadata)
    {
        string[] reviewed = package switch
        {
            // Periodic-renewal seams, adversarial runtime seams, and portable authority/lifetime checks.
            "SecretKit.Infisical" => ["SecretKit.Hosting.Tests", "SecretKit.Infisical.Tests", "SecretKit.ProviderContract.Tests"],
            // Generated custody/response-closure probes and bounded management projection failures.
            "SecretKit.Infisical.Management" => ["SecretKit.Infisical.Management.Tests"],
            _ => [],
        };
        string actualAssembly = metadata.GetString(metadata.GetAssemblyDefinition().Name);
        if (actualAssembly != package) yield return $"Expected {package}, compiled {actualAssembly}";
        var remaining = ReadFriends(metadata).ToList();
        foreach (string friend in reviewed)
            if (!remaining.Remove(friend)) yield return $"- {package} -> {friend}";
        foreach (string friend in remaining.Order(StringComparer.Ordinal))
            yield return $"+ {package} -> {friend}";
    }

    private static IEnumerable<string> ReadFriends(MetadataReader metadata)
    {
        foreach (CustomAttributeHandle handle in metadata.GetAssemblyDefinition().GetCustomAttributes())
        {
            CustomAttribute attribute = metadata.GetCustomAttribute(handle);
            if (attribute.Constructor.Kind != HandleKind.MemberReference) continue;
            MemberReference constructor = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
            if (constructor.Parent.Kind != HandleKind.TypeReference) continue;
            TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
            if (metadata.GetString(type.Namespace) != "System.Runtime.CompilerServices" ||
                metadata.GetString(type.Name) != nameof(InternalsVisibleToAttribute)) continue;
            BlobReader value = metadata.GetBlobReader(attribute.Value);
            if (value.ReadUInt16() != 1) throw new BadImageFormatException("Invalid friend attribute prologue.");
            yield return value.ReadSerializedString() ?? throw new BadImageFormatException("Null friend identity.");
        }
    }

    private static IEnumerable<string> PrivateFieldInspection(SyntaxTree[] trees)
    {
        // Bind against the runtime and Core, not by matching source spellings of flags or method names.
        string platform = (string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!;
        var references = platform.Split(Path.PathSeparator).Append(typeof(SecretMaterial).Assembly.Location)
            .Distinct(StringComparer.Ordinal).Select(path => MetadataReference.CreateFromFile(path));
        var imports = CSharpSyntaxTree.ParseText("global using System;");
        var compilation = CSharpCompilation.Create("CoreTestBoundaryProbe", trees.Append(imports), references);
        foreach (SyntaxTree tree in trees)
        {
            SemanticModel model = compilation.GetSemanticModel(tree);
            foreach (SyntaxNode syntax in tree.GetRoot().DescendantNodes().Where(IsFieldLookupCandidate))
            {
                if (!CanInspectNonPublicFields(model.GetOperation(syntax))) continue;
                var location = tree.GetLineSpan(syntax.Span);
                yield return $"{Path.GetFileName(tree.FilePath)}:{location.StartLinePosition.Line + 1}: {syntax}";
            }
        }
    }

    private static bool IsFieldLookupCandidate(SyntaxNode syntax) => syntax switch
    {
        InvocationExpressionSyntax invocation => MemberName(invocation.Expression) is "GetField" or "GetFields" or "GetDeclaredField",
        MemberAccessExpressionSyntax { Name.Identifier.ValueText: "DeclaredFields" } or
            MemberBindingExpressionSyntax { Name.Identifier.ValueText: "DeclaredFields" } => true,
        IdentifierNameSyntax { Identifier.ValueText: "DeclaredFields" } identifier =>
            identifier.Parent is not MemberBindingExpressionSyntax &&
            (identifier.Parent is not MemberAccessExpressionSyntax access || access.Name != identifier),
        _ => false,
    };

    private static string? MemberName(SyntaxNode syntax) => syntax switch
    {
        MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
        MemberBindingExpressionSyntax binding => binding.Name.Identifier.ValueText,
        IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
        _ => null,
    };

    private static bool CanInspectNonPublicFields(IOperation? operation) => operation switch
    {
        IPropertyReferenceOperation { Property.Name: "DeclaredFields" } property =>
            property.Property.ContainingType.ToDisplayString() == "System.Reflection.TypeInfo",
        IInvocationOperation { TargetMethod.Name: "GetDeclaredField" } call =>
            call.TargetMethod.ContainingType.ToDisplayString() == "System.Reflection.TypeInfo",
        IInvocationOperation { TargetMethod.Name: "GetField" or "GetFields" } call =>
            call.TargetMethod.ContainingType.ToDisplayString() == "System.Type" &&
            call.Arguments.Any(argument => argument.Parameter?.Type.ToDisplayString() == "System.Reflection.BindingFlags" &&
                (!argument.Value.ConstantValue.HasValue || argument.Value.ConstantValue.Value is not int flags ||
                    (flags & (int)BindingFlags.NonPublic) != 0)),
        _ => false,
    };
}
