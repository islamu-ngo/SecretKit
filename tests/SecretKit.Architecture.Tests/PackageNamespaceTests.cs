using System.Diagnostics;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecretKit.Architecture.Tests;

public sealed class PackageNamespaceTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
    private const string Di = "Microsoft.Extensions.DependencyInjection";
    private const string DynamicRoot = "SecretKit.Infisical.Dynamic";
    private const string Management = "SecretKit.Infisical.Management";
    private const string Wire = "SecretKit.Infisical.Wire";

    // Package identity and approved public roots are independent of assembly metadata.
    private static readonly Package[] Packages =
    [
        new(Name: "SecretKit.Core", PublicRoot: "SecretKit.Core"),
        new(Name: "SecretKit.Infisical", PublicRoot: "SecretKit.Infisical"),
        new(Name: "SecretKit.AzureKeyVault", PublicRoot: "SecretKit.AzureKeyVault"),
        new(Name: Management, PublicRoot: Management),
        new(Name: "SecretKit.AzureKeyVault.Management", PublicRoot: "SecretKit.AzureKeyVault.Management"),
        new(Name: "SecretKit.Extensions.Configuration", PublicRoot: "SecretKit.Extensions.Configuration"),
        new(Name: "SecretKit.Extensions.Hosting", PublicRoot: "SecretKit.Extensions.Hosting", DiExtension: "SecretKitHttpClientExtensions"),
        new(Name: "SecretKit.Extensions.Hosting.Infisical", PublicRoot: "SecretKit.Extensions.Hosting.Infisical",
            DiExtension: "InfisicalServiceCollectionExtensions"),
        new(Name: "SecretKit.Extensions.Hosting.AzureKeyVault", PublicRoot: "SecretKit.Extensions.Hosting.AzureKeyVault",
            DiExtension: "AzureKeyVaultServiceCollectionExtensions"),
    ];

    [Test]
    public async Task CompiledPublicTypesStayAtTheirPackageRootsAndExactDiIdentities()
    {
        string[] projects = Directory.EnumerateDirectories(Path.Combine(Root, "src"))
            .SelectMany(directory => Directory.EnumerateFiles(path: directory, searchPattern: "*.csproj"))
            .Select(path => Path.GetFileNameWithoutExtension(path)).Order(StringComparer.Ordinal).ToArray();
        await Assert.That(string.Join(", ", projects))
            .IsEqualTo(string.Join(", ", Packages.Select(package => package.Name).Order(StringComparer.Ordinal)));

        List<string> failures = [];
        foreach (Package package in Packages)
        {
            TypeIdentity[] exports = ReadTypes(package).Where(row => row.Public).Select(row => row.Id).ToArray();
            Console.WriteLine($"{package.Name}: {exports.Length} public top-level types; " +
                string.Join(", ", exports.GroupBy(type => type.Namespace).OrderBy(group => group.Key, StringComparer.Ordinal)
                    .Select(group => $"{group.Key} ({group.Count()})")));
            if (!exports.Any(type => type.Namespace == package.PublicRoot))
                failures.Add($"{package.Name}: no compiled exports at {package.PublicRoot}");
            HashSet<TypeIdentity> reviewed = ReviewedPublicExceptions(package);
            foreach (TypeIdentity export in exports.Where(type => type.Namespace != package.PublicRoot && !reviewed.Contains(type)))
                failures.Add($"{package.Name}: unexpected public identity {export}");
            foreach (TypeIdentity missing in reviewed.Except(exports).OrderBy(type => type.ToString(), StringComparer.Ordinal))
                failures.Add($"{package.Name}: missing reviewed public identity {missing}");
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    public async Task AuthoredTopLevelInternalsFollowTheirPhysicalCapabilityFolders()
    {
        var evaluations = await Task.WhenAll(Packages.Select(Evaluate));
        Dictionary<string, Package> authors = evaluations.SelectMany(evaluation => evaluation.Sources
            .Where(item => IsUnder(item.Path, evaluation.Package.Directory))
            .Select(item => (item.Path, evaluation.Package))).ToDictionary(row => row.Path, row => row.Package,
                StringComparer.Ordinal);

        List<string> failures = [];
        foreach (Evaluation evaluation in evaluations)
            CheckOwnedDeclarations(evaluation, authors, failures);

        foreach (string failure in failures)
            Console.WriteLine(failure);
        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    private static void CheckOwnedDeclarations(Evaluation evaluation, Dictionary<string, Package> authors,
        List<string> failures)
    {
        Package package = evaluation.Package;
        var compiled = ReadTypes(package).ToDictionary(type => type.Id);
        CSharpParseOptions options = CSharpParseOptions.Default.WithPreprocessorSymbols(evaluation.Constants);
        var wirePartials = evaluation.GeneratedWire is { } generatedWire
            ? PartialIdentities(CSharpSyntaxTree.ParseText(File.ReadAllText(generatedWire), options, generatedWire))
            : [];
        int owned = 0, internals = 0, misplaced = 0, shared = 0, linked = 0, generated = 0, coPartials = 0;
        foreach (SourceItem item in evaluation.Sources.OrderBy(item => item.Path, StringComparer.Ordinal))
        {
            if (IsUnder(item.Path, directory: evaluation.IntermediateDirectory)) { generated++; continue; }
            if (!authors.TryGetValue(item.Path, out Package? owner))
            {
                if (IsCanonicalSharedInput(item)) shared++;
                else failures.Add($"{package.Name}: Compile item has no recognized owner: {Relative(item.Path)}");
                continue;
            }

            if (owner != package)
            {
                linked++;
                if (string.IsNullOrEmpty(item.Link))
                    failures.Add($"{package.Name}: cross-package source is not an explicit link: {Relative(item.Path)}");
            }
            else owned++;

            SyntaxTree syntax = CSharpSyntaxTree.ParseText(File.ReadAllText(item.Path), options, item.Path);
            foreach (var (declaration, partial) in Declarations(syntax))
            {
                if (!compiled.TryGetValue(declaration, out CompiledType? type))
                {
                    failures.Add($"{package.Name}: {Relative(item.Path)}: {declaration} not found in compiled metadata");
                    continue;
                }
                if (type.Public || owner != package) continue;

                internals++;
                string expected = InternalNamespace(owner, item.Path);
                if (declaration.Namespace == expected) continue;
                if (partial && IsManagementCoPartial(package, item, declaration) && wirePartials.Contains(declaration))
                {
                    coPartials++;
                    Console.WriteLine($"generated co-partial: {Relative(item.Path)}: {declaration}");
                    continue;
                }
                misplaced++;
                failures.Add($"{Relative(item.Path)}: {declaration} → {expected}");
            }
        }

        Console.WriteLine($"{package.Name}: {owned} owned files, {internals} owned internal declarations, " +
            $"{misplaced} misplaced, {coPartials} generated co-partials, {shared} shared, {linked} cross-package links, " +
            $"{generated} evaluated generated inputs");
        if (owned == 0) failures.Add($"{package.Name}: no owned sources evaluated");
    }

    private static bool IsCanonicalSharedInput(SourceItem item) =>
        IsUnder(item.Path, directory: Path.Combine(Root, "src", "Shared")) &&
        item.DefiningProject == Path.Combine(Root, "src", "Shared", "Shared.props") &&
        item.Link == "Internal/" + Path.GetFileName(item.Path);

    private static HashSet<TypeIdentity> ReviewedPublicExceptions(Package package)
    {
        if (package.DiExtension is { } di) return [new(Namespace: Di, Name: di)];
        if (package.Name != "SecretKit.Infisical") return [];
        string prefix = DynamicRoot + ".";
        // The API files list fully qualified types on their own lines and member signatures on separate lines.
        return new[] { "PublicAPI.Shipped.txt", "PublicAPI.Unshipped.txt" }
            .SelectMany(file => File.ReadLines(Path.Combine(package.Directory, file)))
            .Where(line => line.StartsWith(prefix, StringComparison.Ordinal))
            .Select(line => line[prefix.Length..])
            .Where(SyntaxFacts.IsValidIdentifier)
            .Select(name => new TypeIdentity(Namespace: DynamicRoot, name)).ToHashSet();
    }

    private static bool IsManagementCoPartial(Package package, SourceItem item, TypeIdentity id) =>
        package.Name == Management && id.Namespace == Wire &&
        (Path.GetRelativePath(relativeTo: package.Directory, item.Path).Replace(oldChar: '\\', newChar: '/'), id.Name) is
            ("Access/MembershipWireResponse.cs", "MembershipWireRow") or
            ("Audit/AuditWirePage.cs", "ListOrganizationAuditLogsEvidence") or
            ("Audit/ShareWireResponse.cs", "ShareWireRow") or
            ("Gateways/GatewayResponseFields.cs", "GatewayResponseFields") or
            ("Identities/PrivilegeWireResponse.cs", "PrivilegeWireRow") or
            ("Rotations/SqlRotationWire.cs", "SqlRotationWire");

    private static HashSet<TypeIdentity> PartialIdentities(SyntaxTree tree) =>
        Declarations(tree).Where(row => row.Partial).Select(row => row.Id).ToHashSet();

    private static string InternalNamespace(Package owner, string path)
    {
        string[] folders = Path.GetRelativePath(owner.Directory, Path.GetDirectoryName(path)!)
            .Split(Path.DirectorySeparatorChar).Where(folder => folder != ".").ToArray();
        return string.Join('.', new[] { owner.PublicRoot, "Internal" }
            .Concat(folders.FirstOrDefault() == "Internal" ? folders.Skip(1) : folders));
    }

    private static IEnumerable<(TypeIdentity Id, bool Partial)> Declarations(SyntaxTree tree) =>
        Declarations(((CompilationUnitSyntax)tree.GetRoot()).Members, "");

    private static IEnumerable<(TypeIdentity Id, bool Partial)> Declarations(
        SyntaxList<MemberDeclarationSyntax> members, string current)
    {
        foreach (MemberDeclarationSyntax member in members)
        {
            if (member is BaseNamespaceDeclarationSyntax scope)
            {
                string segments = string.Concat(scope.Name.DescendantTokens().Select(token => token.ValueText));
                foreach (var row in Declarations(scope.Members, current.Length == 0 ? segments : current + "." + segments))
                    yield return row;
                continue;
            }

            // Deliberately do not descend into types: this is a top-level namespace rule.
            if (member is BaseTypeDeclarationSyntax type)
                yield return (new(Namespace: current, Name: MetadataName(type.Identifier.ValueText,
                    (type as TypeDeclarationSyntax)?.TypeParameterList?.Parameters.Count ?? 0)),
                    type.Modifiers.Any(SyntaxKind.PartialKeyword));
            else if (member is DelegateDeclarationSyntax callback)
                yield return (new(Namespace: current, Name: MetadataName(callback.Identifier.ValueText,
                    callback.TypeParameterList?.Parameters.Count ?? 0)), false);
        }
    }

    private static string MetadataName(string name, int arity) =>
        arity == 0 ? name : FormattableString.Invariant($"{name}`{arity}");

    private static CompiledType[] ReadTypes(Package package)
    {
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, package.Name + ".dll"));
        using var image = new PEReader(stream);
        MetadataReader reader = image.GetMetadataReader();
        if (reader.GetString(reader.GetAssemblyDefinition().Name) != package.Name)
            throw new InvalidOperationException($"Unexpected compiled identity for {package.Name}.");
        return reader.TypeDefinitions.Select(reader.GetTypeDefinition).Where(type => !type.IsNested)
            .Select(type => new CompiledType(new(Namespace: reader.GetString(type.Namespace), Name: reader.GetString(type.Name)),
                (type.Attributes & TypeAttributes.VisibilityMask) == TypeAttributes.Public)).ToArray();
    }

    private static async Task<Evaluation> Evaluate(Package package)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = Root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            ArgumentList =
            {
                "msbuild", Path.Combine(package.Directory, package.Name + ".csproj"), "-nologo",
                "-p:Configuration=Release", "-getProperty:DefineConstants,BaseIntermediateOutputPath,_WireOutput", "-getItem:Compile"
            }
        };
        // Resolve only the declared generator output path; this target does not run generation.
        if (package.Name == Management) start.ArgumentList.Add("-t:_SelectInfisicalWire");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("MSBuild did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new InvalidOperationException(await errors + await output);
        using var data = JsonDocument.Parse(await output);
        JsonElement props = data.RootElement.GetProperty("Properties");
        string intermediate = Path.GetFullPath(props.GetProperty("BaseIntermediateOutputPath").GetString()!, package.Directory);
        return new()
        {
            Package = package,
            IntermediateDirectory = intermediate,
            GeneratedWire = package.Name == Management ? props.GetProperty("_WireOutput").GetString() : null,
            Constants = props.GetProperty("DefineConstants").GetString()!.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            Sources = data.RootElement.GetProperty("Items").GetProperty("Compile").EnumerateArray().Select(item => new SourceItem(
                Path: item.GetProperty("FullPath").GetString()!, DefiningProject: item.GetProperty("DefiningProjectFullPath").GetString()!,
                Link: item.TryGetProperty("Link", out var link) ? link.GetString()?.Replace(oldChar: '\\', newChar: '/') : null)).ToArray()
        };
    }

    private static bool IsUnder(string path, string directory) =>
        path.StartsWith(directory.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.Ordinal);

    private static string Relative(string path) => Path.GetRelativePath(relativeTo: Root, path).Replace(oldChar: '\\', newChar: '/');

    private sealed record Package(string Name, string PublicRoot, string? DiExtension = null)
    {
        public string Directory => Path.Combine(Root, "src", Name);
    }

    private sealed record SourceItem(string Path, string DefiningProject, string? Link);
    private sealed record Evaluation
    {
        internal required Package Package { get; init; }
        internal required string IntermediateDirectory { get; init; }
        internal required string? GeneratedWire { get; init; }
        internal required string[] Constants { get; init; }
        internal required SourceItem[] Sources { get; init; }
    }
    private sealed record CompiledType(TypeIdentity Id, bool Public);
    private readonly record struct TypeIdentity(string Namespace, string Name)
    {
        public override string ToString() => Namespace.Length == 0 ? Name : Namespace + "." + Name;
    }
}
