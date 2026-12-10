using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using SecretKit.Core;

namespace SecretKit.Architecture.Tests;

public sealed class PublicSurfaceTests
{
    [Test]
    public async Task InfisicalScopeHasNoPublicConstructor()
    {
        await Assert.That(typeof(SecretKit.Infisical.InfisicalSecretScope).GetConstructors().Length).IsEqualTo(0);
    }

    [Test]
    public async Task InventoryAuthorityRequiresAPublicAbstractInstanceGetter()
    {
        MethodInfo? getter = typeof(ISecretInventory)
            .GetProperty("Authority", BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            ?.GetMethod;

        await Assert.That(getter is { Name: "get_Authority", IsPublic: true, IsAbstract: true, IsStatic: false } &&
            getter.ReturnType == typeof(SecretAuthority) && getter.GetParameters().Length == 0).IsTrue()
            .Because("the compiled Core interface must require implementers to supply their instance authority");
    }

    [Test]
    [Arguments("SecretKit.Core")]
    [Arguments("SecretKit.Infisical")]
    [Arguments("SecretKit.AzureKeyVault")]
    [Arguments("SecretKit.Infisical.Management")]
    [Arguments("SecretKit.AzureKeyVault.Management")]
    [Arguments("SecretKit.Extensions.Configuration")]
    [Arguments("SecretKit.Extensions.Hosting")]
    [Arguments("SecretKit.Extensions.Hosting.Infisical")]
    [Arguments("SecretKit.Extensions.Hosting.AzureKeyVault")]
    public async Task BuiltPackagesDoNotExposeGeneratedTypes(string package)
    {
        using PEReader image = CompiledAssembly.Open(package);
        await Assert.That(string.Join(", ", PublicGeneratedTypes(image.GetMetadataReader()))).IsEqualTo("");
    }

    [Test]
    [Arguments("SecretKit.Infisical.Wire", TypeAttributes.Public, null, "SecretKit.Infisical.Wire.Probe")]
    [Arguments("SecretKit.Infisical.Wire", TypeAttributes.NotPublic, null, "")]
    [Arguments("SecretKit.Infisical.Wire", TypeAttributes.NotPublic, TypeAttributes.NestedPublic, "")]
    [Arguments("SecretKit.Infisical.Wire", TypeAttributes.Public, TypeAttributes.NestedPublic, "SecretKit.Infisical.Wire.Probe, SecretKit.Infisical.Wire.Probe+Nested")]
    [Arguments("SecretKit.Infisical.Wire", TypeAttributes.Public, TypeAttributes.NestedPrivate, "SecretKit.Infisical.Wire.Probe")]
    [Arguments("SecretKit.Infisical.Management.Generated.Models", TypeAttributes.Public, null, "SecretKit.Infisical.Management.Generated.Models.Probe")]
    [Arguments("SecretKit.Infisical.WireProtocol", TypeAttributes.Public, null, "")]
    public async Task GeneratedTypeIsRejectedOnlyWhenPubliclyVisible(
        string ns, TypeAttributes visibility, TypeAttributes? nestedVisibility, string expected)
    {
        var probe = new PersistedAssemblyBuilder(new AssemblyName("SurfaceProbe"), typeof(object).Assembly);
        TypeBuilder type = probe.DefineDynamicModule("Probe").DefineType(ns + ".Probe", visibility);
        if (nestedVisibility is { } attributes)
            type.DefineNestedType("Nested", attributes).CreateType();
        type.CreateType();
        using var stream = new MemoryStream();
        probe.Save(stream);
        stream.Position = 0;
        using var image = new PEReader(stream);

        await Assert.That(string.Join(", ", PublicGeneratedTypes(image.GetMetadataReader()))).IsEqualTo(expected);
    }

    [Test]
    [Arguments("Reviewed", "")]
    [Arguments("Replacement", "Probe.Outer.Replacement")]
    public async Task SameCountPublicTypeSwapRequiresReview(string nestedName, string expected)
    {
        // Both images have two public types; only the nested identity differs.
        var probe = new PersistedAssemblyBuilder(new AssemblyName("SurfaceProbe"), typeof(object).Assembly);
        TypeBuilder outer = probe.DefineDynamicModule("Probe").DefineType("Probe.Outer", TypeAttributes.Public);
        outer.DefineNestedType(nestedName, TypeAttributes.NestedPublic).CreateType();
        outer.CreateType();
        using var stream = new MemoryStream();
        probe.Save(stream);
        stream.Position = 0;
        using var image = new PEReader(stream);
        string[] baseline = ["#nullable enable", "Probe.Outer", "Probe.Outer.Reviewed"];

        await Assert.That(string.Join(", ", UnreviewedPublicTypes(PublicTypeNames(image.GetMetadataReader()), baseline)))
            .IsEqualTo(expected);
    }

    [Test]
    [Arguments("SecretKit.Core")]
    [Arguments("SecretKit.Infisical")]
    [Arguments("SecretKit.AzureKeyVault")]
    [Arguments("SecretKit.Infisical.Management")]
    [Arguments("SecretKit.AzureKeyVault.Management")]
    [Arguments("SecretKit.Extensions.Configuration")]
    [Arguments("SecretKit.Extensions.Hosting")]
    [Arguments("SecretKit.Extensions.Hosting.Infisical")]
    [Arguments("SecretKit.Extensions.Hosting.AzureKeyVault")]
    public async Task BuiltPublicTypesAreReviewedInTheirPackageBaseline(string package)
    {
        using PEReader image = CompiledAssembly.Open(package);
        MetadataReader metadata = image.GetMetadataReader();
        await Assert.That(metadata.GetString(metadata.GetAssemblyDefinition().Name)).IsEqualTo(package);

        string directory = Path.GetFullPath($"../../../../../src/{package}", AppContext.BaseDirectory);
        IEnumerable<string> baseline = File.ReadLines(Path.Combine(directory, "PublicAPI.Shipped.txt"))
            .Concat(File.ReadLines(Path.Combine(directory, "PublicAPI.Unshipped.txt")));
        string[] publicTypes = PublicTypeNames(metadata).ToArray();
        Console.WriteLine($"public-type-count:{package}:{publicTypes.Length}");
        await Assert.That(string.Join(", ", UnreviewedPublicTypes(publicTypes, baseline))).IsEqualTo("")
            .Because($"{package}: each compiled public type needs its own PublicAPI entry");
    }

    private static IEnumerable<string> UnreviewedPublicTypes(IEnumerable<string> publicTypes, IEnumerable<string> baseline) =>
        // Type entries are standalone full names. Member, directive and removed entries cannot match them.
        publicTypes.Except(baseline.Select(line => line.Trim()), StringComparer.Ordinal).Order(StringComparer.Ordinal);

    private static IEnumerable<string> PublicTypeNames(MetadataReader metadata) =>
        metadata.TypeDefinitions.Select(handle => PublicApiName(metadata, handle)).OfType<string>();

    private static string? PublicApiName(MetadataReader metadata, TypeDefinitionHandle handle)
    {
        TypeDefinition type = metadata.GetTypeDefinition(handle);
        string prefix;
        int inheritedParameters = 0;
        switch (type.Attributes & TypeAttributes.VisibilityMask)
        {
            case TypeAttributes.Public:
                string ns = metadata.GetString(type.Namespace);
                prefix = ns.Length == 0 ? "" : ns + ".";
                break;
            case TypeAttributes.NestedPublic:
                TypeDefinitionHandle declaringType = type.GetDeclaringType();
                string? parent = PublicApiName(metadata, declaringType);
                if (parent is null) return null;
                prefix = parent + ".";
                inheritedParameters = metadata.GetTypeDefinition(declaringType).GetGenericParameters().Count;
                break;
            default:
                return null;
        }

        string name = metadata.GetString(type.Name);
        string[] parameters = type.GetGenericParameters().Skip(inheritedParameters)
            .Select(parameter => metadata.GetString(metadata.GetGenericParameter(parameter).Name)).ToArray();
        return parameters.Length == 0
            ? prefix + name
            : prefix + name[..name.IndexOf('`')] + "<" + string.Join(", ", parameters) + ">";
    }

    private static IEnumerable<string> PublicGeneratedTypes(MetadataReader metadata) =>
        metadata.TypeDefinitions.Select(handle => PublicGeneratedName(metadata, handle))
            .OfType<string>().Order(StringComparer.Ordinal);

    private static string? PublicGeneratedName(MetadataReader metadata, TypeDefinitionHandle handle)
    {
        TypeDefinition type = metadata.GetTypeDefinition(handle);
        string name = metadata.GetString(type.Name);
        switch (type.Attributes & TypeAttributes.VisibilityMask)
        {
            case TypeAttributes.Public:
                // The checked-in generators use Wire; reserve Generated as well.
                string ns = metadata.GetString(type.Namespace);
                return ns.Split('.').Any(segment => segment is "Wire" or "Generated") ? ns + "." + name : null;
            case TypeAttributes.NestedPublic:
                string? parent = PublicGeneratedName(metadata, type.GetDeclaringType());
                return parent is null ? null : parent + "+" + name;
            default:
                return null;
        }
    }
}
