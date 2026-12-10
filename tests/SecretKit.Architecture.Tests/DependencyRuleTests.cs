using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace SecretKit.Architecture.Tests;

public sealed class DependencyRuleTests
{
    [Test]
    public async Task CompiledCoreHasNoHttpTransportReference()
    {
        using PEReader image = CompiledAssembly.Open("SecretKit.Core");
        var metadata = image.GetMetadataReader();
        await Assert.That(metadata.AssemblyReferences.Select(h => metadata.GetString(metadata.GetAssemblyReference(h).Name))
            .Contains("System.Net.Http", StringComparer.OrdinalIgnoreCase)).IsFalse();
    }

    [Test]
    [Arguments("SecretKit.Infisical")]
    [Arguments("SecretKit.AzureKeyVault")]
    [Arguments("SecretKit.Infisical.Management")]
    [Arguments("SecretKit.AzureKeyVault.Management")]
    public async Task BuiltProvidersDoNotReferenceTheOtherProviderFamily(string provider)
    {
        using PEReader image = CompiledAssembly.Open(provider);
        await Assert.That(string.Join(", ", SiblingReferences(image.GetMetadataReader()))).IsEqualTo("");
    }

    [Test]
    [Arguments("SecretKit.Infisical", "SecretKit.AzureKeyVault", true)]
    [Arguments("SecretKit.AzureKeyVault", "SecretKit.Infisical.Management", true)]
    [Arguments("SecretKit.Infisical.Management", "SecretKit.AzureKeyVault.Management", true)]
    [Arguments("SecretKit.AzureKeyVault.Management", "SecretKit.Infisical", true)]
    [Arguments("SecretKit.Infisical", "SecretKit.Core", false)]
    [Arguments("SecretKit.Infisical.Management", "SecretKit.Infisical", false)]
    public async Task CompiledReferenceIsRejectedOnlyAcrossProviderFamilies(string provider, string target, bool forbidden)
    {
        var targetAssembly = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName(target), AssemblyBuilderAccess.RunAndCollect);
        Type targetType = targetAssembly.DefineDynamicModule("Target").DefineType("ReferenceTarget", TypeAttributes.Public)
            .CreateType()!;
        var probe = new PersistedAssemblyBuilder(new AssemblyName(provider), typeof(object).Assembly);
        ModuleBuilder module = probe.DefineDynamicModule("Probe");
        module.DefineType("ReferenceProbe", TypeAttributes.NotPublic, targetType).CreateType();
        using var stream = new MemoryStream();
        probe.Save(stream);
        stream.Position = 0;
        using var image = new PEReader(stream);

        await Assert.That(string.Join(", ", SiblingReferences(image.GetMetadataReader())))
            .IsEqualTo(forbidden ? target : "");
    }

    private static IEnumerable<string> SiblingReferences(MetadataReader metadata)
    {
        string provider = metadata.GetString(metadata.GetAssemblyDefinition().Name);
        string sibling = provider switch
        {
            "SecretKit.Infisical" or "SecretKit.Infisical.Management" => "SecretKit.AzureKeyVault",
            "SecretKit.AzureKeyVault" or "SecretKit.AzureKeyVault.Management" => "SecretKit.Infisical",
            _ => throw new InvalidOperationException($"Unknown provider assembly: {provider}"),
        };
        return metadata.AssemblyReferences
            .Select(handle => metadata.GetString(metadata.GetAssemblyReference(handle).Name))
            .Where(name => name.Equals(sibling, StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(sibling + ".", StringComparison.OrdinalIgnoreCase))
            .Order(StringComparer.Ordinal);
    }
}

internal static class CompiledAssembly
{
    internal static PEReader Open(string name) =>
        new(File.OpenRead(Path.Combine(AppContext.BaseDirectory, name + ".dll")), PEStreamOptions.PrefetchMetadata);
}
