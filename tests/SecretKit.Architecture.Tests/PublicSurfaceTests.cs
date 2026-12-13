using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.Architecture.Tests;

public sealed class PublicSurfaceTests
{
    [Test]
    [Arguments("Subscriptions", "SubscriptionAdministration", "ListSubscriptionsAsync")]
    [Arguments("Roles", "RoleAdministration", "CreateRoleAssignmentAsync DeleteRoleAssignmentAsync GetRoleAssignmentAsync " +
        "GetRoleDefinitionAsync ListRoleAssignmentsAsync ListRoleDefinitionsAsync")]
    [Arguments("Notifications", "NotificationAdministration", "CreateOrUpdateNotificationAsync DeleteNotificationAsync " +
        "GetNotificationAsync GetNotificationDeliveryAttributesAsync GetNotificationFullUrlAsync ListNotificationsAsync UpdateNotificationAsync")]
    [Arguments("PrivateConnections", "PrivateConnectionAdministration", "DeletePrivateConnectionAsync GetPrivateConnectionAsync " +
        "ListPrivateConnectionsAsync ListPrivateLinkResourcesAsync UpdatePrivateConnectionAsync")]
    [Arguments("Vaults", "VaultOperations", "ChangeAccessPoliciesAsync CheckNameAvailabilityAsync CreateOrUpdateVaultAsync " +
        "DeleteVaultAsync GetDeletedVaultAsync GetVaultAsync ListDeletedVaultsAsync ListVaultsByResourceGroupAsync " +
        "ListVaultsBySubscriptionAsync PurgeDeletedVaultAsync RecoverVaultAsync UpdateSettingsAsync")]
    public async Task AdministrationFamilyOwnsItsOnlyPublicEntryPoints(string group, string type, string methods)
    {
        const BindingFlags declared = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        Type root = typeof(SecretKit.AzureKeyVault.Management.VaultAdministration);
        var property = root.GetProperty(group, declared);
        await Assert.That(property is { CanWrite: false, GetMethod.IsStatic: false }).IsTrue();
        Type child = property!.PropertyType;
        await Assert.That(child.FullName).IsEqualTo(root.Namespace + "." + type);
        await Assert.That(child.IsSealed && child.GetConstructors().Length == 0).IsTrue();
        await Assert.That(string.Join(" ", child.GetMethods(declared).Select(method => method.Name).Order(StringComparer.Ordinal)))
            .IsEqualTo(methods);
        await Assert.That(string.Join(" ", root.GetMethods(declared).Where(method => !method.IsSpecialName)
            .Select(method => method.Name))).IsEqualTo("PrepareReceipt");
        await Assert.That(root.GetProperties(declared).Length).IsEqualTo(5);
    }

    [Test]
    public async Task CompiledCoreExportsOnlyTheClosedFailureSurface()
    {
        string[] legacyTypes = ["SecretStatus", "SecretFailureReason", "SecretStatusExtensions"];
        string[] legacyProperties = ["Status", "Reason", "FailureReason", "RetryAfter"];
        Type outcome = typeof(SecretOutcome<>);
        Type exception = typeof(SecretUnavailableException);
        const BindingFlags declaredPublic = BindingFlags.Public | BindingFlags.Instance |
            BindingFlags.Static | BindingFlags.DeclaredOnly;
        var violations = outcome.Assembly.GetExportedTypes()
            .Where(t => legacyTypes.Contains(t.Name, StringComparer.Ordinal))
            .Select(t => t.Name)
            .Concat(outcome.GetProperties(declaredPublic)
                .Where(p => legacyProperties.Contains(p.Name, StringComparer.Ordinal) || p.Name == "CorrelationId")
                .Select(p => "outcome." + p.Name))
            .Concat(new[] { exception, typeof(SecretKitException) }
                .SelectMany(owner => owner.GetProperties(declaredPublic)
                    .Where(p => legacyProperties.Contains(p.Name, StringComparer.Ordinal))
                    .Select(p => owner.Name + "." + p.Name)))
            .Concat(outcome.GetMethods(declaredPublic)
                .Where(m => m.Name is "Failure" or "Match")
                .Where(m => m.Name == "Failure"
                    ? m.GetParameters() is not [{ ParameterType: var parameter }] || parameter != typeof(SecretError)
                    : m.GetParameters() is not [_, { ParameterType: var callback }] ||
                      !callback.IsGenericType || callback.GetGenericTypeDefinition() != typeof(Func<,>) ||
                      callback.GetGenericArguments()[0] != typeof(SecretError))
                .Select(m => "outcome." + m))
            .Concat(exception.GetConstructors().Where(c => c.GetParameters() is not
                [{ ParameterType: var parameter }] || parameter != typeof(SecretError)).Select(c => "exception." + c))
            .Order(StringComparer.Ordinal);

        await Assert.That(string.Join(", ", violations)).IsEqualTo("");
        await Assert.That(outcome.GetProperty(nameof(SecretOutcome<string>.Error))?.PropertyType).IsEqualTo(typeof(SecretError));
        await Assert.That(exception.GetProperty(nameof(SecretUnavailableException.CorrelationId))?.PropertyType)
            .IsEqualTo(typeof(SecretCorrelationId));
    }

    [Test]
    public async Task CompiledCoreExceptionHierarchyIsClosedAndOwnsBoundedEvidence()
    {
        Type leaf = typeof(SecretUnavailableException);
        Type root = typeof(SecretKitException);
        await Assert.That(root.IsPublic && root.IsAbstract && root.BaseType == typeof(Exception))
            .IsTrue().Because("Core must export the abstract SDK exception base");

        const BindingFlags declared = BindingFlags.Instance | BindingFlags.Static |
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        ConstructorInfo[] rootConstructors = root.GetConstructors(declared);
        ConstructorInfo[] leafConstructors = leaf.GetConstructors(declared);
        await Assert.That(rootConstructors is [{ IsFamilyAndAssembly: true } constructor] &&
            constructor.GetParameters() is [{ ParameterType: var rootParameter }] && rootParameter == typeof(SecretError))
            .IsTrue().Because("only SDK-derived types may construct the base, using closed evidence only");
        await Assert.That(leaf.IsSealed && leaf.BaseType == root &&
            leafConstructors is [{ IsPublic: true } leafConstructor] &&
            leafConstructor.GetParameters() is [{ ParameterType: var leafParameter }] && leafParameter == typeof(SecretError))
            .IsTrue().Because("the concrete failure accepts only a bounded error");
        await Assert.That(string.Join(", ", leaf.Assembly.GetExportedTypes()
            .Where(type => typeof(Exception).IsAssignableFrom(type) && !root.IsAssignableFrom(type))
            .Select(type => type.FullName).Order(StringComparer.Ordinal))).IsEqualTo("");
        PropertyInfo? error = leaf.GetProperty(nameof(SecretKitException.Error));
        PropertyInfo? correlation = leaf.GetProperty(nameof(SecretKitException.CorrelationId));
        await Assert.That(error?.DeclaringType == root && error.PropertyType == typeof(SecretError) &&
            error.GetMethod is { IsPublic: true, IsStatic: false, IsVirtual: false } && error.SetMethod is null).IsTrue();
        await Assert.That(correlation?.DeclaringType == root && correlation.PropertyType == typeof(SecretCorrelationId) &&
            correlation.GetMethod is { IsPublic: true, IsStatic: false, IsVirtual: false } &&
            correlation.SetMethod is null && correlation.IsDefined(typeof(JsonIgnoreAttribute))).IsTrue();
    }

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

        await Assert.That(string.Join(", ", UnreviewedPublicTypes(publicTypes: PublicTypeNames(image.GetMetadataReader()), baseline)))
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

        string directory = Path.GetFullPath(path: $"../../../../../src/{package}", basePath: AppContext.BaseDirectory);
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
