using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

public sealed class ArchitectureBoundaryTests
{
    [Test]
    [Arguments("serialize-typed", false)]
    [Arguments("serialize-options", true)]
    [Arguments("bytes-context", false)]
    [Arguments("bytes-options", true)]
    [Arguments("deserialize-typed", false)]
    [Arguments("deserialize-options", true)]
    [Arguments("deserialize-context", false)]
    [Arguments("deserialize-async-typed", false)]
    [Arguments("deserialize-async-options", true)]
    [Arguments("refit", true)]
    public async Task CompiledSerializerReferencesRequireExplicitMetadata(string fixture, bool forbidden)
    {
        // Import just this SDK member into a PE. An unrelated forbidden reference
        // in the test host must not mask the decision for this overload.
        var assembly = new PersistedAssemblyBuilder(new AssemblyName("SerializerProbe"), typeof(object).Assembly);
        ModuleBuilder module = assembly.DefineDynamicModule("Probe");
        if (fixture == "refit")
        {
            // Only the external constructor reference matters, not Refit's implementation.
            AssemblyBuilder refit = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Refit"), AssemblyBuilderAccess.RunAndCollect);
            Type serializer = refit.DefineDynamicModule("Refit").DefineType("Refit.SystemTextJsonContentSerializer",
                TypeAttributes.Public).CreateType()!;
            module.GetMethodMetadataToken(serializer.GetConstructor(Type.EmptyTypes)!);
        }
        else
        {
            Delegate overload = fixture switch
            {
                "serialize-typed" => (Func<int, JsonTypeInfo<int>, string>)JsonSerializer.Serialize,
                "serialize-options" => (Func<int, JsonSerializerOptions?, string>)JsonSerializer.Serialize,
                "bytes-context" => (Func<object?, Type, JsonSerializerContext, byte[]>)JsonSerializer.SerializeToUtf8Bytes,
                "bytes-options" => (Func<object?, Type, JsonSerializerOptions?, byte[]>)JsonSerializer.SerializeToUtf8Bytes,
                "deserialize-typed" => (Func<string, JsonTypeInfo<int>, int>)JsonSerializer.Deserialize,
                "deserialize-options" => (Func<string, JsonSerializerOptions?, int>)JsonSerializer.Deserialize<int>,
                "deserialize-context" => (Func<string, Type, JsonSerializerContext, object?>)JsonSerializer.Deserialize,
                "deserialize-async-typed" => (Func<Stream, JsonTypeInfo<int>, CancellationToken, ValueTask<int>>)JsonSerializer.DeserializeAsync,
                "deserialize-async-options" => (Func<Stream, JsonSerializerOptions?, CancellationToken, ValueTask<int>>)JsonSerializer.DeserializeAsync<int>,
                _ => throw new ArgumentOutOfRangeException(nameof(fixture))
            };
            module.GetMethodMetadataToken(overload.Method);
        }
        using var stream = new MemoryStream();
        assembly.Save(stream);
        stream.Position = 0;
        using var image = new PEReader(stream);
        await Assert.That(HasRefitContentSerializerReference(image.GetMetadataReader())).IsEqualTo(forbidden);
    }

    [Test]
    [Arguments("SecretKit.Core", false)]
    [Arguments("SecretKit.Infisical", true)]
    [Arguments("SecretKit.AzureKeyVault", true)]
    [Arguments("SecretKit.Extensions.Configuration", true)]
    [Arguments("SecretKit.Extensions.Hosting", true)]
    [Arguments("SecretKit.Extensions.Hosting.Infisical", true)]
    [Arguments("SecretKit.Extensions.Hosting.AzureKeyVault", false)]
    [Arguments("SecretKit.Infisical.Management", true)]
    [Arguments("SecretKit.AzureKeyVault.Management", true)]
    public async Task CompiledSharedPlumbingStaysPrivateAndOutsideCore(string package, bool consumesSharedSource)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var assembly = File.OpenRead(Path.Combine(root, "src", package,
            "bin", "Release", "net10.0", package + ".dll"));
        using var image = new PEReader(assembly, PEStreamOptions.PrefetchMetadata);
        MetadataReader metadata = image.GetMetadataReader();
        TypeDefinition[] sharedTypes = metadata.TypeDefinitions.Select(metadata.GetTypeDefinition)
            .Where(type => metadata.GetString(type.Namespace) is
                "SecretKit.Internal" or "SecretKit.Telemetry.Internal").ToArray();

        // Shared transport and telemetry remain implementation details of
        // their consumers; Core must not acquire either responsibility.
        await Assert.That(sharedTypes.Length != 0).IsEqualTo(consumesSharedSource);
        await Assert.That(sharedTypes.All(type =>
            (type.Attributes & TypeAttributes.VisibilityMask) == TypeAttributes.NotPublic)).IsTrue();
    }

    [Test]
    public async Task CompiledRuntimeDoesNotGrantManagementInternalAccess()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var assembly = File.OpenRead(Path.Combine(root, "src", "SecretKit.Infisical",
            "bin", "Release", "net10.0", "SecretKit.Infisical.dll"));
        using var image = new PEReader(assembly, PEStreamOptions.PrefetchMetadata);
        MetadataReader metadata = image.GetMetadataReader();
        await Assert.That(IsNonFriend("SecretKit.Infisical.Management", Friends(metadata))).IsTrue();
    }

    [Test]
    [Arguments("SecretKit.Testing")]
    [Arguments("SecretKit.Testing.Infisical")]
    [Arguments("SecretKit.TestHarness")]
    [Arguments("DemoDiagnosticsHook")]
    [Arguments("SecretKit.PackageConsumer")]
    [Arguments("SecretKit.InfisicalConsumer")]
    [Arguments("SecretKit.AzureHostingConsumer")]
    public async Task EvaluatedFixturesAreNonpackableAndRespectDependencyBoundaries(string fixture)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        string output = await PackageInstallTests.Run(root,
        [
            "msbuild", $"tests/fixtures/{fixture}/{fixture}.csproj", "-nologo",
            "-getProperty:IsPackable,IsTestProject,OutputType", "-getItem:ProjectReference,PackageReference",
            "-p:SecretKitCandidateVersion=0.1.0-preview.2"
        ]);
        using JsonDocument evaluation = JsonDocument.Parse(output);
        JsonElement properties = evaluation.RootElement.GetProperty("Properties");
        await Assert.That(properties.GetProperty("IsPackable").GetString()).IsEqualTo("false");
        await Assert.That(properties.GetProperty("IsTestProject").GetString() == "true").IsFalse();
        bool consumer = fixture is "SecretKit.PackageConsumer" or "SecretKit.InfisicalConsumer" or "SecretKit.AzureHostingConsumer";
        await Assert.That(properties.GetProperty("OutputType").GetString()).IsEqualTo(consumer ? "Exe" : "Library");
        JsonElement items = evaluation.RootElement.GetProperty("Items");
        JsonElement[] projects = items.GetProperty("ProjectReference").EnumerateArray().ToArray();
        const string analyzer = "SecretKit.CodeStyle.Analyzers";
        string[] references = projects.Select(item => item.GetProperty("Filename").GetString()!)
            .Order(StringComparer.Ordinal).ToArray();
        string[] expected = fixture switch
        {
            "SecretKit.Testing" => [analyzer, "SecretKit.Core"],
            "SecretKit.Testing.Infisical" => [analyzer, "SecretKit.Infisical", "SecretKit.Testing"],
            "SecretKit.TestHarness" => [analyzer, "SecretKit.Release"],
            "DemoDiagnosticsHook" => [analyzer],
            _ => []
        };
        await Assert.That(references.SequenceEqual(expected, StringComparer.Ordinal)).IsTrue();
        if (!consumer)
        {
            JsonElement tool = projects.Single(item => item.GetProperty("Filename").GetString() == analyzer);
            await Assert.That(tool.GetProperty("FullPath").GetString())
                .IsEqualTo(Path.Combine(root, "eng", "analyzers", analyzer, analyzer + ".csproj"));
            await Assert.That(tool.GetProperty("OutputItemType").GetString()).IsEqualTo("Analyzer");
            await Assert.That(tool.GetProperty("ReferenceOutputAssembly").GetString()).IsEqualTo("false");
            await Assert.That(tool.GetProperty("PrivateAssets").GetString()).IsEqualTo("all");
        }
        string[] packages = items.GetProperty("PackageReference").EnumerateArray()
            .Select(item => item.GetProperty("Identity").GetString()!).Order(StringComparer.Ordinal).ToArray();
        string[] expectedPackages = fixture switch
        {
            "SecretKit.PackageConsumer" => [.. PackageCandidate.PackageIds, "Microsoft.IdentityModel.JsonWebTokens", "Microsoft.Bcl.Cryptography"],
            "SecretKit.InfisicalConsumer" => ["SecretKit.Core", "SecretKit.Infisical"],
            "SecretKit.AzureHostingConsumer" => ["SecretKit.Extensions.Hosting.AzureKeyVault", "Microsoft.Extensions.Logging"],
            _ => []
        };
        await Assert.That(packages.SequenceEqual(expectedPackages.Order(StringComparer.Ordinal), StringComparer.Ordinal)).IsTrue();
        if (consumer)
            foreach (JsonElement reference in items.GetProperty("PackageReference").EnumerateArray())
                if (PackageCandidate.PackageIds.Contains(reference.GetProperty("Identity").GetString()))
                    await Assert.That(reference.GetProperty("Version").GetString()).IsEqualTo("[0.1.0-preview.2]");
    }

    [Test]
    [Arguments("Friend", "SecretKit.Infisical.Management.Tests", "Program.cs")]
    [Arguments("Public", "SecretKit.Infisical.Management.PublicProbe", "PublicProgram.cs")]
    public async Task ManagementProbesHaveDistinctIdentitiesAndSources(string mode, string assembly, string entryPoint)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        const string fixture = "SecretKit.Infisical.Management.Aot.Tests";
        string output = await PackageInstallTests.Run(root,
        [
            "msbuild", $"tests/fixtures/{fixture}/{fixture}.csproj", "-nologo", $"-p:ManagementProbe={mode}",
            "-getProperty:AssemblyName", "-getItem:Compile,ProjectReference"
        ]);
        using JsonDocument evaluation = JsonDocument.Parse(output);
        await Assert.That(evaluation.RootElement.GetProperty("Properties").GetProperty("AssemblyName").GetString())
            .IsEqualTo(assembly);
        using var image = CandidateAssembly(root, package: "SecretKit.Infisical.Management");
        MetadataReader metadata = image.GetMetadataReader();
        await Assert.That(IsNonFriend(assembly, Friends(metadata))).IsEqualTo(mode == "Public");
        JsonElement items = evaluation.RootElement.GetProperty("Items");
        await Assert.That(items.GetProperty("ProjectReference").GetArrayLength()).IsEqualTo(0);
        string[] sources = [entryPoint, "ProbeFailure.cs", "PublicManagementProbe.cs"];
        await Assert.That(items.GetProperty("Compile").EnumerateArray()
            .Select(item => item.GetProperty("Identity").GetString()).Order(StringComparer.Ordinal)
            .SequenceEqual(sources.Order(StringComparer.Ordinal))).IsTrue();
    }

    [Test]
    public async Task ManagementProbeRejectsUnknownMode()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        const string fixture = "SecretKit.Infisical.Management.Aot.Tests";
        string output = await PackageInstallTests.Run(root,
        [
            "msbuild", $"tests/fixtures/{fixture}/{fixture}.csproj", "-nologo", "-t:RequireCandidate",
            "-p:ManagementProbe=Unknown", "-p:SecretKitCandidateVersion=0.1.0-preview.2"
        ], expectedExitCode: 1);
        await Assert.That(output.Contains("Unknown management probe.", StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    public async Task PublicManagementProbeCannotBeAFriend()
    {
        await Assert.That(IsNonFriend("SecretKit.Infisical.Management.PublicProbe",
            ["secretkit.infisical.management.publicprobe"])).IsFalse();
    }

    private static bool IsNonFriend(string assembly, IEnumerable<string> friends) =>
        !friends.Any(friend => string.Equals(new AssemblyName(friend).Name, assembly, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> Friends(MetadataReader metadata) =>
        metadata.GetAssemblyDefinition().GetCustomAttributes()
            .Select(metadata.GetCustomAttribute)
            .Where(attribute => IsFriendAttribute(metadata, attribute))
            .Select(attribute => FriendName(metadata, attribute));

    private static PEReader CandidateAssembly(string root, string package)
    {
        PackageCandidate candidate = PackageCandidate.FromEnvironment(root);
        ArchiveContent archive = PackageArchive.Read(File.ReadAllBytes(candidate.ArchivePath(package)));
        var assembly = new MemoryStream(archive.Files[$"lib/net10.0/{package}.dll"], writable: false);
        return new PEReader(assembly, PEStreamOptions.PrefetchMetadata);
    }

    [Test]
    [Arguments("SecretKit.Core")]
    [Arguments("SecretKit.Infisical")]
    [Arguments("SecretKit.AzureKeyVault")]
    [Arguments("SecretKit.Extensions.Configuration")]
    [Arguments("SecretKit.Extensions.Hosting")]
    [Arguments("SecretKit.Extensions.Hosting.Infisical")]
    [Arguments("SecretKit.Extensions.Hosting.AzureKeyVault")]
    [Arguments("SecretKit.Infisical.Management")]
    [Arguments("SecretKit.AzureKeyVault.Management")]
    public async Task ShippedAssemblyDependenciesAndFriendshipsRespectReviewedBoundaries(string package)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var image = CandidateAssembly(root, package);
        MetadataReader metadata = image.GetMetadataReader();
        string[] dependencies = metadata.AssemblyReferences
            .Select(handle => metadata.GetString(metadata.GetAssemblyReference(handle).Name)).ToArray();
        string[] allowed = package switch
        {
            "SecretKit.Core" => [],
            "SecretKit.Infisical" or "SecretKit.AzureKeyVault" or
                "SecretKit.Extensions.Configuration" or "SecretKit.AzureKeyVault.Management" => ["SecretKit.Core"],
            "SecretKit.Extensions.Hosting" => ["SecretKit.Core"],
            "SecretKit.Extensions.Hosting.Infisical" => ["SecretKit.Core", "SecretKit.Extensions.Hosting", "SecretKit.Infisical"],
            "SecretKit.Extensions.Hosting.AzureKeyVault" => ["SecretKit.AzureKeyVault", "SecretKit.Core"],
            "SecretKit.Infisical.Management" => ["SecretKit.Core", "SecretKit.Infisical"],
            _ => throw new InvalidOperationException("Unknown shipped package.")
        };
        await Assert.That(dependencies.Where(name => name.StartsWith("SecretKit.", StringComparison.Ordinal))
            .All(name => allowed.Contains(name, StringComparer.Ordinal))).IsTrue();
        if (package == "SecretKit.Core")
        {
            await Assert.That(dependencies.All(name => name.StartsWith("System.", StringComparison.Ordinal))).IsTrue();
            await Assert.That(dependencies.Contains("System.Net.Http", StringComparer.OrdinalIgnoreCase)).IsFalse();
        }

        string[] friends = Friends(metadata).Order(StringComparer.Ordinal).ToArray();
        string[] expected = package switch
        {
            "SecretKit.Infisical" => ["SecretKit.Hosting.Tests", "SecretKit.Infisical.Tests", "SecretKit.ProviderContract.Tests"],
            "SecretKit.Infisical.Management" => ["SecretKit.Infisical.Management.Tests"],
            _ => []
        };
        await Assert.That(friends.SequenceEqual(expected.Order(StringComparer.Ordinal), StringComparer.Ordinal)).IsTrue();
        if (package == "SecretKit.Infisical.Management")
        {
            string[] publicTypes = metadata.TypeDefinitions
                .Select(metadata.GetTypeDefinition)
                .Where(type => (type.Attributes & TypeAttributes.VisibilityMask) is TypeAttributes.Public or TypeAttributes.NestedPublic)
                .Select(type => metadata.GetString(type.Name))
                .ToArray();
            string[] expectedSqlTypes =
            [
                "SqlRotationNullableText",
                "SqlRotationPasswordRequirements",
                "SqlRotationTime",
                "SqlRotationSecretsMapping"
            ];
            foreach (string sqlType in expectedSqlTypes)
                await Assert.That(publicTypes.Contains(sqlType, StringComparer.Ordinal)).IsTrue();
            string[] duplicateSuffixes =
            [
                "RotationNullableText",
                "RotationPasswordRequirements",
                "RotationTime",
                "RotationSecretsMapping"
            ];
            await Assert.That(publicTypes.Any(name => duplicateSuffixes.Any(suffix =>
                name.EndsWith(suffix, StringComparison.Ordinal) && !name.StartsWith("Sql", StringComparison.Ordinal)))).IsFalse();
            bool hasUnestablishedFlags = metadata.PropertyDefinitions
                .Select(metadata.GetPropertyDefinition)
                .Any(property =>
                {
                    string name = metadata.GetString(property.Name);
                    return name.StartsWith("HasUnestablished", StringComparison.Ordinal) &&
                        name.EndsWith("Projection", StringComparison.Ordinal);
                });
            await Assert.That(hasUnestablishedFlags).IsFalse();
        }
        await Assert.That(HasPublicSecretMaterialPropertyWithoutJsonIgnore(metadata)).IsFalse();
        bool aotCompatible = metadata.GetAssemblyDefinition().GetCustomAttributes()
            .Select(handle => metadata.GetCustomAttribute(handle))
            .Any(attribute => IsAssemblyMetadata(metadata, attribute, expectedKey: "IsAotCompatible", expectedValue: "True"));
        bool expectsAot = package is "SecretKit.Core" or "SecretKit.Extensions.Configuration" or "SecretKit.Extensions.Hosting" or
            "SecretKit.Extensions.Hosting.Infisical" or "SecretKit.Infisical" or "SecretKit.Infisical.Management";
        await Assert.That(aotCompatible).IsEqualTo(expectsAot);
        if (expectsAot)
        {
            bool trimmable = metadata.GetAssemblyDefinition().GetCustomAttributes()
                .Select(handle => metadata.GetCustomAttribute(handle))
                .Any(attribute => IsAssemblyMetadata(metadata, attribute, expectedKey: "IsTrimmable", expectedValue: "True"));
            await Assert.That(trimmable).IsTrue();
            await Assert.That(HasTrimmingIncompatibleAttribute(metadata)).IsFalse();
            await Assert.That(HasRefitContentSerializerReference(metadata)).IsFalse();
        }
        bool hasLegacyObjectLock = metadata.FieldDefinitions
            .Select(handle => metadata.GetFieldDefinition(handle))
            .Any(field =>
            {
                string name = metadata.GetString(field.Name);
                if (name is not ("_gate" or "<Gate>k__BackingField" or "UsedReceiptsGate")) return false;
                BlobReader signature = metadata.GetBlobReader(field.Signature);
                return signature.ReadSignatureHeader().Kind == SignatureKind.Field &&
                    signature.ReadByte() == (byte)SignatureTypeCode.Object;
            });
        await Assert.That(hasLegacyObjectLock).IsFalse();
    }

    private static bool HasPublicSecretMaterialPropertyWithoutJsonIgnore(MetadataReader metadata)
    {
        foreach (TypeDefinitionHandle typeHandle in metadata.TypeDefinitions)
        {
            TypeDefinition type = metadata.GetTypeDefinition(typeHandle);
            if ((type.Attributes & TypeAttributes.VisibilityMask) is not (TypeAttributes.Public or TypeAttributes.NestedPublic))
                continue;
            foreach (PropertyDefinitionHandle propertyHandle in type.GetProperties())
            {
                PropertyDefinition property = metadata.GetPropertyDefinition(propertyHandle);
                PropertyAccessors accessors = property.GetAccessors();
                if (accessors.Getter.IsNil) continue;
                MethodDefinition getter = metadata.GetMethodDefinition(accessors.Getter);
                if ((getter.Attributes & MethodAttributes.MemberAccessMask) != MethodAttributes.Public) continue;
                BlobReader blob = metadata.GetBlobReader(property.Signature);
                blob.ReadSignatureHeader();
                _ = blob.ReadCompressedInteger();
                if (!TypeSignatureReferencesSecretMaterial(metadata, ref blob)) continue;
                bool hasJsonIgnore = property.GetCustomAttributes()
                    .Select(metadata.GetCustomAttribute)
                    .Any(attribute => HasAttributeName(metadata, attribute,
                        expectedNamespace: "System.Text.Json.Serialization", expectedName: "JsonIgnoreAttribute"));
                if (!hasJsonIgnore) return true;
            }
        }
        return false;
    }

    private static bool TypeSignatureReferencesSecretMaterial(MetadataReader metadata, ref BlobReader blob)
    {
        SignatureTypeCode code = blob.ReadSignatureTypeCode();
        switch (code)
        {
            case SignatureTypeCode.TypeHandle:
                {
                    EntityHandle handle = blob.ReadTypeHandle();
                    if (handle.Kind == HandleKind.TypeDefinition)
                    {
                        TypeDefinition type = metadata.GetTypeDefinition((TypeDefinitionHandle)handle);
                        return metadata.GetString(type.Namespace) == "SecretKit.Core" &&
                            metadata.GetString(type.Name) == "SecretMaterial";
                    }
                    if (handle.Kind == HandleKind.TypeReference)
                    {
                        TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)handle);
                        return metadata.GetString(type.Namespace) == "SecretKit.Core" &&
                            metadata.GetString(type.Name) == "SecretMaterial";
                    }
                    return false;
                }
            case SignatureTypeCode.GenericTypeInstance:
                {
                    _ = blob.ReadByte();
                    _ = blob.ReadTypeHandle();
                    int count = blob.ReadCompressedInteger();
                    bool match = false;
                    for (int i = 0; i < count; i++)
                    {
                        if (TypeSignatureReferencesSecretMaterial(metadata, ref blob)) match = true;
                    }
                    return match;
                }
            case SignatureTypeCode.SZArray:
                return TypeSignatureReferencesSecretMaterial(metadata, ref blob);
            case SignatureTypeCode.OptionalModifier:
            case SignatureTypeCode.RequiredModifier:
                _ = blob.ReadTypeHandle();
                return TypeSignatureReferencesSecretMaterial(metadata, ref blob);
            default:
                return false;
        }
    }

    private static bool HasAttributeName(MetadataReader metadata, CustomAttribute attribute, string expectedNamespace, string expectedName)
    {
        if (attribute.Constructor.Kind != HandleKind.MemberReference) return false;
        MemberReference constructor = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
        if (constructor.Parent.Kind != HandleKind.TypeReference) return false;
        TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
        return metadata.GetString(type.Namespace) == expectedNamespace &&
            metadata.GetString(type.Name) == expectedName;
    }

    private static bool HasTrimmingIncompatibleAttribute(MetadataReader metadata)
    {
        foreach (CustomAttributeHandle handle in metadata.CustomAttributes)
        {
            CustomAttribute attribute = metadata.GetCustomAttribute(handle);
            if (attribute.Constructor.Kind != HandleKind.MemberReference) continue;
            MemberReference constructor = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
            if (constructor.Parent.Kind != HandleKind.TypeReference) continue;
            TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
            if (metadata.GetString(type.Namespace) == "System.Diagnostics.CodeAnalysis" &&
                metadata.GetString(type.Name) is "RequiresUnreferencedCodeAttribute" or "RequiresDynamicCodeAttribute")
            {
                return true;
            }
        }
        return false;
    }

    private static bool HasRefitContentSerializerReference(MetadataReader metadata)
    {
        foreach (MemberReferenceHandle handle in metadata.MemberReferences)
        {
            MemberReference member = metadata.GetMemberReference(handle);
            if (member.Parent.Kind != HandleKind.TypeReference) continue;
            TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)member.Parent);
            string typeNs = metadata.GetString(type.Namespace);
            string typeName = metadata.GetString(type.Name);
            string methodName = metadata.GetString(member.Name);
            if (typeNs == "Refit" && typeName == "SystemTextJsonContentSerializer")
            {
                return true;
            }
            if (typeNs == "System.Text.Json" && typeName == "JsonSerializer" &&
                (methodName.StartsWith("Serialize", StringComparison.Ordinal) ||
                 methodName.StartsWith("Deserialize", StringComparison.Ordinal)))
            {
                var parameters = member.DecodeMethodSignature(SerializerParameterProvider.Instance, genericContext: null).ParameterTypes;
                if (!parameters.Contains(SerializerParameter.Metadata) || parameters.Contains(SerializerParameter.Options))
                    return true;
            }
        }
        return false;
    }

    private enum SerializerParameter { Other, OpenTypeInfo, Metadata, Options }

    // Only a direct metadata parameter selects a contract. A return type,
    // generic payload argument or container of metadata does not.
    private sealed class SerializerParameterProvider : ISignatureTypeProvider<SerializerParameter, object?>
    {
        public static readonly SerializerParameterProvider Instance = new();

        public SerializerParameter GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
        {
            TypeReference type = reader.GetTypeReference(handle);
            if (type.ResolutionScope.Kind != HandleKind.AssemblyReference ||
                !reader.StringComparer.Equals(reader.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope).Name, "System.Text.Json"))
                return SerializerParameter.Other;
            return (reader.GetString(type.Namespace), reader.GetString(type.Name)) switch
            {
                ("System.Text.Json.Serialization.Metadata", "JsonTypeInfo`1") => SerializerParameter.OpenTypeInfo,
                ("System.Text.Json.Serialization", "JsonSerializerContext") => SerializerParameter.Metadata,
                ("System.Text.Json", "JsonSerializerOptions") => SerializerParameter.Options,
                _ => SerializerParameter.Other
            };
        }

        public SerializerParameter GetGenericInstantiation(SerializerParameter genericType, ImmutableArray<SerializerParameter> typeArguments) =>
            genericType == SerializerParameter.OpenTypeInfo && typeArguments.Length == 1 ? SerializerParameter.Metadata : SerializerParameter.Other;
        public SerializerParameter GetModifiedType(SerializerParameter modifier, SerializerParameter unmodifiedType, bool isRequired) => unmodifiedType;
        public SerializerParameter GetArrayType(SerializerParameter elementType, ArrayShape shape) => SerializerParameter.Other;
        public SerializerParameter GetByReferenceType(SerializerParameter elementType) => SerializerParameter.Other;
        public SerializerParameter GetFunctionPointerType(MethodSignature<SerializerParameter> signature) => SerializerParameter.Other;
        public SerializerParameter GetGenericMethodParameter(object? genericContext, int index) => SerializerParameter.Other;
        public SerializerParameter GetGenericTypeParameter(object? genericContext, int index) => SerializerParameter.Other;
        public SerializerParameter GetPinnedType(SerializerParameter elementType) => SerializerParameter.Other;
        public SerializerParameter GetPointerType(SerializerParameter elementType) => SerializerParameter.Other;
        public SerializerParameter GetPrimitiveType(PrimitiveTypeCode typeCode) => SerializerParameter.Other;
        public SerializerParameter GetSZArrayType(SerializerParameter elementType) => SerializerParameter.Other;
        public SerializerParameter GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) => SerializerParameter.Other;
        public SerializerParameter GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) =>
            reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);
    }

    private static bool IsAssemblyMetadata(MetadataReader metadata, CustomAttribute attribute, string expectedKey, string expectedValue)
    {
        if (attribute.Constructor.Kind != HandleKind.MemberReference) return false;
        MemberReference constructor = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
        if (constructor.Parent.Kind != HandleKind.TypeReference) return false;
        TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
        if (metadata.GetString(type.Namespace) != "System.Reflection" ||
            metadata.GetString(type.Name) != "AssemblyMetadataAttribute")
        {
            return false;
        }
        BlobReader value = metadata.GetBlobReader(attribute.Value);
        if (value.ReadUInt16() != 1) return false;
        string? key = value.ReadSerializedString();
        string? actual = value.ReadSerializedString();
        return string.Equals(key, expectedKey, StringComparison.Ordinal) &&
            string.Equals(actual, expectedValue, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsFriendAttribute(MetadataReader metadata, CustomAttribute attribute)
    {
        if (attribute.Constructor.Kind != HandleKind.MemberReference) return false;
        MemberReference constructor = metadata.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
        if (constructor.Parent.Kind != HandleKind.TypeReference) return false;
        TypeReference type = metadata.GetTypeReference((TypeReferenceHandle)constructor.Parent);
        return metadata.GetString(type.Namespace) == "System.Runtime.CompilerServices" &&
            metadata.GetString(type.Name) == "InternalsVisibleToAttribute";
    }

    private static string FriendName(MetadataReader metadata, CustomAttribute attribute)
    {
        BlobReader value = metadata.GetBlobReader(attribute.Value);
        if (value.ReadUInt16() != 1) throw new InvalidDataException("Invalid assembly friendship.");
        return value.ReadSerializedString() ?? throw new InvalidDataException("Missing assembly friendship.");
    }
}
