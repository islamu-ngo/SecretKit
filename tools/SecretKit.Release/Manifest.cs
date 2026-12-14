using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace SecretKit.Release;

public sealed record FileDigest(string File, string Sha256);
public sealed record PackageRecord(string Id, string File, string Sha256);
public sealed record GateRecord(string Kind, string File, string Sha256);
public sealed record NativeOperation(string Provider, string Operation, string Variant, string Scope, string Depth)
{
    [JsonIgnore]
    public string Key => $"{Provider}/{Operation}/{Uri.EscapeDataString(Variant)}/{Scope}/{Depth}";
}
public sealed record ProviderScope(string Label, string Provider, string Deployment, string ApiVersion,
    string RuntimeIdentity, string ObserverIdentity, string SetupIdentity, string DeniedIdentity,
    string AdministrativeIdentity);
public sealed record ReleaseScope(string Version, string SourceCommit, string[] PackageIds,
    NativeOperation[] NativeOperations, string[] Platforms, FileDigest[] Inventories, string Policy,
    ProviderScope[] ProviderScopes);
public sealed record GateEvidence(string Kind, string Status, string Version, string SourceCommit,
    string ScopeSha256, string[] PackageIds, string[] Checks, FileDigest Record);
public sealed record ReleaseManifest(int SchemaVersion, string Family, string Version, string SourceCommit,
    string Repository, long SourceRunId, string Publisher, string Owner, string Prefix,
    string Environment, string NoticesSha256, FileDigest Scope, PackageRecord[] Packages, GateRecord[] Gates, string Policy);
public sealed record Approval(string ManifestSha256, string SourceCommit, string Version, long SourceRunId,
    long ArtifactId, string ArtifactDigest, string ScopeSha256, string Publisher, string Owner,
    string RepositoryCertificateSha256, string JournalHead, string EvidenceSha256);

public sealed class VerifiedRelease
{
    internal VerifiedRelease(ReleaseManifest manifest, string manifestSha256, IReadOnlyDictionary<string, byte[]> packages)
    {
        Manifest = manifest;
        ManifestSha256 = manifestSha256;
        Packages = packages;
        Originals = manifest.Packages.ToFrozenDictionary(p => p.Id, StringComparer.Ordinal);
    }

    public ReleaseManifest Manifest { get; }
    public string ManifestSha256 { get; }
    public IReadOnlyDictionary<string, byte[]> Packages { get; }
    internal IReadOnlyDictionary<string, PackageRecord> Originals { get; }
}

public static partial class Manifest
{
    public const string Repository = "https://github.com/islamu-ngo/SecretKit";
    public const string RepositoryName = "islamu-ngo/SecretKit";
    internal const string PublicationEnvironment = "nuget-release";
    public static IReadOnlyList<string> PackageIds { get; } = Array.AsReadOnly(new[]
    {
        "SecretKit.Core", "SecretKit.Infisical", "SecretKit.AzureKeyVault",
        "SecretKit.Extensions.Configuration", "SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical",
        "SecretKit.Infisical.Management", "SecretKit.AzureKeyVault.Management", "SecretKit.Extensions.Hosting.AzureKeyVault"
    });
    public static IReadOnlyList<string> GateKinds { get; } = Array.AsReadOnly(new[]
    {
        "native-operations", "live-conformance", "compatibility-install", "provenance", "notices",
        "namespace-rights", "publisher-rights", "oidc-registration", "protected-environment"
    });
    public static JsonSerializerOptions JsonOptions { get; } = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        WriteIndented = true,
        MaxDepth = 32
    };

    public static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static bool IsHash(string value) => value is not null && HashPattern().IsMatch(value);

    public static T Parse<T>(byte[] bytes, int maximumBytes = 4 * 1024 * 1024)
    {
        Guard.Require(maximumBytes is > 0 and <= EvidenceLimits.RecordBytes &&
            bytes.Length > 0 && bytes.Length <= maximumBytes, "json-size");
        try
        {
            using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 });
            RejectDuplicateProperties(document.RootElement);
            return JsonSerializer.Deserialize<T>(bytes, JsonOptions) ?? throw new ReleaseException("json-null");
        }
        catch (JsonException)
        {
            throw new ReleaseException("json-contract");
        }
    }

    public static VerifiedRelease Verify(string directory, Approval approval, IndependentEvidence independent)
    {
        byte[] manifestBytes = ReadFile(directory, "manifest.json", 4 * 1024 * 1024);
        ReleaseManifest manifest = Parse<ReleaseManifest>(manifestBytes);
        Guard.Require(manifest.SchemaVersion == 3, "release-schema");
        Guard.Require(IsHash(approval.ManifestSha256) && Hash(manifestBytes) == approval.ManifestSha256,
            "manifest-approval");
        Guard.Require(manifest.Version == approval.Version, "family-version");
        Guard.Require(manifest.SourceCommit == approval.SourceCommit, "source-approval");
        Guard.Require(manifest.SourceRunId == approval.SourceRunId && approval.ArtifactId > 0 &&
            IsHash(approval.ArtifactDigest), "artifact-approval");
        Guard.Require(manifest.Publisher == approval.Publisher && manifest.Owner == approval.Owner &&
            IsHash(approval.RepositoryCertificateSha256), "publisher-approval");
        Guard.Require(manifest.Scope.Sha256 == approval.ScopeSha256, "scope-approval");
        Guard.Require(IsHash(approval.EvidenceSha256) && independent.IndexSha256 == approval.EvidenceSha256,
            "independent-evidence-approval");
        Program.VerifyArtifactMetadata(independent.Directory, approval);
        return new(manifest, approval.ManifestSha256, VerifyContent(directory, manifest, independent, candidate: false));
    }

    // Content consistency only: this route cannot construct a VerifiedRelease,
    // open a journal, assign the final artifact ID or grant publication authority.
    public static void CheckCandidate(string directory, IndependentEvidence independent)
    {
        ReleaseManifest manifest = Parse<ReleaseManifest>(ReadFile(directory, "manifest.json", 4 * 1024 * 1024));
        _ = VerifyContent(directory, manifest, independent, candidate: true);
    }

    internal static ReleaseScope ReadScope(string directory, ReleaseManifest manifest)
    {
        Guard.Require(manifest.SchemaVersion == 3, "release-schema");
        Guard.Require(manifest.Family == "SecretKit" && ValidVersion(manifest.Policy, manifest.Version), "family-version");
        Guard.Require(CommitPattern().IsMatch(manifest.SourceCommit) && manifest.Repository == Repository &&
            manifest.SourceRunId > 0, "source-binding");
        Guard.Require(manifest.Environment == PublicationEnvironment && manifest.Prefix == "SecretKit." &&
            SafeIdentity(manifest.Publisher) && SafeIdentity(manifest.Owner) &&
            IsHash(manifest.NoticesSha256), "publisher-binding");
        IReadOnlyList<string> packageIds = ReleaseProfile.PackageIds(manifest.Policy);
        ExactSet(manifest.Packages.Select(p => p.Id), packageIds, "package-family");
        ReleaseScope scope = Parse<ReleaseScope>(ReadDigest(directory, manifest.Scope));
        Guard.Require(scope.Version == manifest.Version && scope.SourceCommit == manifest.SourceCommit &&
            scope.Policy == manifest.Policy, "scope-binding");
        ExactSet(scope.PackageIds, packageIds, "scope-family");
        ExactSet(scope.Platforms, GateSemantics.Platforms, "platform-coverage");
        Guard.Require(scope.ProviderScopes.Length is > 0 and <= 64 &&
            scope.ProviderScopes.All(s => SafeLabel(s.Label) && s.Provider is "Infisical" or "AzureKeyVault" &&
                SafeLabel(s.Deployment) && SafeLabel(s.ApiVersion) && ValidScopeIdentities(s)) &&
            scope.ProviderScopes.Select(s => s.Label).Distinct().Count() == scope.ProviderScopes.Length, "provider-scope");
        Guard.Require(scope.NativeOperations.Length is > 0 and <= 65536 &&
            scope.NativeOperations.All(o => SafeLabel(o.Operation) && SafeLabel(o.Scope) &&
                o.Depth == "complete" && scope.ProviderScopes.Any(s => s.Label == o.Scope && s.Provider == o.Provider)),
            "native-scope");
        ExactSet(scope.ProviderScopes.Select(s => s.Label),
            scope.NativeOperations.Select(o => o.Scope).Distinct(), "unused-provider-scope");
        return scope;
    }

    internal static bool ValidVersion(string policy, string version) =>
        VersionPattern().IsMatch(version) && (policy != ReleaseProfile.Preview || version.Contains('-'));

    internal static AdmissionInventory[] ValidateSelection(string directory, ReleaseScope scope)
    {
        AdmissionInventory[] inventories = ReleaseProfile.ReadInventories(directory, scope);
        foreach (AdmissionInventory inventory in inventories)
        {
            foreach (ProviderScope providerScope in scope.ProviderScopes.Where(s => s.Provider == inventory.Provider))
                ExactSet(scope.NativeOperations.Where(o => o.Scope == providerScope.Label).Select(o => o.Key),
                    inventory.Operations.SelectMany(o => o.Variants.Select(v =>
                        new NativeOperation(inventory.Provider, o.Id, v, providerScope.Label, "complete").Key)),
                    "inventory-scope");
        }
        return inventories;
    }

    private static IReadOnlyDictionary<string, byte[]> VerifyContent(string directory, ReleaseManifest manifest,
        IndependentEvidence independent, bool candidate)
    {
        Guard.Require(Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar) !=
            Path.GetFullPath(independent.Directory).TrimEnd(Path.DirectorySeparatorChar), "independent-evidence-directory");
        ExactSet(manifest.Gates.Select(g => g.Kind), GateKinds, "gate-coverage");
        ReleaseScope scope = ReadScope(directory, manifest);
        DateTimeOffset runCreatedAt = independent.Validate(manifest, scope, candidate);
        // Only independently fetched source defines the allowed native operations.
        AdmissionInventory[] inventories = ValidateSelection(independent.Directory, scope);
        foreach (FileDigest file in scope.Inventories) _ = ReadDigest(directory, file);
        foreach (GateRecord gate in manifest.Gates)
        {
            GateEvidence evidence = Parse<GateEvidence>(ReadDigest(directory, new(gate.File, gate.Sha256)));
            Guard.Require(evidence.Kind == gate.Kind && evidence.Status == "passed" &&
                evidence.SourceCommit == manifest.SourceCommit && evidence.Version == manifest.Version &&
                evidence.ScopeSha256 == manifest.Scope.Sha256, "gate-binding");
            ExactSet(evidence.PackageIds, scope.PackageIds, "gate-family");
            IEnumerable<string> expected = gate.Kind switch
            {
                "native-operations" or "live-conformance" => scope.NativeOperations.Select(o => o.Key),
                "compatibility-install" => scope.Platforms,
                "namespace-rights" => [.. scope.PackageIds, manifest.Prefix],
                "publisher-rights" => [$"publisher:{manifest.Publisher}", $"owner:{manifest.Owner}"],
                "oidc-registration" => [$"{RepositoryName}/publish.yml/{PublicationEnvironment}", "https://www.nuget.org"],
                "protected-environment" => [PublicationEnvironment, "required-reviewers", "prevent-self-review", "main-only"],
                "provenance" => [manifest.SourceCommit, .. manifest.Packages.Select(p => p.Sha256)],
                "notices" => [manifest.NoticesSha256],
                _ => throw new ReleaseException("gate-kind")
            };
            ExactSet(evidence.Checks, expected, "gate-checks");
            GateSemantics.Validate(Parse<SemanticGateRecord>(ReadDigest(directory, evidence.Record), EvidenceLimits.RecordBytes),
                evidence, manifest, scope, inventories, independent, runCreatedAt);
        }

        var packages = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (PackageRecord package in manifest.Packages)
        {
            Guard.Require(package.File == $"{package.Id}.{manifest.Version}.nupkg", "package-file");
            byte[] bytes = ReadDigest(directory, new(package.File, package.Sha256));
            ArchiveContent archive = PackageArchive.Read(bytes);
            Guard.Require(!archive.HasSignature, "local-package-must-be-unsigned");
            VerifyMetadata(archive, package.Id, manifest);
            packages.Add(package.Id, bytes);
        }

        ExactSet(Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
            .Where(path => path.EndsWith(".nupkg", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".snupkg", StringComparison.OrdinalIgnoreCase))
            .Select(Path.GetFileName).Select(name => name!), manifest.Packages.Select(p => p.File), "artifact-family");
        return packages;
    }

    public static byte[] ReadDigest(string directory, FileDigest file)
    {
        Guard.Require(IsHash(file.Sha256), "file-hash-format");
        byte[] bytes = ReadFile(directory, file.File, PackageArchive.MaximumBytes);
        Guard.Require(Hash(bytes) == file.Sha256, "file-hash");
        return bytes;
    }

    public static byte[] ReadFile(string directory, string name, int maximum)
    {
        Guard.Require(FilePattern().IsMatch(name) && name is not "." and not "..", "file-path");
        return ReadLocalFile(Path.Combine(Path.GetFullPath(directory), name), maximum);
    }

    // SourceLink has already confined document paths. SDK-generated filenames
    // are not distribution artifact names, but retain identical link/size guards.
    internal static byte[] ReadLocalFile(string path, int maximum)
    {
        var info = new FileInfo(Path.GetFullPath(path));
        for (DirectoryInfo? part = info.Directory; part is not null; part = part.Parent)
        {
            Guard.Require((part.Attributes & FileAttributes.ReparsePoint) == 0, "directory-link");
        }

        Guard.Require(info.Exists && (info.Attributes & FileAttributes.ReparsePoint) == 0 &&
            info.Length is > 0 && info.Length <= maximum, "file-missing-or-size");
        using var stream = new FileStream(info.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        Guard.Require(stream.Length == info.Length, "file-changed");
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    public static void ExactSet(IEnumerable<string> actual, IEnumerable<string> expected, string code)
    {
        string[] values = actual.ToArray();
        string[] wanted = expected.ToArray();
        Guard.Require(values.Length == values.Distinct(StringComparer.Ordinal).Count() &&
            values.Order(StringComparer.Ordinal).SequenceEqual(wanted.Order(StringComparer.Ordinal)), code);
    }

    internal static void VerifyMetadata(ArchiveContent archive, string id, ReleaseManifest manifest)
    {
        Guard.Require(archive.Files.ContainsKey(id + ".nuspec") &&
            archive.Files.Keys.Count(key => key.EndsWith(".nuspec", StringComparison.OrdinalIgnoreCase)) == 1,
            "nuspec-file");
        using var stream = new MemoryStream(archive.Files[id + ".nuspec"]);
        using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 1024 * 1024
        });
        XDocument document = XDocument.Load(reader);
        XElement root = document.Root ?? throw new ReleaseException("nuspec-root");
        XNamespace ns = root.Name.Namespace;
        Guard.Require(root.Elements(ns + "metadata").Count() == 1, "nuspec-metadata-count");
        XElement metadata = root.Element(ns + "metadata") ?? throw new ReleaseException("nuspec-metadata");
        Guard.Require(new[] { "id", "version", "repository", "license" }.All(name =>
            metadata.Elements(ns + name).Count() == 1), "nuspec-duplicate-field");
        Guard.Require(root.Name.LocalName == "package" && metadata.Element(ns + "id")?.Value == id &&
            metadata.Element(ns + "version")?.Value == manifest.Version, "nuspec-identity");
        XElement? repository = metadata.Element(ns + "repository");
        Guard.Require(repository?.Attribute("type")?.Value == "git" &&
            repository.Attribute("url")?.Value == Repository &&
            repository.Attribute("commit")?.Value == manifest.SourceCommit, "nuspec-source");
        Guard.Require(metadata.Element(ns + "license")?.Value == "MIT" &&
            metadata.Element(ns + "license")?.Attribute("type")?.Value == "expression" &&
            archive.Files.ContainsKey("README.md") &&
            archive.Files.TryGetValue("THIRD-PARTY-NOTICES.md", out byte[]? notices) &&
            Hash(notices) == manifest.NoticesSha256, "package-notices");
        SbomManifest.Verify(archive, id, manifest.Version);
    }

    private static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                Guard.Require(names.Add(property.Name), "json-duplicate-property");
                RejectDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement child in element.EnumerateArray())
            {
                RejectDuplicateProperties(child);
            }
        }
    }

    internal static bool SafeIdentity(string value) => IdentityPattern().IsMatch(value);
    internal static bool ValidScopeIdentities(ProviderScope scope)
    {
        string[] identities = [scope.RuntimeIdentity, scope.ObserverIdentity, scope.SetupIdentity,
            scope.DeniedIdentity, scope.AdministrativeIdentity];
        return identities.All(SafeLabel) && identities.Distinct(StringComparer.Ordinal).Count() == 5;
    }

    internal static bool SafeLabel(string value) => value.Length is > 0 and <= 200 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or ':');
    [GeneratedRegex(@"^[0-9a-f]{64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex HashPattern();
    [GeneratedRegex(@"^[0-9a-f]{40}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CommitPattern();
    [GeneratedRegex(@"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-z][a-z0-9-]*(\.(0|[1-9][0-9]*|[a-z][a-z0-9-]*))*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,180}\z", RegexOptions.CultureInvariant)]
    private static partial Regex FilePattern();
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}\z", RegexOptions.CultureInvariant)]
    private static partial Regex IdentityPattern();
}
