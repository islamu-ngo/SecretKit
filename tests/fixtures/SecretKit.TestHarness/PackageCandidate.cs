using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.TestFixtures;

public sealed class PackageCandidate
{
    public static readonly string[] PackageIds =
    [
        "SecretKit.Core", "SecretKit.Infisical", "SecretKit.AzureKeyVault",
        "SecretKit.Extensions.Configuration", "SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical",
        "SecretKit.Infisical.Management", "SecretKit.AzureKeyVault.Management", "SecretKit.Extensions.Hosting.AzureKeyVault"
    ];

    private readonly IReadOnlyDictionary<string, byte[]> _hashes;
    private readonly string _root;

    private PackageCandidate(string root, string directory, string version, string policy,
        IReadOnlyDictionary<string, byte[]> hashes)
    {
        _root = root;
        Directory = directory;
        Version = version;
        Policy = policy;
        _hashes = hashes;
    }

    public string Directory { get; }
    public string Version { get; }
    public string Policy { get; }
    public IReadOnlyList<string> SelectedIds => ReleaseProfile.PackageIds(Policy);

    public static PackageCandidate FromEnvironment(string root)
    {
        string? policy = Environment.GetEnvironmentVariable("SECRETKIT_PUBLIC_INSTALL_POLICY");
        string? version = Environment.GetEnvironmentVariable("SECRETKIT_CANDIDATE_VERSION");
        string? directory = Environment.GetEnvironmentVariable("SECRETKIT_CANDIDATE_DIRECTORY");
        if (policy is null) return Select(root, version, directory);
        if (directory is null || !Path.IsPathFullyQualified(directory)) throw Failure();
        CandidateInputs inputs = Candidate.ReadInputs(directory);
        ReleaseScope scope = Candidate.ValidateInputs(source: root, directory, inputs);
        if (scope.Policy != policy || scope.Version != version) throw Failure();
        var candidate = Select(root, version, directory, policy);
        candidate.RequireOriginals(inputs.Manifest.Packages);
        return candidate;
    }

    internal void RequireOriginals(PackageRecord[] originals)
    {
        Manifest.ExactSet(actual: originals.Select(p => p.Id), expected: SelectedIds, "installed-family");
        foreach (var original in originals)
            if (original.File != $"{original.Id}.{Version}.nupkg" ||
                Convert.ToHexStringLower(_hashes[original.Id]) != original.Sha256) throw Failure();
    }

    public static PackageCandidate Select(string root, string? version = null, string? directory = null,
        string policy = ReleaseProfile.Complete)
    {
        try
        {
            IReadOnlyList<string> selected = ReleaseProfile.PackageIds(policy);
            if (policy == ReleaseProfile.Preview && (version is null || !version.Contains('-') || directory is null))
                throw Failure();
            if (version is not null) RequireVersion(version);
            directory ??= Path.Combine(root, "artifacts", "packages");
            RequirePath(directory);
            string source = Path.GetFullPath(path: directory, basePath: root);
            if (!System.IO.Directory.Exists(source)) throw Failure();
            // Ordinary pack also emits symbols; only the original installation archives form this family.
            string[] paths = System.IO.Directory.EnumerateFiles(path: source, searchPattern: "*.nupkg").Take(selected.Count + 1).ToArray();
            if (paths.Length != selected.Count) throw Failure();
            var hashes = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (string path in paths)
            {
                if (new FileInfo(path).Length > 64 * 1024 * 1024) throw Failure();
                using ZipArchive archive = ZipFile.OpenRead(path);
                ZipArchiveEntry[] manifests = archive.Entries.Where(entry =>
                    entry.FullName.EndsWith(".nuspec", StringComparison.Ordinal)).Take(2).ToArray();
                if (manifests.Length != 1 || manifests[0].Length > 65536) throw Failure();
                using Stream stream = manifests[0].Open();
                using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Prohibit,
                    XmlResolver = null,
                    MaxCharactersInDocument = 65536
                });
                XDocument manifest = XDocument.Load(reader);
                XElement metadata = manifest.Root?.Element(manifest.Root.Name.Namespace + "metadata") ?? throw Failure();
                XNamespace ns = metadata.Name.Namespace;
                string id = metadata.Element(ns + "id")?.Value ?? throw Failure();
                string declaredVersion = metadata.Element(ns + "version")?.Value ?? throw Failure();
                RequireVersion(declaredVersion);
                version ??= declaredVersion;
                if (!selected.Contains(id, StringComparer.Ordinal) || declaredVersion != version ||
                    Path.GetFileName(path) != $"{id}.{version}.nupkg" || hashes.ContainsKey(id))
                    throw Failure();
                using FileStream original = File.OpenRead(path);
                hashes.Add(id, SHA256.HashData(original));
            }
            if (version is null || selected.Any(id => !hashes.ContainsKey(id))) throw Failure();
            return new PackageCandidate(root, directory: source, version, policy, hashes);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or XmlException)
        {
            throw Failure();
        }
    }

    public string ArchivePath(string id) => _hashes.ContainsKey(id)
        ? Path.Combine(Directory, $"{id}.{Version}.nupkg") : throw Failure();

    public void VerifyLoadedAssemblies(string executable, IReadOnlyCollection<string> expected)
    {
        string directory = Path.GetDirectoryName(executable)!;
        if (!File.Exists(executable)) throw Failure();
        foreach (string id in expected)
        {
            using FileStream package = File.OpenRead(ArchivePath(id));
            if (!SHA256.HashData(package).AsSpan().SequenceEqual(_hashes[id])) throw Failure();
            package.Position = 0;
            using var archive = new ZipArchive(package, ZipArchiveMode.Read);
            using Stream original = archive.GetEntry($"lib/net10.0/{id}.dll")?.Open() ?? throw Failure();
            using FileStream installed = File.OpenRead(Path.Combine(directory, id + ".dll"));
            if (!SHA256.HashData(original).AsSpan().SequenceEqual(SHA256.HashData(installed))) throw Failure();
        }
    }

    public ConsumerInstallation PrepareConsumer(string outputs)
    {
        RequirePath(outputs);
        string packages = Path.Combine(outputs, "packages");
        // Refuse reuse even when a previous cache happens to contain the right version.
        if (System.IO.Directory.Exists(packages) || File.Exists(packages)) throw Failure();
        System.IO.Directory.CreateDirectory(packages);
        string intermediate = Path.Combine(outputs, "obj") + Path.DirectorySeparatorChar;
        string binary = Path.Combine(outputs, "bin") + Path.DirectorySeparatorChar;
        if (System.IO.Directory.Exists(intermediate) || System.IO.Directory.Exists(binary)) throw Failure();
        string configuration = Path.Combine(outputs, "NuGet.Config");
        new XDocument(new XElement("configuration",
            new XElement("packageSources", new XElement("clear"),
                new XElement("add", new XAttribute("key", "candidate"), new XAttribute("value", Directory)),
                new XElement("add", new XAttribute("key", "nuget.org"),
                    new XAttribute("value", "https://api.nuget.org/v3/index.json"))),
            new XElement("packageSourceMapping", new XElement("clear"),
                new XElement("packageSource", new XAttribute("key", "candidate"),
                    new XElement("package", new XAttribute("pattern", "SecretKit.*"))),
                new XElement("packageSource", new XAttribute("key", "nuget.org"),
                    new XElement("package", new XAttribute("pattern", "*")))))).Save(configuration);
        return new ConsumerInstallation
        {
            Configuration = configuration,
            Packages = packages,
            Intermediate = intermediate,
            Binary = binary,
            Properties =
            [
                $"-p:SecretKitCandidateVersion={Version}",
                $"-p:RestorePackagesPath={packages}",
                $"-p:BaseIntermediateOutputPath={intermediate}",
                $"-p:MSBuildProjectExtensionsPath={intermediate}",
                $"-p:BaseOutputPath={binary}"
            ]
        };
    }

    public void VerifyRestored(string assetsPath, string packagesPath) =>
        VerifyRestored(assetsPath, packagesPath, SelectedIds);

    public void VerifyRestored(string assetsPath, string packagesPath, IReadOnlyCollection<string> expectedPackageIds)
    {
        try
        {
            using JsonDocument assets = JsonDocument.Parse(File.ReadAllText(assetsPath));
            JsonProperty[] folders = assets.RootElement.GetProperty("packageFolders").EnumerateObject().ToArray();
            if (folders.Length != 1 ||
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(folders[0].Name)) !=
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(packagesPath))) throw Failure();
            if (Policy == ReleaseProfile.Preview)
                VerifyDependencies(assets.RootElement.GetProperty("libraries"));
            var resolved = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty library in assets.RootElement.GetProperty("libraries").EnumerateObject())
            {
                if (library.Value.GetProperty("type").GetString() != "package") throw Failure();
                if (Policy == ReleaseProfile.Preview && LocalPackageCandidate.Excluded(library.Name)) throw Failure();
                if (!library.Name.StartsWith("SecretKit.", StringComparison.OrdinalIgnoreCase)) continue;
                string[] identity = library.Name.Split('/');
                if (identity.Length != 2 || identity[1] != Version || !_hashes.TryGetValue(identity[0], out byte[]? hash) ||
                    !resolved.Add(identity[0])) throw Failure();
                string relative = $"{identity[0].ToLowerInvariant()}/{Version.ToLowerInvariant()}";
                if (library.Value.GetProperty("path").GetString() != relative) throw Failure();
                string restored = Path.Combine(packagesPath, relative,
                    $"{identity[0].ToLowerInvariant()}.{Version.ToLowerInvariant()}.nupkg");
                using FileStream original = File.OpenRead(restored);
                if (!SHA256.HashData(original).AsSpan().SequenceEqual(hash)) throw Failure();
                using FileStream selected = File.OpenRead(ArchivePath(identity[0]));
                if (!SHA256.HashData(selected).AsSpan().SequenceEqual(hash)) throw Failure();
            }
            if (!resolved.SetEquals(expectedPackageIds)) throw Failure();
            SecretKit.Release.DependencyAudit.RecordInstalledGraph(assetsPath, assets.RootElement);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or
            KeyNotFoundException or ArgumentException)
        {
            throw Failure();
        }
    }

    private void VerifyDependencies(JsonElement libraries)
    {
        // The host and configuration locks cover the preview consumer's two dependency trees.
        var reviewed = new HashSet<(string Identity, string Digest)>();
        foreach (string project in new[] { "SecretKit.Extensions.Hosting.Infisical", "SecretKit.Extensions.Configuration" })
        {
            using var graph = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_root, "src", project, "packages.lock.json")));
            foreach (var dependency in graph.RootElement.GetProperty("dependencies").GetProperty("net10.0").EnumerateObject())
            {
                if (dependency.Value.GetProperty("type").GetString() == "Project" ||
                    dependency.Name is "Microsoft.NET.ILLink.Tasks" or "Microsoft.CodeAnalysis.PublicApiAnalyzers" or "Microsoft.Sbom.Targets")
                    continue;
                string identity = dependency.Name + "/" + dependency.Value.GetProperty("resolved").GetString();
                reviewed.Add((identity, dependency.Value.GetProperty("contentHash").GetString()!));
            }
        }
        foreach (var library in libraries.EnumerateObject())
            if (!library.Name.StartsWith("SecretKit.", StringComparison.Ordinal) &&
                !reviewed.Contains((library.Name, library.Value.GetProperty("sha512").GetString()!))) throw Failure();
    }

    private static void RequireVersion(string version)
    {
        // NuGet-normalized three-part SemVer, without metadata or MSBuild delimiters.
        if (version.Length is 0 or > 100 || !Regex.IsMatch(input: version,
            pattern: @"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?\z",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)) throw Failure();
        int separator = version.IndexOf('-');
        if (separator >= 0 && version[(separator + 1)..].Split('.').Any(identifier =>
            identifier.Length > 1 && identifier[0] == '0' && identifier.All(char.IsAsciiDigit))) throw Failure();
    }

    private static void RequirePath(string path)
    {
        if (path.Length is 0 or > 4096 || path.Any(character => char.IsControl(character) ||
            character is ';' or ',' or '%' or '$')) throw Failure();
    }

    private static InvalidOperationException Failure() =>
        new("Candidate package verification failed; protected diagnostics withheld.");
}

public sealed record ConsumerInstallation
{
    public required string Configuration { get; init; }
    public required string Packages { get; init; }
    public required string Intermediate { get; init; }
    public required string Binary { get; init; }
    public required string[] Properties { get; init; }
}
