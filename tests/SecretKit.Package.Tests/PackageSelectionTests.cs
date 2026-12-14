using System.IO.Compression;
using System.Text.Json;
using System.Xml.Linq;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

public sealed partial class PackageSelectionTests
{
    [Test]
    public async Task PublicPreviewSelectsOnlyTheFiveAuthorizedPrereleaseArchives()
    {
        using var fixture = new CandidateFixture();
        const string version = "0.1.0-preview.2";
        foreach (string id in LocalPackageCandidate.PackageIds)
            fixture.Archive(directory: fixture.SelectedDirectory, id, version);
        var selected = PackageCandidate.Select(fixture.Root, version, directory: fixture.SelectedDirectory,
            policy: ReleaseProfile.Preview);
        await Assert.That(selected.Version).IsEqualTo(version);
        await Assert.That(() => PackageCandidate.Select(fixture.Root, version, directory: fixture.SelectedDirectory))
            .Throws<InvalidOperationException>();
        await Assert.That(() => selected.ArchivePath("SecretKit.AzureKeyVault")).Throws<InvalidOperationException>();
        fixture.Archive(directory: fixture.SelectedDirectory, id: "SecretKit.AzureKeyVault", version);
        await Assert.That(() => PackageCandidate.Select(fixture.Root, version, directory: fixture.SelectedDirectory,
            policy: ReleaseProfile.Preview)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task SelectedPackagesContainTheirOwnReadmeLicenseNoticesAndDocumentation()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        byte[] rootNotices = await File.ReadAllBytesAsync(Path.Combine(root, "THIRD-PARTY-NOTICES.md"));
        foreach (string package in PackageCandidate.PackageIds)
        {
            using ZipArchive archive = ZipFile.OpenRead(candidate.ArchivePath(package));
            ZipArchiveEntry? entry = archive.GetEntry("README.md");
            await Assert.That(entry is not null).IsTrue();
            await Assert.That(archive.Entries.Count(item => item.FullName == "README.md")).IsEqualTo(1);
            using var reader = new StreamReader(entry!.Open());
            await Assert.That(await reader.ReadLineAsync()).IsEqualTo($"# {package}");
            ZipArchiveEntry? noticesEntry = archive.GetEntry("THIRD-PARTY-NOTICES.md");
            await Assert.That(noticesEntry is { Length: > 0 }).IsTrue();
            using Stream notices = noticesEntry!.Open();
            using var packedNotices = new MemoryStream();
            await notices.CopyToAsync(packedNotices);
            await Assert.That(rootNotices.AsSpan().SequenceEqual(packedNotices.ToArray())).IsTrue().Because(package);
            using Stream manifest = archive.GetEntry($"{package}.nuspec")!.Open();
            XDocument metadata = XDocument.Load(manifest);
            XNamespace ns = metadata.Root!.Name.Namespace;
            XElement license = metadata.Root.Element(ns + "metadata")!.Element(ns + "license")!;
            await Assert.That(license.Attribute("type")!.Value).IsEqualTo("expression");
            await Assert.That(license.Value).IsEqualTo("MIT");
            await Assert.That(metadata.Descendants(ns + "dependency")
                .Any(dependency => BuildOnlyDependencies.Contains((string?)dependency.Attribute("id"),
                    StringComparer.OrdinalIgnoreCase))).IsFalse().Because(package);
            await PackageInstallTests.VerifyXmlDocumentationAsync(archive, package);
        }
    }

    private static readonly string[] BuildOnlyDependencies =
        [PublicApiAnalyzerPackage, "Microsoft.NET.ILLink.Tasks", "Microsoft.Sbom.Targets"];

    [Test]
    public async Task SelectedPackagesEmbedValidSpdxSbomWithoutLeakingBuildTooling()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        foreach (string package in PackageCandidate.PackageIds)
        {
            byte[] packageBytes = await File.ReadAllBytesAsync(candidate.ArchivePath(package));
            ArchiveContent archive = PackageArchive.Read(packageBytes);
            SbomManifest.Verify(archive, id: package, candidate.Version);
        }
    }

    [Test]
    public async Task ExplicitNonDefaultCandidateIgnoresStaleDefaultDirectory()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.DefaultDirectory, version: "0.1.0-preview.1");
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        var candidate = PackageCandidate.Select(fixture.Root, version: "0.1.0-preview.2", directory: fixture.SelectedDirectory);
        await Assert.That(candidate.Version).IsEqualTo("0.1.0-preview.2");
        await Assert.That(candidate.Directory).IsEqualTo(fixture.SelectedDirectory);
    }

    [Test]
    public async Task AbsentVersionDerivesOnlyCompleteSelectedFamily()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        await Assert.That(PackageCandidate.Select(fixture.Root, directory: fixture.SelectedDirectory).Version)
            .IsEqualTo("0.1.0-preview.2");
    }

    [Test]
    [Arguments("missing")]
    [Arguments("mixed")]
    [Arguments("ambiguous")]
    [Arguments("mismatch")]
    [Arguments("duplicate")]
    public async Task InvalidFamilyFailsClosed(string defect)
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        string core = Path.Combine(fixture.SelectedDirectory, "SecretKit.Core.0.1.0-preview.2.nupkg");
        if (defect == "missing") File.Delete(core);
        if (defect == "mixed")
        {
            File.Delete(core);
            fixture.Archive(directory: fixture.SelectedDirectory, id: "SecretKit.Core", version: "0.1.0-preview.1");
        }
        if (defect == "ambiguous") fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.3");
        if (defect == "mismatch") fixture.Archive(directory: fixture.SelectedDirectory, id: "SecretKit.Core", version: "0.1.0-preview.2",
            metadataVersion: "0.1.0-preview.3");
        if (defect == "duplicate") File.Copy(sourceFileName: core, destFileName: Path.Combine(fixture.SelectedDirectory, "duplicate.nupkg"));
        await Assert.That(() => PackageCandidate.Select(fixture.Root, directory: fixture.SelectedDirectory))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("latest")]
    [Arguments("0.1.0-preview.2;Injected=true")]
    [Arguments("01.1.0")]
    [Arguments("")]
    public async Task InvalidVersionFailsClosed(string version)
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        await Assert.That(() => PackageCandidate.Select(fixture.Root, version, directory: fixture.SelectedDirectory))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task MissingDirectoryFailsWithoutDefaultFallback()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.DefaultDirectory, version: "0.1.0-preview.1");
        await Assert.That(() => PackageCandidate.Select(fixture.Root, directory: Path.Combine(fixture.Root, "absent")))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("")]
    [Arguments("candidate;Injected=true")]
    [Arguments("candidate\n")]
    public async Task InvalidDirectoryInputFailsClosed(string directory)
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.DefaultDirectory, version: "0.1.0-preview.1");
        await Assert.That(() => PackageCandidate.Select(fixture.Root, directory: directory))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task OversizedInputsFailClosed()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        await Assert.That(() => PackageCandidate.Select(fixture.Root, version: new string('1', 101), directory: fixture.SelectedDirectory))
            .Throws<InvalidOperationException>();
        await Assert.That(() => PackageCandidate.Select(fixture.Root, directory: new string('a', 4097)))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ConsumerArgumentsBindVersionSourceAndFreshIsolatedPaths()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        var candidate = PackageCandidate.Select(fixture.Root, version: "0.1.0-preview.2", directory: fixture.SelectedDirectory);
        string first = Path.Combine(fixture.Root, "first-consumer");
        string second = Path.Combine(fixture.Root, "second-consumer");
        var installations = new[] { candidate.PrepareConsumer(first), candidate.PrepareConsumer(second) };
        foreach (var installation in installations)
        {
            await Assert.That(installation.Properties.Contains("-p:SecretKitCandidateVersion=0.1.0-preview.2")).IsTrue();
            await Assert.That(installation.Properties.Contains($"-p:RestorePackagesPath={installation.Packages}")).IsTrue();
            await Assert.That(installation.Properties.Contains($"-p:BaseIntermediateOutputPath={installation.Intermediate}")).IsTrue();
            await Assert.That(installation.Properties.Contains($"-p:MSBuildProjectExtensionsPath={installation.Intermediate}")).IsTrue();
            await Assert.That(installation.Properties.Contains($"-p:BaseOutputPath={installation.Binary}")).IsTrue();
            await Assert.That(Directory.EnumerateFileSystemEntries(installation.Packages).Any()).IsFalse();
            XElement configuration = XDocument.Load(installation.Configuration).Root!;
            await Assert.That(configuration.Element("packageSources")!.Elements("add")
                .Single(source => (string?)source.Attribute("key") == "candidate").Attribute("value")!.Value)
                .IsEqualTo(fixture.SelectedDirectory);
            await Assert.That(configuration.Element("packageSourceMapping")!.Elements("packageSource")
                .Single(source => (string?)source.Attribute("key") == "candidate").Element("package")!.Attribute("pattern")!.Value)
                .IsEqualTo("SecretKit.*");
            await Assert.That(configuration.Element("packageSources")!.Elements("add")
                .Single(source => (string?)source.Attribute("key") == "nuget.org").Attribute("value")!.Value)
                .IsEqualTo("https://api.nuget.org/v3/index.json");
        }
        await Assert.That(installations[0].Packages == installations[1].Packages).IsFalse();
        await Assert.That(() => candidate.PrepareConsumer(first)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("unchanged")]
    [Arguments("substituted")]
    [Arguments("timestamp-only")]
    public async Task OriginalRestoredArchiveBytesMustMatchSelectedFamily(string change)
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        var candidate = PackageCandidate.Select(fixture.Root, version: "0.1.0-preview.2", directory: fixture.SelectedDirectory);
        string cache = Path.Combine(fixture.Root, "stale-cache");
        var libraries = new Dictionary<string, object>();
        foreach (string id in PackageCandidate.PackageIds)
        {
            string relative = $"{id.ToLowerInvariant()}/0.1.0-preview.2";
            string destination = Path.Combine(cache, relative);
            Directory.CreateDirectory(destination);
            File.Copy(sourceFileName: Path.Combine(fixture.SelectedDirectory, $"{id}.0.1.0-preview.2.nupkg"),
                destFileName: Path.Combine(destination, $"{id.ToLowerInvariant()}.0.1.0-preview.2.nupkg"));
            libraries.Add($"{id}/0.1.0-preview.2", new { type = "package", path = relative });
        }
        string assets = Path.Combine(fixture.Root, "project.assets.json");
        File.WriteAllText(path: assets, contents: JsonSerializer.Serialize(new
        {
            libraries,
            packageFolders = new Dictionary<string, object> { [cache] = new { } }
        }));
        if (change != "unchanged")
        {
            string restored = Path.Combine(cache, "secretkit.core", "0.1.0-preview.2", "secretkit.core.0.1.0-preview.2.nupkg");
            if (change == "timestamp-only")
            {
                using ZipArchive archive = ZipFile.Open(restored, ZipArchiveMode.Update);
                foreach (ZipArchiveEntry entry in archive.Entries)
                    entry.LastWriteTime = new DateTimeOffset(year: 2020, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
            }
            else
            {
                fixture.Archive(directory: fixture.Root, id: "SecretKit.Core", version: "0.1.0-preview.2", marker: "stale-different-bytes");
                File.Copy(sourceFileName: Path.Combine(fixture.Root, "SecretKit.Core.0.1.0-preview.2.nupkg"), destFileName: restored, overwrite: true);
            }
            await Assert.That(() => candidate.VerifyRestored(assetsPath: assets, packagesPath: cache)).Throws<InvalidOperationException>();
        }
        else candidate.VerifyRestored(assetsPath: assets, packagesPath: cache);
    }

    [Test]
    [Arguments("missing")]
    [Arguments("version")]
    [Arguments("path")]
    [Arguments("project")]
    [Arguments("cache")]
    [Arguments("archive")]
    public async Task IncompleteOrSubstitutedAssetsFailClosed(string defect)
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.2");
        var candidate = PackageCandidate.Select(fixture.Root, version: "0.1.0-preview.2", directory: fixture.SelectedDirectory);
        string cache = Path.Combine(fixture.Root, "cache");
        var libraries = new Dictionary<string, object>();
        foreach (string id in PackageCandidate.PackageIds)
        {
            string relative = $"{id.ToLowerInvariant()}/0.1.0-preview.2";
            string destination = Path.Combine(cache, relative);
            Directory.CreateDirectory(destination);
            string original = Path.Combine(destination, $"{id.ToLowerInvariant()}.0.1.0-preview.2.nupkg");
            File.Copy(sourceFileName: candidate.ArchivePath(id), destFileName: original);
            bool changed = id == "SecretKit.Core";
            if (changed && defect == "missing") continue;
            if (changed && defect == "archive") File.Delete(original);
            libraries.Add($"{id}/{(changed && defect == "version" ? "0.1.0-preview.1" : "0.1.0-preview.2")}",
                new
                {
                    type = changed && defect == "project" ? "project" : "package",
                    path = changed && defect == "path" ? "../foreign" : relative
                });
        }
        string assets = Path.Combine(fixture.Root, "project.assets.json");
        File.WriteAllText(path: assets, contents: JsonSerializer.Serialize(new
        {
            libraries,
            packageFolders = new Dictionary<string, object>
            {
                [defect == "cache" ? fixture.SelectedDirectory : cache] = new { }
            }
        }));
        await Assert.That(() => candidate.VerifyRestored(assetsPath: assets, packagesPath: cache)).Throws<InvalidOperationException>();
    }

    internal sealed class CandidateFixture : IDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(), "secretkit-selection-" + Guid.NewGuid().ToString("N"));
        internal string DefaultDirectory => Path.Combine(Root, "artifacts", "packages");
        internal string SelectedDirectory => Path.Combine(Root, "candidate");

        internal void Family(string directory, string version)
        {
            foreach (string id in PackageCandidate.PackageIds) Archive(directory, id, version);
        }

        internal void Archive(string directory, string id, string version, string? metadataVersion = null,
            string marker = "selected-original-bytes")
        {
            Directory.CreateDirectory(directory);
            string path = Path.Combine(directory, $"{id}.{version}.nupkg");
            File.Delete(path);
            using ZipArchive archive = ZipFile.Open(path, ZipArchiveMode.Create);
            using (var writer = new StreamWriter(archive.CreateEntry($"{id}.nuspec").Open()))
                new XDocument(new XElement("package", new XElement("metadata",
                    new XElement("id", id), new XElement("version", metadataVersion ?? version)))).Save(writer);
            using var content = new StreamWriter(archive.CreateEntry("marker").Open());
            content.Write(marker);
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
