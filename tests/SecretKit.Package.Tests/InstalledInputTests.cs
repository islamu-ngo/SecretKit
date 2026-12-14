using System.IO.Compression;
using System.Text.Json;
using System.Xml.Linq;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

// Keep the installed-input controls in the public package verification filter.
public sealed partial class PackageSelectionTests
{
    [Test]
    public async Task NewerFamilyCannotReplaceMissingRequestedVersion()
    {
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: "0.1.0-preview.3");
        await Assert.That(() => PackageCandidate.Select(fixture.Root,
            version: "0.1.0-preview.2", directory: fixture.SelectedDirectory)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task IsolatedLocalRestoreRequiresEachRequestedVersion(bool available)
    {
        const string requested = "0.1.0-preview.2";
        const string newer = "0.1.0-preview.3";
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var fixture = new CandidateFixture();
        fixture.Family(directory: fixture.SelectedDirectory, version: requested);
        var candidate = PackageCandidate.Select(fixture.Root, version: requested, directory: fixture.SelectedDirectory);
        ConsumerInstallation installation = candidate.PrepareConsumer(Path.Combine(fixture.Root, "output"));
        // Exercise NuGet itself against only a local feed. Leave every candidate declaration intact.
        fixture.Family(directory: fixture.SelectedDirectory, version: newer);
        if (!available) File.Delete(candidate.ArchivePath("SecretKit.Core"));
        string overlay = Path.Combine(fixture.Root, "local.targets");
        new XDocument(new XElement("Project", new XElement("ItemGroup", new XElement("PackageReference",
            new XAttribute("Remove", "Microsoft.IdentityModel.JsonWebTokens;Microsoft.Bcl.Cryptography"))))).Save(overlay);
        new XDocument(new XElement("configuration", new XElement("packageSources", new XElement("clear"),
            new XElement("add", new XAttribute("key", "local"), new XAttribute("value", fixture.SelectedDirectory)))))
            .Save(installation.Configuration);
        await PackageInstallTests.Run(root, ["restore", "tests/fixtures/SecretKit.PackageConsumer/SecretKit.PackageConsumer.csproj",
            "--configfile", installation.Configuration, "-p:CustomAfterMicrosoftCommonTargets=" + overlay,
            .. installation.Properties], expectedExitCode: available ? 0 : 1);
        using var assets = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(installation.Intermediate, "project.assets.json")));
        if (available)
        {
            string[] libraries = assets.RootElement.GetProperty("libraries").EnumerateObject().Select(item => item.Name).ToArray();
            await Assert.That(libraries.Order(StringComparer.Ordinal).SequenceEqual(
                PackageCandidate.PackageIds.Select(id => $"{id}/{requested}").Order(StringComparer.Ordinal))).IsTrue();
        }
        else
        {
            await Assert.That(assets.RootElement.GetProperty("logs").EnumerateArray().Any(log =>
                log.GetProperty("code").GetString() == "NU1102" && log.GetProperty("libraryId").GetString() == "SecretKit.Core")).IsTrue();
        }
    }

    [Test]
    public async Task InstalledInputsMatchReviewedSourcesBeforeRestore()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        var scratch = Directory.CreateTempSubdirectory("secretkit-installed-input-");
        try
        {
            ConsumerInstallation installation = candidate.PrepareConsumer(scratch.FullName);
            await new InstalledInputs(root).VerifyAsync(candidate, installation);
            await Assert.That(Directory.EnumerateFileSystemEntries(installation.Packages).Any()).IsFalse();
        }
        finally { scratch.Delete(recursive: true); }
    }

    [Test]
    [Arguments("omit")]
    [Arguments("relink")]
    [Arguments("add")]
    [Arguments("duplicate")]
    [Arguments("replace")]
    [Arguments("same-bytes")]
    [Arguments("version")]
    [Arguments("project")]
    public async Task InstalledInputDriftStopsBeforeRestoreOrExecution(string change)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        var scratch = Directory.CreateTempSubdirectory("secretkit-installed-input-");
        try
        {
            ConsumerInstallation installation = candidate.PrepareConsumer(scratch.FullName);
            const string original = "../../SecretKit.Infisical.Conformance.Tests/Admission/Management/AuditPermissionClient.cs";
            const string link = "Native/Infisical/Management/AuditPermissionClient.cs";
            string overlay = Path.Combine(scratch.FullName, "drift.targets");
            string copy = Path.Combine(scratch.FullName, Path.GetFileName(original));
            var items = new XElement("ItemGroup");
            if (change is "omit" or "replace" or "same-bytes")
                items.Add(new XElement("Compile", new XAttribute("Remove", original)));
            if (change is "replace" or "same-bytes" or "add")
            {
                string path = Path.GetFullPath(path: original, basePath: Path.Combine(root, "tests/fixtures/SecretKit.PackageConsumer"));
                byte[] bytes = File.ReadAllBytes(path);
                if (change == "replace") bytes[0] ^= 1;
                File.WriteAllBytes(copy, bytes);
                items.Add(new XElement("Compile", new XAttribute("Include", copy), new XAttribute("Link", link)));
            }
            if (change == "duplicate") items.Add(new XElement("Compile", new XAttribute("Include", original)));
            if (change == "relink")
                items.Add(new XElement("Compile", new XAttribute("Update", original), new XAttribute("Link", "Wrong.cs")));
            if (change == "version")
                items.Add(new XElement("PackageReference", new XAttribute("Update", "SecretKit.Core"),
                    new XAttribute("Version", candidate.Version)));
            if (change == "project")
                items.Add(new XElement("ProjectReference", new XAttribute("Include", "../../../src/SecretKit.Core/SecretKit.Core.csproj")));
            new XDocument(new XElement("Project", items)).Save(overlay);
            installation = installation with
            {
                Properties = [.. installation.Properties, "-p:CustomAfterMicrosoftCommonTargets=" + overlay]
            };
            await Assert.That(async () => { _ = await InstalledInputs.RestoreAndBuildAsync(root, candidate, installation); })
                .Throws<InvalidDataException>().WithMessage("installed-input-drift");
            await Assert.That(Directory.EnumerateFileSystemEntries(installation.Packages).Any()).IsFalse();
            await Assert.That(Directory.Exists(installation.Binary)).IsFalse();
        }
        finally { scratch.Delete(recursive: true); }
    }

    [Test]
    public async Task InstalledInputCannotChangeBytesBetweenRestoreAndBuild()
    {
        var scratch = Directory.CreateTempSubdirectory("secretkit-installed-bytes-");
        try
        {
            string file = Path.Combine(scratch.FullName, "Original.cs");
            File.WriteAllBytes(file, [1, 2]);
            var input = new InstalledInputs.Original(root: scratch.FullName, file: "Original.cs");
            input.Verify();
            File.WriteAllBytes(file, [2, 1]);
            await Assert.That(input.Verify).Throws<InvalidDataException>().WithMessage("installed-input-drift");
        }
        finally { scratch.Delete(recursive: true); }
    }
}

public sealed class PreviewInputTests
{
    [Test]
    public async Task ReplacedArchiveCannotAuthenticateASubstitutedInstalledAssembly()
    {
        const string version = "0.1.0-preview.2";
        const string id = "SecretKit.Core";
        using var fixture = new PackageSelectionTests.CandidateFixture();
        foreach (string package in LocalPackageCandidate.PackageIds)
            fixture.Archive(directory: fixture.SelectedDirectory, id: package, version);
        var candidate = PackageCandidate.Select(fixture.Root, version, directory: fixture.SelectedDirectory,
            policy: "infisical-free-preview");
        using (var archive = ZipFile.Open(candidate.ArchivePath(id), ZipArchiveMode.Update))
        using (Stream dll = archive.CreateEntry($"lib/net10.0/{id}.dll").Open())
            dll.WriteByte(1);
        string installed = Path.Combine(fixture.Root, id + ".dll");
        File.WriteAllBytes(installed, [1]);
        await Assert.That(() => candidate.VerifyLoadedAssemblies(installed, [id])).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task NativeChildCannotWriteDiagnosticsEvenOnSuccessfulExit()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await Assert.That(async () =>
        {
            _ = await NativeConsumerLauncher.ProcessAsync(root, ["--version"], null, timeout.Token, requireSilence: true);
        }).Throws<InvalidOperationException>().WithMessage("native-unexpected-output");
    }

    [Test]
    [Arguments("unreviewed/1.0")]
    [Arguments("Microsoft.Extensions.Http/10.0.13")]
    public async Task ExtraOrSubstitutedThirdPartyBytesBlockPreviewInstallation(string dependency)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        const string version = "0.1.0-preview.2";
        using var fixture = new PackageSelectionTests.CandidateFixture();
        foreach (string id in LocalPackageCandidate.PackageIds)
            fixture.Archive(directory: fixture.SelectedDirectory, id, version);
        var candidate = PackageCandidate.Select(root, version, directory: fixture.SelectedDirectory,
            policy: "infisical-free-preview");
        string cache = Path.Combine(fixture.Root, "cache");
        string assets = Path.Combine(fixture.Root, "project.assets.json");
        File.WriteAllBytes(assets, JsonSerializer.SerializeToUtf8Bytes(new
        {
            packageFolders = new Dictionary<string, object> { [cache] = new { } },
            libraries = new Dictionary<string, object> { [dependency] = new { type = "package", sha512 = "substitute" } }
        }));
        await Assert.That(() => candidate.VerifyRestored(assetsPath: assets, packagesPath: cache, []))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("clean")]
    [Arguments("compile")]
    [Arguments("project")]
    [Arguments("package")]
    [Arguments("sdk")]
    [Arguments("framework")]
    public async Task EvaluatedPreviewInputsAreClosedBeforeRestore(string change)
    {
        const string policy = "infisical-free-preview";
        const string version = "0.1.0-preview.2";
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var fixture = new PackageSelectionTests.CandidateFixture();
        foreach (string id in LocalPackageCandidate.PackageIds)
            fixture.Archive(directory: fixture.SelectedDirectory, id, version);
        var candidate = PackageCandidate.Select(root, version, directory: fixture.SelectedDirectory, policy);
        var installation = candidate.PrepareConsumer(Path.Combine(fixture.Root, "outputs"));
        string overlay = Path.Combine(fixture.Root, "drift.targets");
        XElement extra = change switch
        {
            "clean" => new XElement("ItemGroup"),
            "sdk" => new XElement("PropertyGroup", new XElement("NETCoreSdkVersion", "11.0.100")),
            "compile" => Item(type: "Compile", identity: "NativeWorkflow.cs"),
            "project" => Item(type: "ProjectReference", identity: "extra.csproj"),
            "package" => Item(type: "PackageReference", identity: "SecretKit.AzureKeyVault"),
            "framework" => Item(type: "FrameworkReference", identity: "Microsoft.AspNetCore.App"),
            _ => throw new ArgumentOutOfRangeException(nameof(change))
        };
        new XDocument(new XElement("Project", extra)).Save(overlay);
        installation = installation with
        {
            Properties = [.. installation.Properties, "-p:LocalConsumerMode=" + policy,
                "-p:CustomAfterMicrosoftCommonTargets=" + overlay]
        };
        var inputs = new InstalledInputs(root, policy);
        if (change == "clean") await inputs.VerifyAsync(candidate, installation);
        else await Assert.That(() => inputs.VerifyAsync(candidate, installation)).Throws<InvalidDataException>();
        await Assert.That(Directory.EnumerateFileSystemEntries(installation.Packages).Any()).IsFalse();
        await Assert.That(Directory.Exists(installation.Binary)).IsFalse();

        static XElement Item(string type, string identity) =>
            new("ItemGroup", new XElement(type, new XAttribute("Include", identity)));
    }
}
