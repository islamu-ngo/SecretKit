using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using SecretKit.Hosting.Tests;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

public sealed class PackageInstallTests
{
    [Test]
    public async Task MinimalFamilyInstallsAndRunsWithoutProjectReferencesOrApplicationFrameworks()
    {
        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        string? sourceCommit = null;
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        string outputs = Path.Combine(root, "artifacts", "package-consumers", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outputs);
        foreach (string package in candidate.SelectedIds)
        {
            using ZipArchive archive = ZipFile.OpenRead(candidate.ArchivePath(package));
            await Assert.That(archive.GetEntry("README.md") is not null).IsTrue();
            await Assert.That(archive.GetEntry("THIRD-PARTY-NOTICES.md") is not null).IsTrue();
            await VerifyXmlDocumentationAsync(archive, package);
            using Stream manifest = archive.GetEntry($"{package}.nuspec")!.Open();
            XDocument metadata = XDocument.Load(manifest);
            XNamespace ns = metadata.Root!.Name.Namespace;
            string commit = metadata.Descendants(ns + "repository").Single().Attribute("commit")!.Value;
            sourceCommit ??= commit;
            await Assert.That(commit).IsEqualTo(sourceCommit);
            await Assert.That(metadata.Root.Element(ns + "metadata")!.Element(ns + "license")!.Value).IsEqualTo("MIT");
            if (package == "SecretKit.Core")
            {
                await Assert.That(metadata.Descendants(ns + "dependency").Any()).IsFalse();
            }
        }

        var installation = candidate.PrepareConsumer(outputs);
        string intermediate = installation.Intermediate;
        string consumer = await InstalledInputs.RestoreAndBuildAsync(root, candidate, installation);
        var applications = new List<string>();
        if (candidate.Policy == ReleaseProfile.Preview)
        {
            string result = await Run(root, [consumer, "offline"]);
            await Assert.That(result.Trim()).IsEqualTo("PREVIEW_CONSUMER_OK");
            applications.Add(Path.GetFileNameWithoutExtension(consumer));
            foreach (string name in new[] { "Worker", "AspNetCore" })
            {
                await VerifySampleAsync(root, candidate, name);
                applications.Add(name);
            }
        }
        else
            await Assert.That((await Run(root, [consumer])).Contains("PACKAGE_CONSUMER_OK", StringComparison.Ordinal)).IsTrue();

        using JsonDocument assets = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(intermediate, "project.assets.json")));
        foreach (JsonProperty library in assets.RootElement.GetProperty("libraries").EnumerateObject())
        {
            await Assert.That(library.Value.GetProperty("type").GetString()).IsEqualTo("package");
            await Assert.That(library.Name.StartsWith("Infisical.Sdk/", StringComparison.OrdinalIgnoreCase)).IsFalse();
            await Assert.That(ExcludedFromMinimalConsumer(library.Name)).IsFalse();
        }

        foreach (JsonProperty framework in assets.RootElement.GetProperty("project").GetProperty("frameworks").EnumerateObject())
        {
            await Assert.That(framework.Value.GetProperty("frameworkReferences")
                .EnumerateObject().Any(reference => reference.Name == "Microsoft.AspNetCore.App")).IsFalse();
        }
        string sdkVersion = (await Run(root, ["--version"])).Trim();
        await PlatformInstallTests.ObserveAsync(candidate, sourceCommit!, startedAt, processExitCode: 0,
            projectReferences: 0, sdkVersion, applications.ToArray());
    }

    private static async Task VerifySampleAsync(string root, PackageCandidate candidate, string name)
    {
        DirectoryInfo output = Directory.CreateTempSubdirectory("secretkit-preview-sample-");
        try
        {
            bool web = name == "AspNetCore";
            string project = Path.Combine(output.FullName, name + ".csproj");
            string[] sources = web ? ["Program.cs", "RequiredSecret.cs"] : ["Program.cs"];
            foreach (string source in sources)
                File.Copy(sourceFileName: Path.Combine(root, "samples", name, source),
                    destFileName: Path.Combine(output.FullName, source));
            if (OperatingSystem.IsWindows())
            {
                File.Copy(sourceFileName: Path.Combine(root, "tests", "fixtures", "SecretKit.InfisicalConsumer", "SampleProbe.cs"),
                    destFileName: Path.Combine(output.FullName, "SampleProbe.cs"));
                sources = [.. sources, "SampleProbe.cs"];
            }
            new XDocument(new XElement("Project", new XAttribute("Sdk", web ? "Microsoft.NET.Sdk.Web" : "Microsoft.NET.Sdk"),
                new XElement("PropertyGroup", new XElement("TargetFramework", "net10.0"),
                    OperatingSystem.IsWindows() ? new XElement("StartupObject", "SampleProbe") : null,
                    new XElement("ImplicitUsings", "enable"), new XElement("Nullable", "enable"),
                    new XElement("OutputType", "Exe"), new XElement("EnableDefaultCompileItems", "false")),
                new XElement("ItemGroup", sources.Select(source => new XElement("Compile", new XAttribute("Include", source))),
                    web ? null : new XElement("FrameworkReference", new XAttribute("Include", "Microsoft.AspNetCore.App")),
                    new XElement("PackageReference", new XAttribute("Include", "SecretKit.Extensions.Hosting.Infisical"),
                        new XAttribute("Version", $"[{candidate.Version}]"))))).Save(project);
            ConsumerInstallation installation = candidate.PrepareConsumer(output.FullName);
            string[] properties = [.. installation.Properties, "-p:ImportDirectoryBuildProps=false",
                "-p:ImportDirectoryBuildTargets=false", "-p:ManagePackageVersionsCentrally=false"];
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            await Assert.That(await NativeConsumerLauncher.ProcessAsync(root, ["restore", project,
                "--configfile", installation.Configuration, .. properties], null, timeout.Token)).IsEqualTo(0);
            string[] expected = LocalPackageCandidate.Expected("hosting");
            string assets = Path.Combine(installation.Intermediate, "project.assets.json");
            candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages, expected);
            await Assert.That(await NativeConsumerLauncher.ProcessAsync(root,
                ["build", project, "-c", "Release", "--no-restore", .. properties], null, timeout.Token)).IsEqualTo(0);
            candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages, expected);
            string executable = Path.Combine(installation.Binary, "Release", "net10.0", name + ".dll");
            candidate.VerifyLoadedAssemblies(executable, expected);
            foreach (string scenario in new[] { "untrusted", "allowed", "denied", "isolated" })
                await RequiredDeliveryProbe.VerifyAsync(binary: executable, sample: name, scenario);
        }
        finally { output.Delete(recursive: true); }
    }

    [Test]
    public async Task AzureHostingAloneRestoresAnIsolatedClosureAndBorrowsSelectedDependencies()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var candidate = PackageCandidate.FromEnvironment(root);
        const string fixture = "SecretKit.AzureHostingConsumer";
        string project = Path.Combine(root, "tests", "fixtures", fixture, fixture + ".csproj");
        string outputs = Path.Combine(root, "artifacts", "package-consumers", Guid.NewGuid().ToString("N"));
        ConsumerInstallation installation = candidate.PrepareConsumer(outputs);
        await Run(root, ["restore", project, "--configfile", installation.Configuration, .. installation.Properties]);
        string assetsPath = Path.Combine(installation.Intermediate, "project.assets.json");
        candidate.VerifyRestored(assetsPath, packagesPath: installation.Packages,
            ["SecretKit.Extensions.Hosting.AzureKeyVault", "SecretKit.AzureKeyVault", "SecretKit.Core"]);
        using JsonDocument assets = JsonDocument.Parse(await File.ReadAllTextAsync(assetsPath));
        await Assert.That(assets.RootElement.GetProperty("libraries").EnumerateObject()
            .Any(library => library.Name.StartsWith("Infisical/", StringComparison.OrdinalIgnoreCase) ||
                library.Name.StartsWith("Infisical.", StringComparison.OrdinalIgnoreCase))).IsFalse();
        await Run(root, ["build", project, "--no-restore", "--configuration", "Release", .. installation.Properties]);
        string result = await Run(root, [Path.Combine(installation.Binary, "Release", "net10.0", fixture + ".dll")]);
        await Assert.That(result.Trim()).IsEqualTo("AZURE_HOSTING_CONSUMER_OK");
    }

    internal static async Task VerifyXmlDocumentationAsync(ZipArchive archive, string package)
    {
        string[] members = package switch
        {
            "SecretKit.Core" =>
                ["T:SecretKit.Core.SecretMaterial", "M:SecretKit.Core.SecretMaterial.Copy"],
            "SecretKit.Infisical" =>
                ["T:SecretKit.Infisical.InfisicalTransportOptions", "P:SecretKit.Infisical.InfisicalTransportOptions.SafeDefault"],
            "SecretKit.Infisical.Management" =>
                ["T:SecretKit.Infisical.Management.ManagementClient", "P:SecretKit.Infisical.Management.ManagementClient.Authority"],
            "SecretKit.AzureKeyVault" =>
                ["T:SecretKit.AzureKeyVault.AzureKeyVaultClient", "P:SecretKit.AzureKeyVault.AzureKeyVaultClient.Authority"],
            "SecretKit.AzureKeyVault.Management" =>
                ["T:SecretKit.AzureKeyVault.Management.VaultAdministration", "M:SecretKit.AzureKeyVault.Management.VaultAdministration.PrepareReceipt(SecretKit.AzureKeyVault.Management.ManagementScope,SecretKit.AzureKeyVault.Management.ManagementMutation)"],
            "SecretKit.Extensions.Configuration" =>
                ["T:SecretKit.Extensions.Configuration.SecretConfigurationExport", "M:SecretKit.Extensions.Configuration.SecretConfigurationExport.Dispose"],
            "SecretKit.Extensions.Hosting" =>
                ["T:SecretKit.Extensions.Hosting.SecretKitHttpPipeline", "M:SecretKit.Extensions.Hosting.SecretKitHttpPipeline.Dispose"],
            "SecretKit.Extensions.Hosting.Infisical" =>
                ["T:SecretKit.Extensions.Hosting.Infisical.InfisicalAuthenticationMaintenance", "P:SecretKit.Extensions.Hosting.Infisical.InfisicalAuthenticationMaintenance.State"],
            "SecretKit.Extensions.Hosting.AzureKeyVault" =>
                ["T:SecretKit.Extensions.Hosting.AzureKeyVault.AzureKeyVaultHostingOptions",
                    "M:SecretKit.Extensions.Hosting.AzureKeyVault.ISecretKitAzureKeyVaultBuilder.WithHealthChecks"],
            _ => throw new InvalidOperationException("Unknown shipped package.")
        };
        ZipArchiveEntry? entry = archive.GetEntry($"lib/net10.0/{package}.xml");
        await Assert.That(entry is not null && entry.Length is > 0 and <= 4 * 1024 * 1024).IsTrue();
        using Stream stream = entry!.Open();
        using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 4 * 1024 * 1024
        });
        XDocument documentation = XDocument.Load(reader);
        await Assert.That(documentation.Root!.Element("assembly")!.Element("name")!.Value).IsEqualTo(package);
        foreach (string id in members)
        {
            XElement? member = documentation.Root.Element("members")!.Elements("member")
                .SingleOrDefault(element => (string?)element.Attribute("name") == id);
            await Assert.That(member is not null &&
                !string.IsNullOrWhiteSpace(member.Element("summary")?.Value)).IsTrue();
        }
    }

    [Test]
    [Arguments("Microsoft.EntityFrameworkCore/10.0.0")]
    [Arguments("Microsoft.AspNetCore.Example/10.0.0")]
    [Arguments("Npgsql/10.0.0")]
    [Arguments("MySqlConnector/2.4.0")]
    [Arguments("MySql.Data/9.0.0")]
    [Arguments("Microsoft.Data.SqlClient/6.0.0")]
    [Arguments("System.Data.SqlClient/4.9.0")]
    [Arguments("System.Data.Odbc/10.0.0")]
    [Arguments("MariaDB.ExampleDriver/1.0.0")]
    [Arguments("npgsql/10.0.0")]
    [Arguments("mysqlconnector/2.4.0")]
    [Arguments("system.data.odbc/10.0.0")]
    public async Task KnownExcludedDependenciesCannotEnterMinimalConsumer(string library)
    {
        await Assert.That(ExcludedFromMinimalConsumer(library)).IsTrue();
    }

    [Test]
    [Arguments("SecretKit.Core/0.1.0-preview.1")]
    [Arguments("Azure.Core/1.49.0")]
    [Arguments("Refit/10.0.1")]
    [Arguments("System.Memory.Data/10.0.0")]
    public async Task NonDatabaseDependenciesAreNotRejectedByNameAlone(string library)
    {
        await Assert.That(ExcludedFromMinimalConsumer(library)).IsFalse();
    }

    private static bool ExcludedFromMinimalConsumer(string library) =>
        library.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("Npgsql", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("MySql", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("Microsoft.Data.SqlClient", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("System.Data.SqlClient", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("System.Data.Odbc", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("MariaDB", StringComparison.OrdinalIgnoreCase) ||
        library.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase);

    internal static async Task<string> Run(string root, string[] arguments, int expectedExitCode = 0)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = root,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            },
            EnableRaisingEvents = true
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        process.Exited += (_, _) => exited.TrySetResult();
        process.Start();
        Task<string> standardOutput = process.StandardOutput.ReadToEndAsync();
        Task<string> standardError = process.StandardError.ReadToEndAsync();
        try
        {
            await exited.Task.WaitAsync(TimeSpan.FromMinutes(2));
        }
        catch (TimeoutException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw;
        }

        string output = await standardOutput;
        _ = await standardError;
        await Assert.That(process.ExitCode).IsEqualTo(expectedExitCode).Because("Installed consumer process failed; protected diagnostics withheld.");
        return output;
    }
}
