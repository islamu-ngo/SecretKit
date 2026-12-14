using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

public sealed class PackedReadmeTests
{
    private const string Reference = """<PackageReference Include="SecretKit.Infisical" Version="[VERSION]" />""";
    private const string ConsoleFence = "<!-- secretkit-console -->\n```csharp\n";

    [Test]
    public async Task PackedPagesHavePortableLinksAndTheReviewedConsoleRunsFromOriginals()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var release = Environment.GetEnvironmentVariable("SECRETKIT_PUBLIC_INSTALL_POLICY") is null
            ? null : PackageCandidate.FromEnvironment(root);
        if (release is not null) await Assert.That(release.Policy).IsEqualTo(ReleaseProfile.Preview);
        var candidate = release is null ? SelectLocal()
            : LocalPackageCandidate.Select(release.Directory, release.Version);
        string? example = null;
        foreach (string id in LocalPackageCandidate.PackageIds)
        {
            using var archive = ZipFile.OpenRead(candidate.ArchivePath(id));
            var entry = archive.Entries.Single(item => item.FullName == "README.md");
            await Assert.That(entry.Length is > 0 and <= 256 * 1024).IsTrue();
            using var reader = new StreamReader(entry.Open());
            string page = await reader.ReadToEndAsync();
            var links = Regex.Matches(input: page, pattern: @"\]\(([^)]*)\)", RegexOptions.NonBacktracking);
            await Assert.That(links.Count).IsGreaterThan(0).Because(id);
            foreach (Match link in links)
                await Assert.That(IsPortable(link.Groups[1].Value)).IsTrue().Because(id);
            if (id == "SecretKit.Infisical")
            {
                var reference = XElement.Parse(FencedExample(page, fence: "```xml\n"));
                await Assert.That(XNode.DeepEquals(n1: reference, n2: XElement.Parse(Reference))).IsTrue();
                example = FencedExample(page, fence: ConsoleFence);
                // Only compile the reviewed program. An archive cannot select executable instructions.
                string trusted = await File.ReadAllTextAsync(Path.Combine(root, "src", id, "README.md"));
                await Assert.That(example == FencedExample(page: trusted, fence: ConsoleFence)).IsTrue();
            }
        }
        await Assert.That(example).IsNotNull();
        await RunExampleAsync(root, candidate, release, example!);
    }

    private static LocalPackageCandidate SelectLocal()
    {
        string directory = Environment.GetEnvironmentVariable("SECRETKIT_LOCAL_CANDIDATE_DIRECTORY") ??
            throw new InvalidOperationException("Select verified originals.");
        string version = Environment.GetEnvironmentVariable("SECRETKIT_LOCAL_CANDIDATE_VERSION") ??
            throw new InvalidOperationException("Select the verified version.");
        return LocalPackageCandidate.Select(directory, version);
    }

    private static bool IsPortable(string link) =>
        Uri.TryCreate(link, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        uri.UserInfo.Length == 0 && uri.IsDefaultPort && (uri.Host == "infisical.com" ||
            uri.Host == "github.com" && Regex.IsMatch(input: uri.AbsolutePath,
                pattern: @"^/islamu-ngo/SecretKit/(blob|tree)/[a-f0-9]{40}/.+$", RegexOptions.NonBacktracking));

    private static string FencedExample(string page, string fence)
    {
        string[] sections = page.ReplaceLineEndings("\n").Split(fence);
        int end = sections.Length == 2 ? sections[1].IndexOf("\n```\n", StringComparison.Ordinal) : -1;
        if (end <= 0)
            throw new InvalidOperationException("Expected one complete console example.");
        return sections[1][..end];
    }

    private static async Task RunExampleAsync(string root, LocalPackageCandidate candidate,
        PackageCandidate? release, string example)
    {
        string? graphs = Environment.GetEnvironmentVariable("SECRETKIT_DEPENDENCY_AUDIT_GRAPHS");
        string parent = graphs is null ? Path.GetTempPath() : Path.GetDirectoryName(graphs)!;
        string folder = Path.Combine(parent, "readme-" + Guid.NewGuid().ToString("N"));
        var install = candidate.PrepareConsumer(output: folder, mode: "minimal");
        try
        {
            File.Copy(sourceFileName: Path.Combine(root, "global.json"), destFileName: Path.Combine(folder, "global.json"));
            // Retained audit directories may be nested below the repository's build customizations.
            foreach (string name in new[] { "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props" })
                await File.WriteAllTextAsync(path: Path.Combine(folder, name), contents: "<Project />");
            await File.WriteAllTextAsync(path: Path.Combine(folder, "Program.cs"), contents: example);
            await File.WriteAllTextAsync(path: Path.Combine(folder, "Example.csproj"), contents: $"""
                <Project Sdk="Microsoft.NET.Sdk">
                  <PropertyGroup>
                    <OutputType>Exe</OutputType>
                    <TargetFramework>net10.0</TargetFramework>
                    <ImplicitUsings>enable</ImplicitUsings>
                    <Nullable>enable</Nullable>
                    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
                  </PropertyGroup>
                  <ItemGroup>
                    {Reference.Replace(oldValue: "VERSION", newValue: candidate.Version, StringComparison.Ordinal)}
                  </ItemGroup>
                </Project>
                """);
            await LocalInfisicalInstallTests.Run(folder,
                ["restore", "Example.csproj", "--configfile", install.Configuration, .. install.Properties], isolated: true);
            string assets = Path.Combine(install.Intermediate, "project.assets.json");
            using (var graph = JsonDocument.Parse(await File.ReadAllBytesAsync(assets)))
                await Assert.That(graph.RootElement.GetProperty("libraries").EnumerateObject().Count()).IsEqualTo(2);
            VerifyInstallation();
            await LocalInfisicalInstallTests.Run(folder,
                ["build", "Example.csproj", "-c", "Release", "--no-restore", "-p:UseSharedCompilation=false", .. install.Properties],
                isolated: true);
            VerifyInstallation();
            string app = Path.Combine(install.Binary, "Release", "net10.0", "Example.dll");
            release?.VerifyLoadedAssemblies(app, LocalPackageCandidate.Expected("minimal"));
            string output = await LocalInfisicalInstallTests.Run(folder, [app], isolated: true);
            await Assert.That(output.Trim() == "Required secret available.").IsTrue();
            string denied = await LocalInfisicalInstallTests.Run(folder, [app, "--denied"], expectedExit: 2, isolated: true);
            await Assert.That(denied.Length).IsEqualTo(0);

            void VerifyInstallation()
            {
                candidate.VerifyRestored(assetsPath: assets, cache: install.Packages, mode: "minimal");
                release?.VerifyRestored(assetsPath: assets, packagesPath: install.Packages,
                    LocalPackageCandidate.Expected("minimal"));
            }
        }
        finally
        {
            if (graphs is null) Directory.Delete(folder, recursive: true);
        }
    }
}
