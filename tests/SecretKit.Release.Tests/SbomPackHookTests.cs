using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;

namespace SecretKit.Release.Tests;

public sealed class SbomPackHookTests
{
    [Test]
    public async Task PackHookPrunesBuildToolsFromEveryAssetSectionAndPreservesOtherData()
    {
        using var pack = new PackHookFixture();
        const string assets = """
            {
              "targets": {
                "net10.0": {"Microsoft.Sbom.Targets/4.1.13": {}, "Microsoft.CodeAnalysis.PublicApiAnalyzers/5.6.0": {}, "Runtime/1.0": {"type": "package"}},
                "net10.0/linux-x64": {"microsoft.net.illink.tasks/10.0.15": {}, "Microsoft.Sbom.Targets.Extra/1.0": {}}
              },
              "libraries": {"Microsoft.NET.ILLink.Tasks/10.0.15": {}, "Microsoft.CodeAnalysis.PublicApiAnalyzers/5.6.0": {},
                "Microsoft.CodeAnalysis.PublicApiAnalyzers.Extra/1.0": {}, "Runtime/1.0": {"sha512": "kept"}},
              "projectFileDependencyGroups": {"net10.0": ["Microsoft.Sbom.\u0054argets >= 4.1.13", "Microsoft.CodeAnalysis.PublicApiAnalyzers >= 5.6.0", "Runtime >= 1.0"]},
              "project": {"frameworks": {
                "net10.0": {"dependencies": {"MICROSOFT.SBOM.TARGETS": {}, "microsoft.codeanalysis.publicapianalyzers": {}, "Runtime": {"version": "[1.0, )"}}},
                "net10.0-alt": {"centralPackageVersions": {"Microsoft.NET.ILLink.Tasks": "10.0.15", "Microsoft.CodeAnalysis.PublicApiAnalyzers": "5.6.0", "Runtime": "1.0"}}
              }},
              "other": {"Microsoft.Sbom.Targets": "not a dependency", "flag": true, "count": 7}
            }
            """;
        pack.WriteAssets(assets);
        pack.WriteArchive(mismatchedDigest: false);

        var result = await pack.RunAsync();

        await Assert.That(result.ExitCode).IsEqualTo(0).Because(result.Output);
        const string expected = """
            {
              "targets": {
                "net10.0": {"Runtime/1.0": {"type": "package"}},
                "net10.0/linux-x64": {"Microsoft.Sbom.Targets.Extra/1.0": {}}
              },
              "libraries": {"Microsoft.CodeAnalysis.PublicApiAnalyzers.Extra/1.0": {}, "Runtime/1.0": {"sha512": "kept"}},
              "projectFileDependencyGroups": {"net10.0": ["Runtime >= 1.0"]},
              "project": {"frameworks": {
                "net10.0": {"dependencies": {"Runtime": {"version": "[1.0, )"}}},
                "net10.0-alt": {"centralPackageVersions": {"Runtime": "1.0"}}
              }},
              "other": {"Microsoft.Sbom.Targets": "not a dependency", "flag": true, "count": 7}
            }
            """;
        var filtered = JsonNode.Parse(await File.ReadAllTextAsync(pack.FilteredAssetsPath));
        await Assert.That(JsonNode.DeepEquals(node1: filtered, node2: JsonNode.Parse(expected))).IsTrue();
        await Assert.That(await File.ReadAllTextAsync(pack.AssetsPath)).IsEqualTo(assets);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PackHookKeepsValidArchiveButRejectsAndDeletesDigestMismatch(bool mismatchedDigest)
    {
        using var pack = new PackHookFixture();
        pack.WriteAssets("{}");
        pack.WriteArchive(mismatchedDigest);

        var result = await pack.RunAsync();

        if (mismatchedDigest)
        {
            await Assert.That(result.ExitCode).IsNotEqualTo(0).Because(result.Output);
            await Assert.That(result.Output).Contains("Embedded SPDX SBOM manifest missing or corrupted");
            await Assert.That(File.Exists(pack.ArchivePath)).IsFalse();
        }
        else
        {
            await Assert.That(result.ExitCode).IsEqualTo(0).Because(result.Output);
            await Assert.That(File.Exists(pack.ArchivePath)).IsTrue();
        }
    }

    private sealed class PackHookFixture : IDisposable
    {
        private readonly string _root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        private readonly DirectoryInfo _scratch = Directory.CreateTempSubdirectory("secretkit-sbom-");
        public string ArchivePath => Path.Combine(_scratch.FullName, "SecretKit.SbomProbe.1.0.0.nupkg");
        public string AssetsPath => Path.Combine(_scratch.FullName, "project.assets.json");
        public string FilteredAssetsPath => Path.Combine(_scratch.FullName, "sbom-components", "project.assets.json");

        public void WriteAssets(string json) => File.WriteAllText(path: AssetsPath, contents: json);

        public void WriteArchive(bool mismatchedDigest)
        {
            const string manifest = """{"spdxVersion":"SPDX-2.2"}""";
            string digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(manifest)));
            File.WriteAllBytes(ArchivePath, ArchiveTests.Zip(
                (SbomManifest.ManifestPath, mismatchedDigest ? manifest + "\n" : manifest),
                (SbomManifest.DigestPath, digest)));
        }

        public async Task<(int ExitCode, string Output)> RunAsync()
        {
            string project = Path.Combine(_scratch.FullName, "Probe.proj");
            new XElement("Project", new XAttribute("Sdk", "Microsoft.NET.Sdk"),
                new XElement("PropertyGroup",
                    new XElement("TargetFramework", "net10.0"),
                    new XElement("IsPackable", "true"),
                    new XElement("GenerateSBOM", "true"),
                    new XElement("PackageId", "SecretKit.SbomProbe"),
                    new XElement("PackageVersion", "1.0.0"),
                    new XElement("PackageOutputPath", _scratch.FullName)),
                new XElement("Import", new XAttribute("Project", Path.Combine(_root, "src", "Directory.Build.targets"))),
                new XElement("Target", new XAttribute("Name", "GenerateSbomTarget"),
                    new XElement("Error", new XAttribute("Condition", "!Exists('$(_SecretKitFilteredAssetsFile)')"),
                        new XAttribute("Text", "The generator did not receive filtered assets.")))).Save(project);

            using var process = new Process
            {
                StartInfo = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
                {
                    WorkingDirectory = _root,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    ArgumentList =
                    {
                        "msbuild", project, "-nologo", "-nodeReuse:false", "-target:GenerateSbomTarget",
                        $"-property:ProjectAssetsFile={AssetsPath}", $"-property:IntermediateOutputPath={_scratch.FullName}/"
                    }
                }
            };
            process.Start();
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
                throw;
            }

            return (process.ExitCode, await stdout + await stderr);
        }

        public void Dispose() => _scratch.Delete(recursive: true);
    }
}
