using System.Diagnostics;
using System.Text.Json;
using System.Xml.Linq;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

public sealed partial class PackageSelectionTests
{
    private const string PublicApiAnalyzerPackage = "Microsoft.CodeAnalysis.PublicApiAnalyzers";
    private const string PublicApiAnalyzerVersion = "5.6.0";
    private const string ShippedApi = "PublicAPI.Shipped.txt";
    private const string UnshippedApi = "PublicAPI.Unshipped.txt";

    [Test]
    public async Task AllNinePackageBuildsResolveTheAnalyzerAndBothApiBaselinesWithTheExpectedAotPolicy()
    {
        string root = Path.GetFullPath("../../../../../", AppContext.BaseDirectory);
        await Assert.That(PackageCandidate.PackageIds.Length).IsEqualTo(9);
        foreach (string package in PackageCandidate.PackageIds)
        {
            using JsonDocument build = await EvaluatePackageBuild(root, package);
            JsonElement properties = build.RootElement.GetProperty("Properties");
            foreach (string enabled in new[] { "ContinuousIntegrationBuild", "Deterministic", "TreatWarningsAsErrors" })
                await Assert.That(properties.GetProperty(enabled).GetString()).IsEqualTo("true").Because($"{package}: {enabled}");

            string expectedSupport = package switch
            {
                "SecretKit.AzureKeyVault" or "SecretKit.AzureKeyVault.Management" or
                    "SecretKit.Extensions.Hosting.AzureKeyVault" => "false",
                _ => "true"
            };
            foreach (string property in new[] { "IsAotCompatible", "IsTrimmable" })
                await Assert.That(properties.GetProperty(property).GetString())
                    .IsEqualTo(expectedSupport).Because($"{package}: {property}");

            JsonElement items = build.RootElement.GetProperty("Items");
            JsonElement reference = items.GetProperty("PackageReference").EnumerateArray()
                .Single(item => item.GetProperty("Identity").GetString() == PublicApiAnalyzerPackage);
            await Assert.That(reference.GetProperty("PrivateAssets").GetString())
                .IsEqualTo("All").Because(package);
            await Assert.That(File.Exists(ResolvedPublicApiAnalyzer(items))).IsTrue().Because(package);

            string[] actualBaselines = items.GetProperty("AdditionalFiles").EnumerateArray()
                .Select(FullPath)
                .Where(path => Path.GetFileName(path) is ShippedApi or UnshippedApi)
                .Order(StringComparer.Ordinal).ToArray();
            string projectDirectory = Path.Combine(root, "src", package);
            string[] expectedBaselines =
                [Path.Combine(projectDirectory, ShippedApi), Path.Combine(projectDirectory, UnshippedApi)];
            await Assert.That(actualBaselines.SequenceEqual(expectedBaselines, StringComparer.Ordinal))
                .IsTrue().Because($"{package}: {string.Join(", ", actualBaselines)}");
            await Assert.That(expectedBaselines.All(File.Exists)).IsTrue().Because(package);
        }
    }

    [Test]
    public async Task RealPublicApiAnalyzerBuildRejectsAnUndeclaredPublicType()
    {
        string root = Path.GetFullPath("../../../../../", AppContext.BaseDirectory);
        DirectoryInfo fixture = Directory.CreateTempSubdirectory("secretkit-api-");
        try
        {
            const string project = "src/SecretKit.Core/SecretKit.Core.csproj";
            string source = Path.Combine(fixture.FullName, "ApiInventoryProbe.cs");
            string targets = Path.Combine(fixture.FullName, "Probe.targets");
            new XElement("Project", new XElement("ItemGroup",
                new XElement("Compile", new XAttribute("Include", source)))).Save(targets);

            var control = await BuildProbe("internal");
            await Assert.That(control.ExitCode).IsEqualTo(0).Because(control.Output);

            var undeclared = await BuildProbe("public");
            bool missingApi = undeclared.Output.Split('\n').Any(line =>
                line.Contains("ApiInventoryProbe.cs", StringComparison.Ordinal) &&
                line.Contains("error RS0016:", StringComparison.Ordinal) &&
                line.Contains("SecretKit.ApiInventoryProbe", StringComparison.Ordinal));
            await Assert.That(undeclared.ExitCode != 0 && missingApi).IsTrue()
                .Because($"Core must reject the unlisted public probe with RS0016 (exit {undeclared.ExitCode}).\n{undeclared.Output}");

            async Task<(int ExitCode, string Output)> BuildProbe(string visibility)
            {
                await File.WriteAllTextAsync(source, $$"""
                    namespace SecretKit;
                    /// <summary>Controlled API inventory probe.</summary>
                    {{visibility}} static class ApiInventoryProbe { }
                    """);
                // Use restored inputs in place; each compilation writes to fresh temporary outputs.
                string output = Path.Combine(fixture.FullName, visibility);
                return await RunApiProbe(root,
                [
                    "build", project, "-c", "Release", "-warnaserror", "--no-restore", "--nologo",
                    $"-p:CustomAfterMicrosoftCommonTargets={targets}",
                    $"-p:IntermediateOutputPath={Path.Combine(output, "obj")}/",
                    $"-p:OutputPath={Path.Combine(output, "bin")}/"
                ]);
            }
        }
        finally
        {
            fixture.Delete(recursive: true);
        }
    }

    private static async Task<JsonDocument> EvaluatePackageBuild(string root, string package)
    {
        string output = await PackageInstallTests.Run(root,
        [
            "msbuild", $"src/{package}/{package}.csproj", "-nologo", "-p:Configuration=Release", "-p:CI=true",
            "-t:ResolveLockFileAnalyzers", "-warnaserror",
            "-getProperty:ContinuousIntegrationBuild,Deterministic,TreatWarningsAsErrors,IsAotCompatible,IsTrimmable",
            "-getItem:Analyzer,AdditionalFiles,PackageReference"
        ]);
        return JsonDocument.Parse(output);
    }

    private static string ResolvedPublicApiAnalyzer(JsonElement items) =>
        items.GetProperty("Analyzer").EnumerateArray().Select(FullPath).Single(path =>
            Path.GetFileName(path) == PublicApiAnalyzerPackage + ".dll" &&
            path.Replace('\\', '/').Contains($"/{PublicApiAnalyzerPackage}/{PublicApiAnalyzerVersion}/",
                StringComparison.OrdinalIgnoreCase));

    private static string FullPath(JsonElement item) => item.GetProperty("FullPath").GetString()!;

    private static async Task<(int ExitCode, string Output)> RunApiProbe(string root, string[] arguments)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = root,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("Cannot start API build probe.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw;
        }
        return (process.ExitCode, await stdout + await stderr);
    }
}
