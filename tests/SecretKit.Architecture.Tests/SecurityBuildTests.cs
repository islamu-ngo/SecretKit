using System.Diagnostics;
using System.Xml.Linq;

namespace SecretKit.Architecture.Tests;

public sealed class SecurityBuildTests
{
    [Test]
    public async Task RealAotLibraryBuildRejectsWeakRandomnessTrimmingAndDynamicCode()
    {
        DirectoryInfo fixture = Directory.CreateTempSubdirectory("secretkit-security-");
        try
        {
            string source = Path.Combine(fixture.CreateSubdirectory("src/Probe").FullName, "SecurityProbe.cs");
            await File.WriteAllTextAsync(path: source, contents: """
                namespace SecretKit;
                internal static class SecurityProbe
                {
                    internal static int WeakDraw() => new System.Random().Next();
                    internal static void Call() => Dynamic();
                    [System.Diagnostics.CodeAnalysis.RequiresUnreferencedCode("probe")]
                    [System.Diagnostics.CodeAnalysis.RequiresDynamicCode("probe")]
                    private static void Dynamic() { }
                    private static void Pair(string? left, string? right) { }
                    private static void Flags(bool flag, string value) { }
                    internal static void Check(string left, string right)
                    {
                        Flags(true, left);
                        Pair(default, default);
                        Pair("a", "b");
                        Pair(left: left, right: right);
                        Pair(right, left);
                    }
                    internal sealed record TooLong(int A, int B, int C, int D, int E);
                    internal static bool Complex(int v) =>
                        v == 1 || v == 2 || v == 3 || v == 4 || v == 5 || v == 6 ||
                        v == 7 || v == 8 || v == 9 || v == 10 || v == 11;
                }
                """);
            string targets = Path.Combine(fixture.FullName, "Probe.targets");
            string config = Path.Combine(fixture.FullName, ".editorconfig");
            File.Copy(sourceFileName: Path.GetFullPath(path: "../../../../../.editorconfig", basePath: AppContext.BaseDirectory), destFileName: config);
            new XElement("Project", new XElement("ItemGroup",
                new XAttribute("Condition", "'$(MSBuildProjectName)' == 'SecretKit.Core'"),
                new XElement("ProjectReference", new XAttribute("Update", "@(ProjectReference)"),
                    new XElement("GlobalPropertiesToRemove", "CustomAfterMicrosoftCommonTargets;IntermediateOutputPath;OutputPath")),
                new XElement("EditorConfigFiles", new XAttribute("Include", config)),
                new XElement("Compile", new XAttribute("Include", source)))).Save(targets);

            var (exitCode, output) = await BuildProbe(fixture: fixture.FullName, targets);
            foreach (string rule in new[] { "CA5394", "IL2026", "IL3050", "CA1502",
                "SK0001", "SK0002", "SK0003", "SK0004", "SK0005", "SK0006" })
            {
                bool rejected = output.Split('\n').Any(line =>
                    line.Contains("SecurityProbe.cs", StringComparison.Ordinal) &&
                    line.Contains($"error {rule}:", StringComparison.Ordinal));
                await Assert.That(exitCode != 0 && rejected).IsTrue().Because($"Expected {rule}.\n{output}");
            }
        }
        finally
        {
            fixture.Delete(recursive: true);
        }
    }

    private static async Task<(int ExitCode, string Output)> BuildProbe(string fixture, string targets)
    {
        // Keep the existing restore graph and redirect all generated files away from concurrent builds.
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            ArgumentList =
            {
                "build", "src/SecretKit.Core/SecretKit.Core.csproj", "-c", "Release", "--no-restore", "--nologo",
                $"-p:CustomAfterMicrosoftCommonTargets={targets}",
                $"-p:IntermediateOutputPath={Path.Combine(fixture, "obj")}/",
                $"-p:OutputPath={Path.Combine(fixture, "bin")}/"
            }
        };
        using var process = Process.Start(start) ?? throw new InvalidOperationException("MSBuild did not start.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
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
