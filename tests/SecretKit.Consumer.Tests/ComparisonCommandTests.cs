using System.Diagnostics;
using System.Text.Json;

namespace SecretKit.Consumer.Tests;

public sealed class ComparisonCommandTests
{
    [Test]
    [Arguments("unknown-argument-canary")]
    [Arguments("Live-Infisical")]
    [Arguments("live-infisical", "unexpected-argument-canary")]
    [Arguments("unexpected-argument-canary", "live-infisical")]
    public async Task InvalidCommandExitsWithOnlyStaticUsage(string first, string? second = null)
    {
        var result = await RunAsync(second is null ? [first] : [first, second]);

        await Assert.That(result.ExitCode).IsEqualTo(2);
        await Assert.That(result.Output).IsEmpty();
        await Assert.That(result.Error).IsEqualTo("Usage: SecretKit.ConsumerBaseline [live-infisical]" + Environment.NewLine);
    }

    [Test]
    public async Task NoArgumentsRunsTheOfflineComparison()
    {
        var result = await RunAsync([]);

        await Assert.That(result.ExitCode).IsEqualTo(0);
        await Assert.That(result.Error).IsEmpty();
        using var report = JsonDocument.Parse(result.Output);
        var root = report.RootElement;
        await Assert.That(root.GetProperty("Evidence").GetString()).IsEqualTo("offline-only");
        await Assert.That(root.GetProperty("MatchedEquivalentOutputs").GetBoolean()).IsTrue();
        await Assert.That(root.GetProperty("MatchedOutputs").GetBoolean()).IsFalse();
        await Assert.That(root.GetProperty("Measurements").GetArrayLength()).IsEqualTo(30);
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(string[] arguments)
    {
        var output = new DirectoryInfo(AppContext.BaseDirectory);
        string command = Path.GetFullPath(
            path: $"../../../../../tools/SecretKit.ConsumerBaseline/bin/{output.Parent!.Name}/{output.Name}/SecretKit.ConsumerBaseline.dll",
            basePath: output.FullName);
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = Path.GetTempPath(),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            ArgumentList = { command }
        };
        start.Environment.Clear();
        foreach (string key in new[] { "DOTNET_ROOT", "SystemRoot", "PATH" })
            if (Environment.GetEnvironmentVariable(key) is { } value)
                start.Environment[key] = value;
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Comparison process did not start.");
        Task<string> stdout = child.StandardOutput.ReadToEndAsync();
        Task<string> stderr = child.StandardError.ReadToEndAsync();
        try
        {
            await child.WaitForExitAsync(deadline.Token);
        }
        catch (OperationCanceledException)
        {
            child.Kill(entireProcessTree: true);
            await child.WaitForExitAsync();
            throw;
        }

        return (child.ExitCode, await stdout, await stderr);
    }
}
