using System.Diagnostics;
using System.Text.Json;
using SecretKit.Release;

namespace SecretKit.Infisical.Conformance.Tests;

// Explicit native producer. Offline CI selects only RuntimeHardeningAdmissionTests.
public sealed class RuntimeHardeningProfileTests
{
    [Test]
    public async Task SelectedNativeExecutionProducesFreshBoundRuntimeObservations()
    {
        try
        {
            NativeWorkflow.Require(Required("SECRETKIT_RUNTIME_HARDENING_AUTHORITY") ==
                "selected-runtime-read-login-renew");
            string root = RequiredPath("SECRETKIT_LOCAL_SOURCE");
            string originals = RequiredPath("SECRETKIT_LOCAL_ORIGINALS");
            string records = RequiredPath("SECRETKIT_LOCAL_RECORD");
            string reportPath = RequiredPath("SECRETKIT_RUNTIME_HARDENING_REPORT");
            NativeWorkflow.Require(!File.Exists(reportPath) && !Directory.Exists(reportPath));
            LocalNativeBinding archives = LocalProfileConformance.Freeze(root, originals, recordDirectory: records);
            LocalQualificationRecord freeze = LocalQualification.Check(source: root, originals, directory: records);
            using var admissionDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var sdk = await OwnedProcess.RunAsync("dotnet", ["--version"], root, cancellationToken: admissionDeadline.Token);
            NativeWorkflow.Require(sdk.ExitCode == 0);
            RuntimeHardeningBinding binding = RuntimeHardeningProfile.CurrentBinding(archives,
                revision: freeze.SourceCommit, sdk: sdk.Output.Trim());
            byte[] selectionBytes = LocalProfileConformance.ReadProtectedInput(
                RequiredPath("SECRETKIT_RUNTIME_HARDENING_SELECTION"));
            RuntimeHardeningSelection selected;
            try { selected = RuntimeHardeningProfile.Admit(selectionBytes, binding); }
            finally { Array.Clear(selectionBytes); }
            byte[] inputBytes = LocalProfileConformance.ReadProtectedInput(
                RequiredPath("SECRETKIT_RUNTIME_HARDENING_INPUT"));
            try
            {
                RuntimeHardeningInput input = RuntimeHardeningProfile.AdmitInput(inputBytes, selected);
                string runId = Guid.NewGuid().ToString("N");
                RuntimeHardeningReport report = RuntimeHardeningProfile.EmptyReport(selected, runId);
                // All prerequisites are admitted and the full unavailable denominator
                // is durable before installation or the first credential dispatch.
                await PersistAsync(reportPath, report, create: true);
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(input.DeadlineSeconds));
                string output = Path.Combine(root, "artifacts/runtime-hardening-native", runId);
                string childReport = Path.Combine(output, "native-report.json");
                await CompleteAttemptAsync(reportPath, childReport, selected, report, async () =>
                {
                    var installation = await LocalProfileConformance.InstallAsync(root, originals, records, output, deadline.Token);
                    NativeWorkflow.Require(LocalProfileConformance.SameBinding(left: archives,
                        right: LocalProfileConformance.Freeze(root, originals, recordDirectory: records)));
                    byte[] envelope = JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        schemaVersion = 1,
                        profile = "runtime-hardening",
                        runId,
                        selection = selected,
                        input
                    }, NativeWorkflow.JsonOptions);
                    try
                    {
                        NativeWorkflow.Require(envelope.Length <= 131072);
                        return await LaunchAsync(root, binary: Path.Combine(installation.Binary,
                            "Release/net10.0/SecretKit.InfisicalConsumer.dll"), reportPath: childReport, envelope, runId, deadline.Token);
                    }
                    finally { Array.Clear(envelope); }
                }, () => NativeWorkflow.Require(LocalProfileConformance.SameBinding(left: archives,
                    right: LocalProfileConformance.Freeze(root, originals, recordDirectory: records))));
            }
            finally { Array.Clear(inputBytes); }
        }
        catch { throw new InvalidOperationException("runtime-hardening-native-unqualified"); }
    }

    internal static async Task CompleteAttemptAsync(string reportPath, string childReport,
        RuntimeHardeningSelection selected, RuntimeHardeningReport report, Func<Task<int>> attempt, Action verifyBinding)
    {
        bool launchSucceeded = false;
        bool accepted = false;
        try { launchSucceeded = await attempt() == 0; }
        finally
        {
            try
            {
                if (File.Exists(childReport))
                {
                    byte[] result = Manifest.ReadFile(Path.GetDirectoryName(childReport)!, Path.GetFileName(childReport), 131072);
                    report = RuntimeHardeningProfile.ReadProduced(result, selected, report.RunId);
                }
            }
            finally
            {
                try
                {
                    verifyBinding();
                    accepted = launchSucceeded && RuntimeHardeningProfile.Accepts(report, selected);
                }
                finally
                {
                    if (!accepted) report = report with { ExecutionCompleted = false };
                    await PersistAsync(reportPath, report, create: false);
                }
            }
        }
        NativeWorkflow.Require(accepted);
    }

    private static Task<int> LaunchAsync(string root, string binary, string reportPath,
        byte[] envelope, string runId, CancellationToken token)
    {
        NativeWorkflow.Require(!File.Exists(reportPath) && !Directory.Exists(reportPath));
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = root
        };
        start.Environment.Clear();
        foreach (string name in new[] { "PATH", "HOME", "DOTNET_ROOT" })
            if (Environment.GetEnvironmentVariable(name) is { } value) start.Environment[name] = value;
        start.Environment["DOTNET_EnableDiagnostics"] = "0";
        foreach (string argument in new[] { binary, "runtime-hardening", "native", reportPath })
            start.ArgumentList.Add(argument);
        return LaunchAsync(start, envelope, runId, token);
    }

    internal static async Task<int> LaunchAsync(ProcessStartInfo start, byte[] envelope, string runId, CancellationToken token)
    {
        start.UseShellExecute = false;
        start.RedirectStandardInput = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        using var process = new Process { StartInfo = start };
        using var operations = CancellationTokenSource.CreateLinkedTokenSource(token);
        CancellationToken ioToken = operations.Token;
        process.Start();
        Task errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ioToken);
        // Stdout is a bounded protocol, never forwarded to the test runner.
        Task<bool> output = DrainProtocolAsync(process.StandardOutput, runId, ioToken);
        Task input = WriteEnvelopeAsync();
        Task[] pending = [input, output, errors, process.WaitForExitAsync(ioToken)];
        try
        {
            // A finished pipe is not a reason to wait for normal exit
            // while a different pipe has already failed.
            await foreach (Task completed in Task.WhenEach(pending))
                await completed;
            NativeWorkflow.Require(process.ExitCode != 0 || await output);
            return process.ExitCode;
        }
        finally
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                    await process.WaitForExitAsync(CancellationToken.None);
                }
            }
            finally
            {
                operations.Cancel();
                try { await Task.WhenAll(pending); } catch { /* Never render child diagnostics. */ }
            }
        }

        async Task WriteEnvelopeAsync()
        {
            await process.StandardInput.BaseStream.WriteAsync(envelope, ioToken);
            process.StandardInput.Close();
        }
    }

    internal static async Task<bool> DrainProtocolAsync(TextReader reader, string runId, CancellationToken token)
    {
        char[] buffer = new char[8193];
        int length = 0, lines = 0;
        bool terminal = false;
        while (await reader.ReadAsync(buffer.AsMemory(start: length, length: 1), token) != 0)
        {
            NativeWorkflow.Require(length < 8192);
            if (buffer[length] != '\n') { length++; continue; }
            using var document = JsonDocument.Parse(new string(buffer, startIndex: 0, length));
            JsonElement record = document.RootElement;
            string? kind = record.GetProperty("record").GetString();
            NativeWorkflow.Require(!terminal && ++lines <= 10 && record.GetProperty("schemaVersion").GetInt32() == 1 &&
                record.GetProperty("profile").GetString() == "runtime-hardening" &&
                record.GetProperty("runId").GetString() == runId &&
                kind is "SCENARIO" or "REPORT");
            terminal = kind == "REPORT";
            length = 0;
        }
        NativeWorkflow.Require(length == 0);
        return terminal;
    }

    internal static Task PersistAsync(string path, RuntimeHardeningReport report, bool create) =>
        NativeWorkflow.WriteReportAsync(path, report, create);

    private static string RequiredPath(string name)
    {
        string path = Required(name);
        NativeWorkflow.Require(Path.IsPathFullyQualified(path));
        return path;
    }

    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value :
            throw new InvalidOperationException("runtime-hardening-input-missing");
}
