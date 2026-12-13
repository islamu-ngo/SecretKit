using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace SecretKit.Release;

internal static class OfflineProcess
{
    internal static ProcessStartInfo StartInfo(OfflineSnapshot snapshot, VerificationHost rule, bool discovery)
    {
        const string sandbox = "/usr/bin/bwrap";
        Guard.Require(OperatingSystem.IsLinux() && File.Exists(sandbox), "verification-isolation");
        string runtime = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "../../.."));
        var start = new ProcessStartInfo(sandbox)
        {
            WorkingDirectory = snapshot.Root,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        SetEnvironment(start);
        // A fresh mount, process and network namespace per invocation. Loopback
        // belongs only to this fixture. No parent profile or checkout is mounted.
        string[] arguments =
        [
            "--unshare-net", "--unshare-pid", "--die-with-parent", "--new-session",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
            "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
            "--ro-bind", "/bin", "/bin", "--ro-bind", runtime, "/runtime",
            "--ro-bind", snapshot.Root, "/app", "--chdir", "/app",
            "/runtime/dotnet", "/app/" + snapshot.AssemblyPath, "--no-banner",
            "--results-directory", "/tmp/results", "--treenode-filter", rule.Filter!
        ];
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        if (discovery)
        {
            start.ArgumentList.Add("--list-tests");
            start.ArgumentList.Add("json");
        }
        else
        {
            start.ArgumentList.Add("--minimum-expected-tests");
            start.ArgumentList.Add(rule.Minimum.ToString(CultureInfo.InvariantCulture));
            start.ArgumentList.Add("--zero-tests-policy");
            start.ArgumentList.Add("strict");
        }
        return start;
    }

    internal static void SetEnvironment(ProcessStartInfo start)
    {
        start.Environment.Clear();
        start.Environment["PATH"] = "/runtime:/usr/bin:/bin";
        start.Environment["DOTNET_ROOT"] = "/runtime";
        start.Environment["DOTNET_PROCESSOR_COUNT"] = "2";
        start.Environment["HOME"] = "/tmp";
        start.Environment["DOTNET_CLI_HOME"] = "/tmp";
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
    }

    internal static async Task<(int Exit, byte[] Output)> RunAsync(ProcessStartInfo start,
        TimeSpan limit, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(limit);
        using Process child = Process.Start(start) ?? throw new IOException("verification-launch");
        child.StandardInput.Close();
        using var stop = deadline.Token.Register(() =>
        {
            try { child.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { } // Already exited.
        });
        Task<byte[]> stdout = DrainAsync(child.StandardOutput.BaseStream, 4 * 1024 * 1024);
        Task<byte[]> stderr = DrainAsync(child.StandardError.BaseStream, 64 * 1024);
        try
        {
            await Task.WhenAll(stdout, stderr, child.WaitForExitAsync(deadline.Token));
            return (child.ExitCode, await stdout);
        }
        catch (Exception) when (deadline.IsCancellationRequested)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new ReleaseException("verification-child-limit");
        }
        finally
        {
            if (!child.HasExited) child.Kill(entireProcessTree: true);
            await child.WaitForExitAsync();
        }

        async Task<byte[]> DrainAsync(Stream stream, int maximum)
        {
            try
            {
                using var output = new MemoryStream();
                byte[] buffer = new byte[8192];
                int read;
                while ((read = await stream.ReadAsync(buffer, deadline.Token)) != 0)
                {
                    Guard.Require(output.Length + read <= maximum, "verification-child-limit");
                    output.Write(buffer, 0, read);
                }
                return output.ToArray();
            }
            catch
            {
                await deadline.CancelAsync();
                throw;
            }
        }
    }
}
