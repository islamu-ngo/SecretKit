using System.Diagnostics;
using System.Globalization;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Xml.Linq;

namespace SecretKit.Release;

public sealed record VerificationHost(string Name, string Lane, string? Filter = null, int Minimum = 1);

public static class Verification
{
    internal static async Task<int> RunOfflineAsync(string source, IEnumerable<VerificationHost> rules,
        IReadOnlyDictionary<string, string> expected, TextWriter output, CancellationToken cancellationToken)
    {
        int failed = 0;
        foreach (var group in rules.GroupBy(rule => rule.Name))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var snapshot = new OfflineSnapshot(source, group.Key);
                await SelectionValidation.RunApprovedAsync(group, async (rule, token) =>
                {
                    var start = OfflineProcess.StartInfo(snapshot, rule, discovery: true);
                    var result = await OfflineProcess.RunAsync(start, TimeSpan.FromSeconds(45), token);
                    Guard.Require(result.Exit == 0, "verification-discovery-exit");
                    return result.Output;
                }, async (rule, token) =>
                {
                    var start = OfflineProcess.StartInfo(snapshot, rule, discovery: false);
                    var result = await OfflineProcess.RunAsync(start, TimeSpan.FromMinutes(3), token);
                    output.WriteLine($"verification-result:{rule.Name}:{result.Exit}:{rule.Filter}");
                    if (result.Exit != 0) Interlocked.Exchange(ref failed, 1);
                }, snapshot.Verify, expected, cancellationToken);
            }
            catch (Exception error) when (error is ReleaseException or IOException or UnauthorizedAccessException
                or BadImageFormatException or System.ComponentModel.Win32Exception)
            {
                string reason = error is ReleaseException ? error.Message : "verification-isolation";
                output.WriteLine($"verification-blocked:{group.Key}:{reason}");
                failed = 1;
            }
        }
        return failed;
    }

    public const string PublicInstallFilter =
        "/*/*/(PackageInstallTests|PackageSelectionTests|PlatformInstallTests|ArchitectureBoundaryTests)/*";

    internal static IReadOnlyList<VerificationHost> PublicInstallHosts(string policy) => policy switch
    {
        ReleaseProfile.Complete => [Hosts.Single(host => host.Lane == "public-install")],
        ReleaseProfile.Preview =>
        [
            new("SecretKit.Package.Tests", "public-install", "/*/*/PackedReadmeTests/*"),
            new("SecretKit.Package.Tests", "public-install",
                "/*/*/PackageInstallTests/MinimalFamilyInstallsAndRunsWithoutProjectReferencesOrApplicationFrameworks"),
            new("SecretKit.Package.Tests", "public-install", "/*/*/(PreviewInputTests|PlatformInstallTests)/*", 16)
        ],
        _ => throw new ReleaseException("verification-public-install-policy")
    };

    public static IReadOnlyList<VerificationHost> Hosts { get; } = Array.AsReadOnly<VerificationHost>(
    [
        new("SecretKit.Core.Tests", "ordinary"),
        new("SecretKit.Infisical.Tests", "ordinary"),
        new("SecretKit.AzureKeyVault.Tests", "ordinary"),
        new("SecretKit.Consumer.Tests", "ordinary"),
        new("SecretKit.Assessment.Tests", "ordinary"),
        new("SecretKit.Configuration.Tests", "ordinary"),
        new("SecretKit.Hosting.Tests", "ordinary"),
        new("SecretKit.Infisical.Management.Tests", "ordinary"),
        new("SecretKit.AzureKeyVault.Management.Tests", "ordinary"),
        new("SecretKit.Release.Tests", "ordinary"),
        new("SecretKit.ProviderContract.Tests", "ordinary"),
        new("SecretKit.Architecture.Tests", "ordinary", Minimum: 26),
        new("SecretKit.CodeStyle.Analyzers.Tests", "ordinary", Minimum: 88),
        new("SecretKit.Package.Tests", "post-pack", Minimum: 127),
        new("SecretKit.Demo.Tests", "post-pack", Minimum: 67),
        new("SecretKit.Release.Tests", "post-pack"),
        new("SecretKit.Package.Tests", "public-install", PublicInstallFilter, 27),
        .. InfisicalSelections.Rows,
        .. AzureSelections.Rows
    ]);

    public static void ValidateCoverage(string source, IReadOnlyList<VerificationHost> hosts)
    {
        Manifest.ExactSet(hosts.Where(host => host.Lane != "offline-conformance").Select(host => host.Name).Distinct(),
            Discover("SecretKit.slnx"), "verification-host-coverage");
        Manifest.ExactSet(hosts.Where(host => host.Lane == "offline-conformance").Select(host => host.Name).Distinct(),
            Discover("SecretKit.Conformance.slnx"), "verification-conformance-host-coverage");
        // These selections are an offline safety boundary, independent of the
        // solution inventory. A whole conformance host is never an admissible lane.
        Manifest.ExactSet(hosts.Where(host => host.Lane == "offline-conformance")
            .Select(SelectionValidation.Key),
            ApprovedSelections.Rows.Keys, "verification-offline-coverage");

        IEnumerable<string> Discover(string solution)
        {
            foreach (XElement project in XDocument.Load(Path.Combine(source, solution)).Descendants("Project"))
            {
                string path = project.Attribute("Path")!.Value;
                XDocument definition = XDocument.Load(Path.Combine(source, path));
                if (definition.Descendants("IsTestProject").Any(element => element.Value == "true"))
                    yield return Path.GetFileNameWithoutExtension(path);
            }
        }
    }

    public static async Task<int> RunAsync(string source, string lane,
        IReadOnlyDictionary<string, string>? inputs = null, bool collectCoverage = false)
    {
        source = Path.GetFullPath(source);
        Guard.Require(!collectCoverage || lane == "ordinary", "verification-coverage-lane");
        Guard.Require(lane is "ordinary" or "post-pack" or "offline-conformance" or "public-install" or "release-source", "verification-lane");
        Guard.Require(lane != "post-pack" || inputs is not null, "verification-post-pack-inputs");
        IEnumerable<VerificationHost> selectedHosts = Hosts.Where(host => host.Lane == lane);
        if (lane == "release-source")
        {
            Guard.Require(inputs is null, "verification-release-inputs");
            selectedHosts = [Hosts.Single(host => host.Lane == "ordinary" && host.Name == "SecretKit.Release.Tests")];
        }
        if (lane == "public-install")
        {
            string[] selectors = ["SECRETKIT_CANDIDATE_DIRECTORY", "SECRETKIT_CANDIDATE_VERSION",
                "SECRETKIT_PLATFORM_OBSERVATION"];
            var selected = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string selector in selectors)
            {
                string? value = inputs is null ? Environment.GetEnvironmentVariable(selector) :
                    inputs.GetValueOrDefault(selector);
                Guard.Require(!string.IsNullOrWhiteSpace(value), "verification-public-install-inputs");
                selected.Add(selector, value!);
            }
            Guard.Require(Path.IsPathFullyQualified(selected[selectors[0]]) &&
                Path.IsPathFullyQualified(selected[selectors[2]]), "verification-public-install-paths");
            CandidateInputs candidate = Candidate.ReadInputs(selected[selectors[0]]);
            ReleaseScope scope = Candidate.ValidateInputs(source, selected[selectors[0]], candidate);
            Guard.Require(candidate.Manifest.Version == selected[selectors[1]], "verification-public-install-version");
            selectedHosts = PublicInstallHosts(scope.Policy);
            selected.Add("SECRETKIT_PUBLIC_INSTALL_POLICY", scope.Policy);
            inputs = selected;
        }
        Guard.Require(lane != "offline-conformance" || inputs is null, "verification-offline-inputs");
        ValidateCoverage(source, Hosts);
        if (lane == "offline-conformance")
        {
            using var cancellation = new CancellationTokenSource();
            void Cancel(object? sender, ConsoleCancelEventArgs signal)
            {
                signal.Cancel = true;
                cancellation.Cancel();
            }

            Console.CancelKeyPress += Cancel;
            try
            {
                return await RunOfflineAsync(source, Hosts.Where(host => host.Lane == lane),
                    ApprovedSelections.Rows, Console.Out, cancellation.Token);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            {
                return 1;
            }
            finally
            {
                Console.CancelKeyPress -= Cancel;
            }
        }
        CodeCoverage? coverage = collectCoverage ? new CodeCoverage(source) : null;
        bool failed = false;
        foreach (VerificationHost host in selectedHosts)
        {
            string executable = Path.Combine(source, "tests", host.Name, "bin", "Release", "net10.0", host.Name + ".dll");
            if (!File.Exists(executable))
            {
                Console.WriteLine($"verification-result:{host.Name}:missing:{host.Filter}");
                failed = true;
                continue;
            }
            var arguments = new List<string> { executable, "--minimum-expected-tests",
                host.Minimum.ToString(CultureInfo.InvariantCulture), "--zero-tests-policy", "strict" };
            coverage?.Configure(host.Name, arguments);
            string? filter = host.Name == "SecretKit.Release.Tests" ? ReleaseFilter(executable, lane) : host.Filter;
            if (filter is not null)
                arguments.AddRange(["--treenode-filter", filter]);
            if (lane is "post-pack" or "public-install")
                arguments.AddRange(["--maximum-parallel-tests", "2"]);
            try
            {
                int exit = await RunProcessAsync(source, arguments, inputs);
                Console.WriteLine($"verification-result:{host.Name}:{exit}:{host.Filter}");
                failed |= exit != 0;
            }
            catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
            {
                Console.WriteLine($"verification-result:{host.Name}:launch-failed:{host.Filter}");
                failed = true;
            }
        }
        if (lane == "ordinary")
            foreach (string sample in new[] { "RuntimeConfiguration", "ProviderAssessment" })
            {
                string executable = Path.Combine(source, "samples", sample, "bin", "Release", "net10.0", sample + ".dll");
                if (!File.Exists(executable))
                {
                    Console.WriteLine($"verification-result:{sample}:missing");
                    failed = true;
                    continue;
                }
                try
                {
                    int exit = await RunProcessAsync(source, [executable]);
                    Console.WriteLine($"verification-result:{sample}:{exit}");
                    failed |= exit != 0;
                }
                catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
                {
                    Console.WriteLine($"verification-result:{sample}:launch-failed");
                    failed = true;
                }
            }
        if (coverage is not null) failed |= !coverage.Verify();
        return failed ? 1 : 0;
    }

    private static string ReleaseFilter(string executable, string lane)
    {
        using FileStream input = File.OpenRead(executable);
        using var image = new PEReader(input);
        MetadataReader metadata = image.GetMetadataReader();
        string[] classes = metadata.TypeDefinitions.Select(metadata.GetTypeDefinition)
            .Where(type => type.GetMethods().Any(method =>
                metadata.GetMethodDefinition(method).GetCustomAttributes().Any(attribute =>
                {
                    EntityHandle constructor = metadata.GetCustomAttribute(attribute).Constructor;
                    if (constructor.Kind != HandleKind.MemberReference) return false;
                    EntityHandle owner = metadata.GetMemberReference((MemberReferenceHandle)constructor).Parent;
                    return owner.Kind == HandleKind.TypeReference &&
                        metadata.GetString(metadata.GetTypeReference((TypeReferenceHandle)owner).Name) == "TestAttribute";
                })))
            .Select(type => metadata.GetString(type.Name)).Order(StringComparer.Ordinal).ToArray();
        string[] installed = ["ArchiveTests", "NativeObservationReportTests"];
        Guard.Require(installed.All(classes.Contains) && classes.Length > installed.Length, "verification-release-coverage");
        string[] selected = classes.Where(name => installed.Contains(name) == (lane == "post-pack")).ToArray();
        return "/*/*/(" + string.Join('|', selected) + ")/*";
    }

    internal static async Task<int> RunProcessAsync(string source, IEnumerable<string> arguments,
        IReadOnlyDictionary<string, string>? inputs = null)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = source,
            UseShellExecute = false
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        foreach (string key in start.Environment.Keys.Where(key =>
            key.StartsWith("SECRETKIT_", StringComparison.Ordinal)).ToArray())
            start.Environment.Remove(key);
        start.Environment["MSBUILDTERMINALLOGGER"] = "off";
        if (inputs is not null)
            foreach ((string key, string value) in inputs) start.Environment[key] = value;
        using Process process = Process.Start(start) ?? throw new IOException("verification-launch");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }
}
