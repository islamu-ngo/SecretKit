using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.TestFixtures;

public sealed record NativeHostInputs
{
    public required string Purpose { get; init; }
    public required string Provider { get; init; }
    public required string Kind { get; init; }
    public required string Platform { get; init; }
    public required string SourceCommit { get; init; }
    public required long RunId { get; init; }
    public required int RunAttempt { get; init; }
    public required long JobId { get; init; }
    public required NativeProviderScope[] Scopes { get; init; }
    public required string[] Operations { get; init; }
}

public static class NativeConsumerLauncher
{
    public static async Task PrepareProducerAsync(string root, CancellationToken token)
    {
        NativeObservationReport.Require(Environment.GetEnvironmentVariable("SECRETKIT_NATIVE_SETTINGS") is null &&
            Environment.GetEnvironmentVariable("SECRETKIT_NATIVE_CONSUMER_SHA256") is null, "native-build-credentials");
        var (candidate, inputs, _) = ReadProducer(root);
        string output = ProducerDirectory(root);
        string executable = await InstalledInputs.RestoreAndBuildAsync(root, candidate, candidate.PrepareConsumer(output), token);
        string digest = ConsumerDigest(Path.GetDirectoryName(executable)!, inputs, RequiredValue("SECRETKIT_REPORT_JOB_ID"));
        await File.AppendAllTextAsync(path: RequiredPath("GITHUB_ENV"), contents: $"SECRETKIT_NATIVE_CONSUMER_SHA256={digest}\n", token);
    }

    private static (PackageCandidate Candidate, CandidateInputs Inputs, ReleaseScope Scope) ReadProducer(string root)
    {
        string inputPath = RequiredPath("SECRETKIT_NATIVE_INPUTS");
        NativeObservationReport.Require(Path.GetFileName(inputPath) == "candidate-inputs.json" &&
            Environment.GetEnvironmentVariable("SECRETKIT_NATIVE_REQUEST") is null &&
            Environment.GetEnvironmentVariable("SECRETKIT_PUBLIC_INSTALL_POLICY") is null, "native-producer-input");
        string directory = Path.GetDirectoryName(inputPath)!;
        var inputs = Candidate.ReadInputs(directory);
        var scope = Candidate.ValidateInputs(source: root, directory, inputs);
        NativeObservationReport.Require(scope.Version == RequiredValue("SECRETKIT_CANDIDATE_VERSION") &&
            Path.GetFullPath(RequiredPath("SECRETKIT_CANDIDATE_DIRECTORY")) == Path.GetFullPath(directory), "native-producer-input");
        var candidate = PackageCandidate.Select(root, version: scope.Version, directory, policy: scope.Policy);
        candidate.RequireOriginals(inputs.Manifest.Packages);
        return (candidate, inputs, scope);
    }

    private static string ProducerDirectory(string root) => Path.Combine(root, "artifacts", "native-consumers", "producer");

    // Include runtime configuration, dependency manifests and transitive assemblies in the step handoff.
    internal static string ConsumerDigest(string directory, CandidateInputs inputs, string job)
    {
        var files = new List<FileDigest>();
        Visit(new DirectoryInfo(directory));
        NativeObservationReport.Require(files.Count > 0, "native-empty-consumer");
        return Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(new { inputs, job, files }));

        void Visit(DirectoryInfo folder)
        {
            NativeObservationReport.Require((folder.Attributes & FileAttributes.ReparsePoint) == 0, "native-consumer-link");
            foreach (var file in folder.GetFiles().OrderBy(f => f.Name, StringComparer.Ordinal))
                files.Add(new(File: Path.GetRelativePath(relativeTo: directory, path: file.FullName),
                    Sha256: Manifest.Hash(Manifest.ReadFile(directory: folder.FullName, name: file.Name, 64 * 1024 * 1024))));
            foreach (var child in folder.GetDirectories().OrderBy(d => d.Name, StringComparer.Ordinal))
                Visit(child);
        }
    }

    public static async Task<MachineReport> RunFromEnvironmentAsync(string root, string provider, CancellationToken token,
        Func<NativeRunRequest, JsonElement, Func<NativeRunRequest, JsonElement, CancellationToken, Task<NativeRunResult>>,
            CancellationToken, Task<NativeRunResult>>? preview = null)
    {
        bool producer = Environment.GetEnvironmentVariable("SECRETKIT_NATIVE_REQUEST") is null;
        string reportPath = RequiredPath("SECRETKIT_NATIVE_REPORT");
        NativeHostInputs inputs;
        PackageCandidate candidate;
        CandidateInputs? candidateInputs = null;
        NativeObservationReport.Require(Environment.GetEnvironmentVariable("SECRETKIT_PUBLIC_INSTALL_POLICY") is null,
            "native-host-override");
        if (producer)
        {
            ReleaseScope scope;
            (candidate, candidateInputs, scope) = ReadProducer(root);
            NativeObservationReport.Require(scope.Policy != ReleaseProfile.Preview || preview is not null, "native-producer-input");
            inputs = ProducerInputs(candidateInputs, scope, provider, kind: RequiredValue("SECRETKIT_NATIVE_KIND"),
                platform: RequiredValue("SECRETKIT_NATIVE_PLATFORM"),
                long.Parse(RequiredValue("SECRETKIT_REPORT_JOB_ID"), CultureInfo.InvariantCulture));
        }
        else
        {
            NativeObservationReport.Require(Environment.GetEnvironmentVariable("SECRETKIT_NATIVE_INPUTS") is null,
                "native-host-override");
            inputs = NativeRunProtocol.Parse<NativeHostInputs>(await ReadAsync(RequiredPath("SECRETKIT_NATIVE_REQUEST"), token));
            NativeObservationReport.Require(inputs.Purpose == "development-observation", "native-host-override");
            candidate = PackageCandidate.FromEnvironment(root);
        }
        NativeObservationReport.Require(inputs.Provider == provider, "native-host-provider");
        (NativeRunRequest request, NativeReportContext context) = Prepare(root, candidate, inputs);
        NativeObservationReport.Require(candidateInputs is null ||
            candidateInputs.Manifest.Scope.Sha256 == request.ScopeSha256, "native-scope-substitution");
        string outputs = Path.Combine(root, "artifacts", "native-consumers", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outputs);
        string consumer;
        if (producer)
        {
            string binary = Path.Combine(ProducerDirectory(root), "bin", "Release", "net10.0");
            consumer = Path.Combine(binary, candidate.Policy == ReleaseProfile.Preview
                ? "SecretKit.InfisicalConsumer.dll" : "SecretKit.PackageConsumer.dll");
            NativeObservationReport.Require(RequiredValue("SECRETKIT_NATIVE_CONSUMER_SHA256") ==
                ConsumerDigest(binary, candidateInputs!, RequiredValue("SECRETKIT_REPORT_JOB_ID")), "native-consumer-drift");
            candidate.VerifyLoadedAssemblies(consumer, candidate.SelectedIds);
        }
        else
            consumer = await InstalledInputs.RestoreAndBuildAsync(root, candidate, candidate.PrepareConsumer(outputs), token);
        VerifyOriginals(candidate, inputs.SourceCommit, context.Packages);

        DateTimeOffset started = DateTimeOffset.UtcNow;
        NativeRunResult? measured = null;
        int exit = -1;
        string? failure = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        try
        {
            byte[] settingsBytes = producer ? Encoding.UTF8.GetBytes(RequiredValue("SECRETKIT_NATIVE_SETTINGS"))
                : await ReadAsync(RequiredPath("SECRETKIT_NATIVE_SETTINGS"), deadline.Token);
            try
            {
                if (request.Policy == ReleaseProfile.Preview)
                {
                    if (settingsBytes.Length > NativeRunProtocol.MaximumBytes) throw new InvalidOperationException();
                    using JsonDocument document = JsonDocument.Parse(settingsBytes,
                        new JsonDocumentOptions { MaxDepth = NativeRunProtocol.JsonOptions.MaxDepth });
                    NativeRunProtocol.RejectDuplicates(document.RootElement);
                    NativeObservationReport.Require(document.RootElement.EnumerateObject().Count() == 1, "native-preview-provider");
                    measured = await preview!(request, document.RootElement.GetProperty(provider), RunChild, deadline.Token);
                }
                else
                    measured = await ExecuteAsync(EncodePrivateInput(request, settingsBytes, producer), deadline.Token);
            }
            finally { CryptographicOperations.ZeroMemory(settingsBytes); }
        }
        catch (OperationCanceledException) { failure = token.IsCancellationRequested ? "unexpected-cancellation" : "deadline-exceeded"; }
        catch (Exception) { failure = "incomplete-execution"; }
        DateTimeOffset completed = DateTimeOffset.UtcNow;
        string os = measured?.Installation.OperatingSystem ??
            (OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsWindows() ? "windows" : "unsupported");
        var observedInstallation = new InstallationObservation(OperatingSystem: os,
            Architecture: measured?.Installation.Architecture ?? RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
            Framework: measured?.Installation.Framework ?? $"net{Environment.Version.Major}.0", ProcessExitCode: exit, ProjectReferences: 0, IsolatedCache: true, "candidate-only");
        MachineReport report = NativeObservationReport.Create(request, context, measured, observedInstallation,
            started, completed, exit, failure);
        await NativeObservationReport.WriteAsync(reportPath, report, CancellationToken.None);
        return report;

        Task<NativeRunResult> RunChild(NativeRunRequest stage, JsonElement settings, CancellationToken cancellation)
        {
            stage.Validate();
            NativeObservationReport.Require(stage.Policy == request.Policy && stage.ScopeSha256 == request.ScopeSha256 &&
                stage.RunId == request.RunId && stage.RunAttempt == request.RunAttempt && stage.JobId == request.JobId &&
                stage.SourceCommit == request.SourceCommit && stage.Kind == request.Kind && stage.Platform == request.Platform &&
                stage.Version == request.Version && stage.Scopes.Length == 1 && request.Scopes.Contains(stage.Scopes[0]) &&
                stage.Expected.All(request.Expected.Contains) && stage.Prerequisites.All(request.Prerequisites.Contains),
                "native-stage-binding");
            return ExecuteAsync(JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(stage, settings),
                NativeRunProtocol.JsonOptions), cancellation);
        }

        async Task<NativeRunResult> ExecuteAsync(byte[] stdin, CancellationToken cancellation)
        {
            string childReport = Path.Combine(outputs, Guid.NewGuid().ToString("N") + ".json");
            try
            {
                NativeObservationReport.Require(stdin.Length <= NativeRunProtocol.MaximumBytes, "native-input-size");
                exit = await ProcessAsync(root, [consumer, "native", provider, childReport], stdin, cancellation,
                    requireSilence: request.Policy == ReleaseProfile.Preview);
            }
            finally { CryptographicOperations.ZeroMemory(stdin); }
            NativeObservationReport.Require(request.Policy != ReleaseProfile.Preview || exit == 0, "native-stage-exit");
            return NativeRunProtocol.Parse<NativeRunResult>(await ReadAsync(childReport, cancellation));
        }
    }

    public static byte[] EncodePrivateInput(NativeRunRequest request, ReadOnlyMemory<byte> settingsBytes, bool producer)
    {
        NativeObservationReport.Require(settingsBytes.Length <= NativeRunProtocol.MaximumBytes, "native-input-size");
        using JsonDocument settings = JsonDocument.Parse(settingsBytes,
            new JsonDocumentOptions { MaxDepth = NativeRunProtocol.JsonOptions.MaxDepth });
        NativeRunProtocol.RejectDuplicates(settings.RootElement);
        JsonElement selected = producer ? settings.RootElement.GetProperty(request.Provider) : settings.RootElement;
        byte[] stdin = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(request, selected),
            NativeRunProtocol.JsonOptions);
        if (stdin.Length > NativeRunProtocol.MaximumBytes)
        {
            CryptographicOperations.ZeroMemory(stdin);
            throw new InvalidOperationException("native-input-size");
        }
        return stdin;
    }

    public static NativeHostInputs ProducerInputs(CandidateInputs inputs, ReleaseScope scope,
        string provider, string kind, string platform, long jobId)
    {
        NativeObservationReport.Require(inputs.SchemaVersion == 2 && inputs.Manifest.Policy == scope.Policy &&
            inputs.Purpose == "candidate-inputs-not-approved" && inputs.RunAttempt > 0 &&
            inputs.Manifest.SourceRunId > 0 && jobId > 0 && inputs.Manifest.Gates.Length == 0 &&
            inputs.Manifest.Version == scope.Version && inputs.Manifest.SourceCommit == scope.SourceCommit &&
            kind is "native-operations" or "live-conformance" &&
            platform is "linux-x64-net10.0" or "windows-x64-net10.0" &&
            ReleaseProfile.Providers(scope.Policy).Contains(provider), "native-producer-input");
        NativeProviderScope[] scopes = scope.ProviderScopes.Select(s => new NativeProviderScope
        {
            Label = s.Label,
            Provider = s.Provider,
            Deployment = s.Deployment,
            ApiVersion = s.ApiVersion,
            RuntimeIdentity = s.RuntimeIdentity,
            ObserverIdentity = s.ObserverIdentity,
            SetupIdentity = s.SetupIdentity,
            DeniedIdentity = s.DeniedIdentity,
            AdministrativeIdentity = s.AdministrativeIdentity
        }).ToArray();
        return new()
        {
            Purpose = "release-observation",
            Provider = provider,
            Kind = kind,
            Platform = platform,
            SourceCommit = scope.SourceCommit,
            RunId = inputs.Manifest.SourceRunId,
            RunAttempt = inputs.RunAttempt,
            JobId = jobId,
            Scopes = scopes,
            Operations = []
        };
    }

    public static (NativeRunRequest Request, NativeReportContext Context) Prepare(string root,
        PackageCandidate candidate, NativeHostInputs inputs)
    {
        NativeObservationReport.Require(inputs.Scopes.Length is > 0 and <= 64 &&
            inputs.Scopes.All(s => s.Provider is "Infisical" or "AzureKeyVault" && NativeRunRequest.ValidScope(s)) &&
            inputs.Scopes.Select(s => s.Label).Distinct().Count() == inputs.Scopes.Length &&
            inputs.Operations.Distinct().Count() == inputs.Operations.Length &&
            (inputs.Purpose != "release-observation" || inputs.Operations.Length == 0 &&
                inputs.Scopes.Select(s => s.Provider).ToHashSet(StringComparer.Ordinal).SetEquals(ReleaseProfile.Providers(candidate.Policy))),
            "native-operation-filter");
        var inventories = new List<AdmissionInventory>();
        var digests = new List<FileDigest>();
        string admission = Path.Combine(root, "docs/internal/releases/admission");
        byte[]? overlay = candidate.Policy == ReleaseProfile.Preview
            ? Manifest.ReadFile(directory: admission, name: ReleaseProfile.OverlayFile, 4 * 1024 * 1024) : null;
        foreach (string file in ReleaseProfile.InventoryFiles(candidate.Policy))
        {
            if (file == ReleaseProfile.OverlayFile)
            {
                digests.Add(new(file, Sha256: Manifest.Hash(overlay!)));
                continue;
            }
            byte[] bytes = Manifest.ReadFile(directory: admission, name: file, 4 * 1024 * 1024);
            AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(bytes);
            Admission.Validate(inventory, inventory.Operations.Select(o => o.Member).ToArray());
            foreach (FileDigest source in inventory.Sources)
                NativeObservationReport.Require(Manifest.Hash(Manifest.ReadFile(directory: Path.Combine(root, Path.GetDirectoryName(source.File)!),
                    name: Path.GetFileName(source.File), 4 * 1024 * 1024)) == source.Sha256, "native-admission-source");
            inventories.Add(overlay is null ? inventory : ReleaseProfile.Select(candidate.Policy, inventory, overlay));
            digests.Add(new(file, Sha256: Manifest.Hash(bytes)));
        }
        AdmissionInventory selected = inventories.Single(i => i.Provider == inputs.Provider);
        NativeObservationReport.Require(inputs.Operations.All(id => selected.Operations.Any(o => o.Id == id)),
            "native-unknown-operation");
        AdmissionOperation[] operations = selected.Operations.Where(o =>
            inputs.Operations.Length == 0 || inputs.Operations.Contains(o.Id, StringComparer.Ordinal)).ToArray();
        NativeProviderScope[] selectedScopes = inputs.Scopes.Where(s => s.Provider == inputs.Provider).ToArray();
        NativeOperation[] scopeOperations = inputs.Scopes.SelectMany(s => inventories.Single(i => i.Provider == s.Provider)
            .Operations.Where(o => inputs.Purpose == "release-observation" || s.Provider != inputs.Provider ||
                inputs.Operations.Length == 0 || inputs.Operations.Contains(o.Id, StringComparer.Ordinal))
            .SelectMany(o => o.Variants.Select(v => new NativeOperation(s.Provider, Operation: o.Id, Variant: v, Scope: s.Label, Depth: "complete")))).ToArray();
        ProviderScope[] scopes = inputs.Scopes.Select(s => new ProviderScope(s.Label, s.Provider, s.Deployment, s.ApiVersion,
            s.RuntimeIdentity, s.ObserverIdentity, s.SetupIdentity, s.DeniedIdentity, s.AdministrativeIdentity)).ToArray();
        var scope = new ReleaseScope(candidate.Version, inputs.SourceCommit, candidate.SelectedIds.ToArray(),
            scopeOperations, GateSemantics.Platforms.ToArray(), digests.ToArray(), candidate.Policy, scopes);
        NativeCaseDefinition[] expected = selectedScopes.SelectMany(s => operations.SelectMany(o =>
            o.Variants.SelectMany(v => o.RequiredCases.Select(c =>
                new NativeCaseDefinition(new() { Provider = inputs.Provider, Operation = o.Id, Variant = v, Scope = s.Label, Case = c }, o.Member)
                {
                    ObservationKind = candidate.Policy == ReleaseProfile.Preview
                        ? ReleaseProfile.ObservationKind(operation: o.Id, variant: v, @case: c) : null
                })))).ToArray();
        NativePrerequisiteKey[] prerequisites = selectedScopes.SelectMany(s => operations.SelectMany(o =>
            o.Prerequisites).Distinct().Select(p => new NativePrerequisiteKey(inputs.Provider, Scope: s.Label, Prerequisite: p))).ToArray();
        var request = new NativeRunRequest
        {
            Policy = candidate.Policy,
            Purpose = inputs.Purpose,
            Provider = inputs.Provider,
            Kind = inputs.Kind,
            Platform = inputs.Platform,
            Version = candidate.Version,
            SourceCommit = inputs.SourceCommit,
            ScopeSha256 = Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(scope, Manifest.JsonOptions)),
            RunId = inputs.RunId,
            RunAttempt = inputs.RunAttempt,
            JobId = inputs.JobId,
            Scopes = selectedScopes,
            Expected = expected,
            Prerequisites = prerequisites
        };
        request.Validate();
        PackageRecord[] packages = candidate.SelectedIds.Select(id =>
        {
            string file = $"{id}.{candidate.Version}.nupkg";
            using FileStream original = File.OpenRead(candidate.ArchivePath(id));
            return new PackageRecord(id, file, Sha256: Convert.ToHexStringLower(SHA256.HashData(original)));
        }).ToArray();
        VerifyOriginals(candidate, inputs.SourceCommit, packages);
        return (request, new(scope, packages, operations.Where(o => o.Contract == "contract-gap").Select(o => o.Id).ToArray()));
    }

    private static void VerifyOriginals(PackageCandidate candidate, string commit, PackageRecord[] packages)
    {
        foreach (PackageRecord package in packages)
        {
            using FileStream original = File.OpenRead(candidate.ArchivePath(package.Id));
            NativeObservationReport.Require(Convert.ToHexStringLower(SHA256.HashData(original)) == package.Sha256,
                "native-original-bytes");
            using ZipArchive archive = ZipFile.OpenRead(candidate.ArchivePath(package.Id));
            using Stream stream = archive.GetEntry(package.Id + ".nuspec")!.Open();
            using XmlReader reader = XmlReader.Create(stream, new XmlReaderSettings
            { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 65536 });
            XElement metadata = XDocument.Load(reader).Descendants().Single(e => e.Name.LocalName == "repository");
            NativeObservationReport.Require(metadata.Attribute("commit")?.Value == commit &&
                metadata.Attribute("url")?.Value == Manifest.Repository && metadata.Attribute("type")?.Value == "git",
                "native-original-source");
        }
    }

    public static async Task<int> ProcessAsync(string root, string[] arguments, byte[]? stdin, CancellationToken token,
        Stream? evaluation = null, bool requireSilence = false)
    {
        NativeObservationReport.Require(evaluation is null || stdin is null && !requireSilence,
            "native-output-capture");
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = root,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };
        // A native credential belongs only in redirected stdin, not the build or child environment.
        process.StartInfo.Environment.Clear();
        foreach (string key in new[] { "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR",
            "TEMP", "TMP", "TMPDIR", "DOTNET_ROOT", "DOTNET_ROOT_X64", "DOTNET_CLI_HOME" })
            if (Environment.GetEnvironmentVariable(key) is string value)
                process.StartInfo.Environment[key] = value;
        process.StartInfo.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        foreach (string argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        token.ThrowIfCancellationRequested();
        process.Start();
        Task<bool> output = DrainAsync(source: process.StandardOutput.BaseStream, target: evaluation);
        Task<bool> error = DrainAsync(source: process.StandardError.BaseStream, target: null);
        try
        {
            if (stdin is not null) await process.StandardInput.BaseStream.WriteAsync(stdin, token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(token);
            bool[] written = await Task.WhenAll(output, error);
            NativeObservationReport.Require(!requireSilence || !written.Contains(true), "native-unexpected-output");
            return process.ExitCode;
        }
        catch
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(CancellationToken.None);
            await Task.WhenAll(output, error);
            throw;
        }

        static async Task<bool> DrainAsync(Stream source, Stream? target)
        {
            if (target is not null)
            {
                await source.CopyToAsync(target);
                return true;
            }
            // Detect arbitrary child output without retaining credential-bearing text.
            byte[] first = new byte[1];
            if (await source.ReadAsync(first) == 0) return false;
            CryptographicOperations.ZeroMemory(first);
            await source.CopyToAsync(Stream.Null);
            return true;
        }
    }

    private static async Task<byte[]> ReadAsync(string path, CancellationToken token)
    {
        await using FileStream stream = File.OpenRead(path);
        return await NativeRunProtocol.ReadBoundedAsync(stream, token);
    }
    private static string RequiredPath(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value))
            throw new InvalidOperationException("native-gate-input-missing");
        return value;
    }
    private static string RequiredValue(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrWhiteSpace(value)) throw new InvalidOperationException("native-gate-input-missing");
        return value;
    }
}
