using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static partial class LocalProfileConformance
{
    internal static LocalNativeInput Admit(byte[] bytes, LocalNativeBinding frozen)
    {
        LocalNativeInput input = NativeWorkflow.Parse(bytes);
        // The file is setup selection only. Causal claims come exclusively from
        // this host's newly observed issuance, never an imported proof envelope.
        NativeWorkflow.Require(SameBinding(left: input.Binding, right: frozen) && input.Settings.Issuance is null);
        return input;
    }

    internal static bool SameBinding(LocalNativeBinding left, LocalNativeBinding right) =>
        left.Version == right.Version && left.ProfileSha256 == right.ProfileSha256 &&
        left.SourceSha256 == right.SourceSha256 && left.RecordSha256 == right.RecordSha256 &&
        left.Packages.All(p => p is not null) && right.Packages.All(p => p is not null) &&
        left.Packages.OrderBy(p => p.Id, StringComparer.Ordinal)
            .SequenceEqual(right.Packages.OrderBy(p => p.Id, StringComparer.Ordinal));

    internal static LocalNativeBinding Freeze(string root, string originals, string recordDirectory)
    {
        LocalQualificationRecord record = LocalQualification.Check(source: root, originals, directory: recordDirectory);
        byte[] bytes = Manifest.ReadFile(directory: recordDirectory, name: LocalQualification.RecordFile, 4 * 1024 * 1024);
        // Require the checked record to be the very bytes bound to the launch.
        NativeWorkflow.Require(Manifest.Parse<LocalQualificationRecord>(bytes) is { } reopened &&
            JsonSerializer.Serialize(record, Manifest.JsonOptions) == JsonSerializer.Serialize(reopened, Manifest.JsonOptions));
        return new(record.Version, ProfileSha256: record.Profile.Sha256, SourceSha256: record.Source.Sha256, RecordSha256: Manifest.Hash(bytes),
            record.Packages.Select(p => new LocalNativePackage(p.Id, p.Sha256)).ToArray());
    }

    internal static byte[] ReadProtectedInput(string path)
    {
        NativeWorkflow.Require(Path.IsPathFullyQualified(path));
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = File.GetUnixFileMode(path);
            NativeWorkflow.Require((mode & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite)) == 0);
        }
        return Manifest.ReadFile(Path.GetDirectoryName(path)!, Path.GetFileName(path), 131072);
    }

    internal static async Task<ConsumerInstallation> InstallAsync(string root, string originals, string records,
        string output, CancellationToken token)
    {
        LocalNativeBinding before = Freeze(root, originals, recordDirectory: records);
        LocalPackageCandidate candidate = LocalPackageCandidate.Select(directory: originals, before.Version);
        ConsumerInstallation installation = candidate.PrepareConsumer(output, mode: "full");
        string project = Path.Combine(root, "tests/fixtures/SecretKit.InfisicalConsumer/SecretKit.InfisicalConsumer.csproj");
        var restored = await OwnedProcess.RunAsync("dotnet",
            ["restore", project, "--configfile", installation.Configuration, .. installation.Properties],
            root, cancellationToken: token);
        NativeWorkflow.Require(restored.ExitCode == 0);
        string assets = Path.Combine(installation.Intermediate, "project.assets.json");
        candidate.VerifyRestored(assetsPath: assets, cache: installation.Packages, mode: "full");
        var built = await OwnedProcess.RunAsync("dotnet",
            ["build", project, "--configuration", "Release", "--no-restore", .. installation.Properties],
            root, cancellationToken: token);
        NativeWorkflow.Require(built.ExitCode == 0);
        candidate.VerifyRestored(assetsPath: assets, cache: installation.Packages, mode: "full");
        NativeWorkflow.Require(SameBinding(left: before, right: Freeze(root, originals, recordDirectory: records)));
        return installation;
    }

    internal static Task<LocalNativeReport> RunFromEnvironmentAsync() =>
        RunSelectedAsync(causal: false);
    internal static Task<LocalNativeReport> RunCausalFromEnvironmentAsync() =>
        RunSelectedAsync(causal: true, enterprise:
            Environment.GetEnvironmentVariable("SECRETKIT_ENTERPRISE_HARDENING_COHORT") is { Length: > 0 });

    internal static void RequireFullNativeReport(LocalNativeReport report)
    {
        NativeWorkflow.Require(report.Cases.Length == 21 &&
            report.Cases.All(c => c.Id == "deployment-binding" || c.Status == "passed") &&
            report.SupplementalCases.Length == 6 && report.SupplementalCases.All(c => c.Status == "passed") &&
            report.ProducerCleanup.Status == "complete" && report.CreateEffect == DispatchEvidence.Applied);
        // The child report records causal observations, not provider authority for this bearer.
        throw new InvalidOperationException("local-native-provider-authority-unavailable");
    }

    private static async Task<LocalNativeReport> RunSelectedAsync(bool causal, bool enterprise = false)
    {
        // These are live-only inputs. The separately filterable offline class never enters here.
        NativeWorkflow.Require(Required("SECRETKIT_LOCAL_NATIVE_AUTHORITY") == "owned-local-native-execution" &&
            Required("SECRETKIT_LOCAL_PROFILE") == "infisical-runtime");
        string root = RequiredPath("SECRETKIT_LOCAL_SOURCE");
        string originals = RequiredPath("SECRETKIT_LOCAL_ORIGINALS");
        string records = RequiredPath("SECRETKIT_LOCAL_RECORD");
        string inputPath = RequiredPath("SECRETKIT_LOCAL_NATIVE_INPUT");
        string reportPath = RequiredPath("SECRETKIT_LOCAL_NATIVE_REPORT");
        string? enterpriseCohort = enterprise ? RequiredPath("SECRETKIT_ENTERPRISE_HARDENING_COHORT") : null;
        NativeWorkflow.Require(!File.Exists(reportPath) && !Directory.Exists(reportPath));
        LocalNativeBinding binding = Freeze(root, originals, recordDirectory: records);
        byte[] bytes = ReadProtectedInput(inputPath);
        try
        {
            LocalNativeInput input = Admit(bytes, binding);
            LocalNativeReport initial = NativeWorkflow.EmptyReport(input);
            // A report with the complete denominator exists before any pod/provider dispatch.
            await NativeWorkflow.WriteReportAsync(reportPath, initial, create: true);
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
            if (!causal)
                return await RunSuppliedAsync(root, originals, records, reportPath, bytes, input, initial, deadline.Token);
            EnterpriseHardeningNativeSelection? enterpriseSelection = null;
            if (enterprise)
            {
                var sdk = await OwnedProcess.RunAsync("dotnet", ["--version"], root, cancellationToken: deadline.Token);
                NativeWorkflow.Require(sdk.ExitCode == 0);
                enterpriseSelection = SelectEnterpriseCohort(root, enterpriseCohort!, binding, sdk.Output.Trim());
            }
            LocalNativeSettings settings = input.Settings;
            NativeWorkflow.Require(settings.AllowLoopbackDevelopmentHttp);
            using var setup = SecretMaterial.FromText(settings.Setup.Token);
            using var sandbox = new OwnedSandbox(new Uri(settings.Origin), settings.Owner, settings.OrganizationId, setup);
            await sandbox.VerifyAsync(root, deadline.Token);
            string output = Path.Combine(root, "artifacts/local-native", Guid.NewGuid().ToString("N"));
            ConsumerInstallation installation = await InstallAsync(root, originals, records, output, deadline.Token);
            NativeWorkflow.Require(SameBinding(left: binding, right: Freeze(root, originals, recordDirectory: records)));
            var proof = new LocalNativeProof(sandbox, settings, binding,
                Path.Combine(output, "producer-ledger.jsonl"));
            string childReport = Path.Combine(output, "native-report.json");
            LocalNativeReport report = initial with { ProofRun = proof.RunId };
            byte[]? producedBytes = null;
            await RunWithReleaseAsync(RunProofAsync, proof.DisposeAsync);
            return report;

            async Task RunProofAsync()
            {
                if (enterpriseSelection is not null) proof.SelectEnterprise(enterpriseSelection);
                try
                {
                    await RunCausalPhasesAsync(ExecuteAsync, reconcile: cleanupToken => ReconcileCleanupAsync(report,
                        () => proof.RemoveSecretAsync(project: settings.ProjectId, settings.Environment, settings.Folder,
                            key: settings.WriteKey, cleanupToken), () => NativeWorkflow.WriteReportAsync(reportPath, report, create: false)),
                        finalize: cleanupToken => FinalizeCausalReportAsync(report, () => proof.CleanupAsync(cleanupToken),
                            () => NativeWorkflow.WriteReportAsync(reportPath, report, create: false)));
                }
                finally
                {
                    if (producedBytes is not null) Array.Clear(producedBytes);
                }
                if (enterpriseSelection is not null)
                {
                    NativeWorkflow.Require(enterpriseSelection ==
                        SelectEnterpriseCohort(root, enterpriseCohort!, binding, enterpriseSelection.Sdk));
                    ValidateInstalledEnterpriseObservation(proof, enterpriseSelection, binding, report);
                }
                RequireFullNativeReport(report);
            }

            async Task ExecuteAsync()
            {
                producedBytes = await proof.ProduceAsync(deadline.Token);
                input = proof.AdmitProduced(producedBytes);
                settings = input.Settings;
                report = NativeWorkflow.EmptyReport(input);
                await NativeWorkflow.WriteReportAsync(reportPath, report, create: false);
                proof.BeginChild();
                await LaunchAsync(root, binary: Path.Combine(installation.Binary,
                    "Release/net10.0/SecretKit.InfisicalConsumer.dll"), report: childReport, producedBytes,
                    settings.Recreate ? Recreate : null,
                    observed => proof.ObserveChildReport(observed, validated => report = validated), proof, deadline.Token);
                NativeWorkflow.Require(SameBinding(left: binding, right: Freeze(root, originals, recordDirectory: records)));
                ValidateReport(report, binding, proof);
            }

            async Task Recreate()
            {
                await proof.RecreateAsync(settings, deadline.Token);
            }
        }
        finally { Array.Clear(bytes); }
    }

    // A deliberately different observation mode: supplied tokens remain opaque
    // and unqualified. Fresh issuance never upgrades these actors or this report.
    private static async Task<LocalNativeReport> RunSuppliedAsync(string root, string originals, string records,
        string reportPath, byte[] bytes, LocalNativeInput input, LocalNativeReport initial, CancellationToken token)
    {
        var settings = input.Settings;
        if (settings.AllowLoopbackDevelopmentHttp)
        {
            using var setup = SecretMaterial.FromText(settings.Setup.Token);
            using var sandbox = new OwnedSandbox(new(settings.Origin), settings.Owner, settings.OrganizationId, setup);
            await sandbox.VerifyAsync(root, token);
        }
        string output = Path.Combine(root, "artifacts/local-native", Guid.NewGuid().ToString("N"));
        var installation = await InstallAsync(root, originals, records, output, token);
        NativeWorkflow.Require(SameBinding(left: input.Binding, right: Freeze(root, originals, recordDirectory: records)));
        using var tokens = new LocalNativeTokens(settings.Setup.Token);
        await using var client = new InfisicalConnection(new(settings.Origin), tokens,
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = settings.AllowLoopbackDevelopmentHttp });
        var clientSecrets = new InfisicalSecretClient(client);
        SecretReference Select(string key) => new(client.Authority,
            new InfisicalSecretAddress(settings.ProjectId, settings.Environment, settings.Folder, key));
        var before = await clientSecrets.ReadNativeAsync(Select(settings.WriteKey), token);
        if (before.IsSuccess) before.Value.Dispose();
        NativeWorkflow.Require(before.Error?.Code == SecretErrorCode.Absent);
        return await ObserveSuppliedWriteAsync(input, initial, Path.Combine(output, "supplied-write-ledger.jsonl"),
            async (ledger, observe) =>
            {
                await LaunchAsync(root, binary: Path.Combine(installation.Binary, "Release/net10.0/SecretKit.InfisicalConsumer.dll"),
                    report: Path.Combine(output, "native-report.json"), bytes, settings.Recreate ? () => Recreate(ledger) : null,
                    observe, null, token, ledger.Run);
                NativeWorkflow.Require(SameBinding(left: input.Binding, right: Freeze(root, originals, recordDirectory: records)));
            },
            async () =>
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                return await Remove(settings.WriteKey, cleanup.Token);
            }, report => NativeWorkflow.WriteReportAsync(reportPath, report, create: false));

        async Task<bool> Remove(string key, CancellationToken ct, LocalProducerLedger? ledger = null)
        {
            var reference = new SecretReference(client.Authority,
                new InfisicalBulkAddress(settings.ProjectId, settings.Environment, settings.Folder));
            var authority = new InfisicalNativeAuthority(client.Authority, tokens,
                settings.ProjectId, settings.Environment, settings.Folder);
            InfisicalBulkSecret[] items = [new InfisicalBulkSecret(key)];
            var receipt = new InfisicalBulkReceipt(client, reference, items, InfisicalBulkOperation.Delete);
            return ledger is null ? await Delete() : await TrackSuppliedMutationAsync(ledger,
                "host-recreate-delete", SuppliedCoordinates(settings, key), () => receipt.Evidence, Delete);

            async Task<bool> Delete()
            {
                var removed = await clientSecrets.DeleteSecretsAsync(reference, items, authority, receipt, ct);
                return removed.IsSuccess && removed.Value.AllApplied && receipt.Evidence == DispatchEvidence.Applied;
            }
        }
        async Task Recreate(LocalProducerLedger ledger)
        {
            NativeWorkflow.Require(await Remove(settings.ReadKey, token, ledger));
            using var material = SecretMaterial.FromText(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
            var reference = Select(settings.ReadKey);
            var receipt = client.CreateReceipt(reference);
            NativeWorkflow.Require(await TrackSuppliedMutationAsync(ledger, "host-recreate-create",
                SuppliedCoordinates(settings, settings.ReadKey), () => receipt.Evidence, async () =>
                {
                    var created = await clientSecrets.CreateAsync(reference, material, receipt, token);
                    return created.IsSuccess && created.Value.Disposition == InfisicalChangeDisposition.Applied &&
                        receipt.Evidence == DispatchEvidence.Applied;
                }));
        }
    }

    private static string?[] SuppliedCoordinates(LocalNativeSettings settings, string key) =>
        [settings.OrganizationId, settings.ProjectId, settings.Environment, settings.Folder, key, settings.Origin];

    internal static async Task<bool> TrackSuppliedMutationAsync(LocalProducerLedger ledger, string operation,
        string?[] coordinates, Func<DispatchEvidence> effect, Func<Task<bool>> send)
    {
        int attempt = ledger.Begin(operation, coordinates: coordinates);
        ledger.Effect(attempt, DispatchEvidence.PossiblyDispatched);
        bool result = false;
        List<Exception> failures = [];
        try { result = await send(); }
        catch (Exception error) { failures.Add(error); }
        try { ledger.Effect(attempt, effect(), acknowledged: true); }
        catch (Exception error) { failures.Add(error); }
        ThrowFailures(failures, "supplied-recreation-receipt-failed");
        return result;
    }

    internal static async Task<LocalNativeReport> ObserveSuppliedWriteAsync(LocalNativeInput input,
        LocalNativeReport initial, string ledgerPath, Func<LocalProducerLedger, Action<LocalNativeReport>, Task> launch,
        Func<Task<bool>> remove, Func<LocalNativeReport, Task> persist)
    {
        var settings = input.Settings;
        var coordinates = SuppliedCoordinates(settings, settings.WriteKey);
        string target = "fixture:" + settings.ProjectId + ":" + settings.WriteKey;
        using var ledger = new LocalProducerLedger(settings.Owner, run: Guid.NewGuid().ToString("N"), path: ledgerPath);
        int create = ledger.Begin(kind: "child-create", parent: target, coordinates);
        int update = ledger.Begin(kind: "child-update", parent: target, coordinates);
        ledger.Effect(create, DispatchEvidence.PossiblyDispatched);
        ledger.Effect(update, DispatchEvidence.PossiblyDispatched);
        int approval = -1;
        if (settings.ApprovalKey is { } approvalKey)
        {
            // Retain recovery coordinates without granting ownership of this fixture.
            approval = ledger.Begin("child-approval", coordinates: SuppliedCoordinates(settings, approvalKey));
            ledger.Effect(approval, DispatchEvidence.PossiblyDispatched);
        }

        var report = initial;
        bool accepting = true;
        List<Exception> failures = [];
        try
        {
            await launch(ledger, observed =>
            {
                NativeWorkflow.Require(accepting && observed.SuppliedRun == ledger.Run);
                ValidateChildReport(observed, input.Binding, settings, approvalSelected: approval >= 0);
                accepting = false;
                // Validated ownership survives a local journal write failure.
                report = observed;
                if (observed.CreateEffect == DispatchEvidence.Applied)
                    ledger.Add(target, 0, null, external: true, coordinates);
                if (observed.CreateEffect != DispatchEvidence.NotDispatched || observed.ExecutionCompleted)
                    ledger.Effect(create, observed.CreateEffect, acknowledged: true);
                if (observed.UpdateEffect != DispatchEvidence.NotDispatched || observed.ExecutionCompleted)
                    ledger.Effect(update, observed.UpdateEffect, acknowledged: true);
                if (approval >= 0 && (observed.ApprovalEffect != DispatchEvidence.NotDispatched || observed.ExecutionCompleted))
                    ledger.Effect(approval, observed.ApprovalEffect, acknowledged: true);
            });
            ValidateReport(report, input.Binding);
        }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            accepting = false;
            await ReconcileCleanupAsync(report, remove, async () =>
            {
                try
                {
                    if (report.CreateEffect == DispatchEvidence.Applied)
                        ledger.ExternalCleanup(target, report.Cases.Single(c => c.Id == "cleanup").Status == "passed");
                }
                catch (Exception error) { failures.Add(error); }
                try { await persist(report); }
                catch (Exception error) { failures.Add(error); }
            });
        }
        ThrowFailures(failures, "supplied-write-finalization-failed");
        return report;
    }

    internal static async Task ReconcileCleanupAsync(LocalNativeReport report, Func<Task<bool>> remove,
        Func<Task> persist)
    {
        if (report.CreateEffect == DispatchEvidence.Applied)
        {
            int cleanup = Array.IndexOf(NativeWorkflow.CaseIds, "cleanup");
            // A partial create checkpoint can predate dispatch of the same-key update.
            bool settled = report.UpdateEffect switch
            {
                DispatchEvidence.NotDispatched => report.ExecutionCompleted,
                DispatchEvidence.Applied or DispatchEvidence.Rejected or DispatchEvidence.Conflict => true,
                _ => false
            };
            report.Cases[cleanup] = new(Id: "cleanup", Status: "unavailable", Reason: "cleanup-unconfirmed");
            if (settled)
            {
                try
                {
                    bool removed = await remove();
                    report.Cases[cleanup] = new(Id: "cleanup", Status: removed ? "passed" : "failed", Reason: "owned-resource-cleanup");
                }
                catch { /* Retain the unconfirmed cleanup outcome. */ }
            }
        }
        await persist();
    }

    internal static async Task FinalizeCausalReportAsync(LocalNativeReport report,
        Func<Task<LocalProducerCleanup>> cleanup, Func<Task> persist)
    {
        List<Exception> failures = [];
        try { report.ProducerCleanup = await cleanup(); }
        catch (Exception error) { failures.Add(error); }
        try { await persist(); }
        catch (Exception error) { failures.Add(error); }
        ThrowFailures(failures, "causal-report-finalization-failed");
    }

    internal static async Task RunCausalPhasesAsync(Func<Task> execute, Func<CancellationToken, Task> reconcile,
        Func<CancellationToken, Task> finalize)
    {
        List<Exception> failures = [];
        try { await execute(); }
        catch (Exception error) { failures.Add(error); }
        // Cleanup retains a bounded opportunity independent of the execution deadline.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await reconcile(deadline.Token); }
        catch (Exception error) { failures.Add(error); }
        try { await finalize(deadline.Token); }
        catch (Exception error) { failures.Add(error); }
        ThrowFailures(failures, "causal-run-finalization-failed");
    }

    internal static async Task RunWithReleaseAsync(Func<Task> run, Func<ValueTask> release)
    {
        List<Exception> failures = [];
        try { await run(); }
        catch (Exception error) { failures.Add(error); }
        try { await release(); }
        catch (Exception error) { failures.Add(error); }
        ThrowFailures(failures, "causal-run-release-failed");
    }

    internal static void ValidateChildReport(LocalNativeReport report, LocalNativeBinding binding,
        LocalNativeSettings settings, bool approvalSelected, LocalNativeProof? proof = null)
    {
        // Correspondence with the admitted input is not proof of the server's deployment.
        NativeWorkflow.Require(report.DeclaredServerVersion == settings.ServerVersion &&
            report.DeclaredEdition == settings.Edition);
        ValidateReport(report, binding, proof);
        // The child may report an interruption, but only the host observes cleanup.
        NativeWorkflow.Require(report.Cases.Single(c => c.Id == "cleanup") is
        { Status: "unavailable", Reason: "not-observed" or "execution-incomplete" } &&
            report.ProducerCleanup is { Status: "unavailable", OutstandingKnown: 0, Uncertain: 0 } &&
            (report.UpdateEffect == DispatchEvidence.NotDispatched || report.CreateEffect == DispatchEvidence.Applied));
        NativeWorkflow.Require(
            (report.Cases.Single(c => c.Id == "create").Status != "passed" ||
                report.CreateEffect == DispatchEvidence.Applied) &&
            (report.Cases.Single(c => c.Id == "update-value").Status != "passed" ||
                report.UpdateEffect == DispatchEvidence.Applied));
        // A selected submission can carry a receipt, but the child cannot independently observe approval.
        var approval = report.Cases.Single(c => c.Id == "pending-approval");
        if (approvalSelected)
            NativeWorkflow.Require(approval.Status != "passed");
        else
            NativeWorkflow.Require(report.ApprovalEffect == DispatchEvidence.NotDispatched &&
                approval is { Status: "unavailable", Reason: "not-observed" or "execution-incomplete" });
    }

    internal static void ValidateReport(LocalNativeReport report, LocalNativeBinding binding, LocalNativeProof? proof = null)
    {
        NativeWorkflow.Require(report.SchemaVersion == 1 &&
            report.Kind == "local-native-observation-not-public-approval" && SameBinding(left: report.Binding, right: binding) &&
            Version.TryParse(report.DeclaredServerVersion, out _) && report.ApiVersion == "v4" &&
            report.DeclaredEdition is "oss" or "enterprise" or "cloud" &&
            report.Platform is "linux-x64" or "linux-arm64" or "win-x64" or "win-arm64" or "osx-x64" or "osx-arm64" &&
            Enum.IsDefined(report.CreateEffect) && Enum.IsDefined(report.UpdateEffect) && Enum.IsDefined(report.ApprovalEffect) &&
            report.Cases.Length == NativeWorkflow.CaseIds.Length &&
            report.Cases.All(c => c is not null) &&
            report.Cases.Select(c => c.Id).SequenceEqual(NativeWorkflow.CaseIds) &&
            report.Cases.All(c => c.Status is "passed" or "failed" or "unavailable" &&
                c.Reason is "not-observed" or "observed" or "deadline-or-cancellation" or
                    "observation-unavailable" or "execution-incomplete" or
                    "selected-origin-system-trust-and-proxy" or "owned-resource-cleanup" or "cleanup-unconfirmed" or
                    "authoritative-proof-unavailable" or "owned-causal-observation" or "trial-unavailable" or "stale-trial") &&
            report.SupplementalCases.Length == 6 &&
            report.SupplementalCases.All(c => c is not null) &&
            report.SupplementalCases.Select(c => c.Id).SequenceEqual(NativeLifetimeTrials.Ids) &&
            report.SupplementalCases.All(c => c.Status is "passed" or "failed" or "unavailable" &&
                c.Reason is "observed" or "not-observed" or "trial-unavailable" or "stale-trial" or
                    "deadline-or-cancellation") &&
            report.ProducerCleanup.Status is "complete" or "incomplete" or "unavailable" &&
            report.ProducerCleanup.OutstandingKnown is >= 0 and <= 10000 &&
            report.ProducerCleanup.Uncertain is >= 0 and <= 10000 &&
            (report.ProducerCleanup.Status != "complete" ||
                report.ProducerCleanup.OutstandingKnown == 0 && report.ProducerCleanup.Uncertain == 0));
        // Distinct strings and a policy digest are not principal proof for supplied tokens.
        if (proof is null)
            NativeWorkflow.Require(report.ProofRun is null &&
                (report.SuppliedRun is null || NativeWorkflow.IsSuppliedRun(report.SuppliedRun)) &&
                report.Cases.Where(c => c.Id is
                "deployment-binding" or "actor-binding" or "policy-binding").All(c => c is
                { Status: "unavailable", Reason: "authoritative-proof-unavailable" }) &&
                report.SupplementalCases.All(c => c.Status == "unavailable") &&
                report.ProducerCleanup.Status == "unavailable");
        else
        {
            NativeWorkflow.Require(report.SuppliedRun is null);
            proof.ValidateReport(report);
        }
    }

    private static Task LaunchAsync(string root, string binary, string report,
        byte[] input, Func<Task>? recreate, Action<LocalNativeReport> observe, LocalNativeProof? proof, CancellationToken token,
        string? suppliedRun = null)
    {
        var start = new ProcessStartInfo("dotnet") { WorkingDirectory = root };
        foreach (string argument in new[] { binary, "native", report }) start.ArgumentList.Add(argument);
        return LaunchAsync(start, report, input, recreate, observe, proof, token, suppliedRun);
    }

    internal static async Task LaunchAsync(ProcessStartInfo start, string report,
        byte[] input, Func<Task>? recreate, Action<LocalNativeReport> observe, LocalNativeProof? proof, CancellationToken token,
        string? suppliedRun)
    {
        NativeWorkflow.Require(proof is null ? NativeWorkflow.IsSuppliedRun(suppliedRun) : suppliedRun is null);
        start.UseShellExecute = false;
        start.RedirectStandardInput = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        start.Environment.Clear();
        foreach (string key in new[] { "PATH", "HOME", "DOTNET_ROOT" })
            if (Environment.GetEnvironmentVariable(key) is { } value) start.Environment[key] = value;
        using var process = new Process { StartInfo = start };
        process.Start();
        // Discard all stderr: SDK/host diagnostics are never an evidence channel.
        using var drainStop = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task error = process.StandardError.BaseStream.CopyToAsync(Stream.Null, drainStop.Token);
        List<Exception> failures = [];
        bool exitedSuccessfully = false;
        try
        {
            Stream childInput = process.StandardInput.BaseStream;
            using (JsonDocument envelope = JsonDocument.Parse(input))
                await NativeWorkflow.WritePrivateFrameAsync(childInput, envelope.RootElement, token);
            if (suppliedRun is not null)
                await NativeWorkflow.WritePrivateFrameAsync(childInput, suppliedRun, token);
            bool handled = false;
            while (await NativeWorkflow.ReadControlFrameAsync(process.StandardOutput, token) is { } frame)
            {
                try
                {
                    ReadOnlySpan<byte> line = frame;
                    if (line.EndsWith("\r"u8)) line = line[..^1];
                    if (line.StartsWith("LOCAL_TRIAL "u8))
                    {
                        NativeWorkflow.Require(proof is not null);
                        string id = SplitCommand(input: line["LOCAL_TRIAL "u8.Length..], remainder: out ReadOnlySpan<byte> operation);
                        NativeWorkflow.Require(operation.IndexOf((byte)' ') < 0);
                        LocalTrialExchange result = await proof.ExchangeAsync(id, operation: Encoding.UTF8.GetString(operation), token);
                        await NativeWorkflow.WritePrivateFrameAsync(childInput, result, token);
                        continue;
                    }
                    if (line.StartsWith("LOCAL_RENEWED "u8))
                    {
                        NativeWorkflow.Require(proof is not null);
                        var (id, effect, value) = ParseRenewalFrame(line);
                        Array.Clear(frame);
                        await proof.AcknowledgeRenewalAsync(id, value, effect, token);
                        await childInput.WriteAsync("acknowledged\n"u8.ToArray(), token);
                        await childInput.FlushAsync(token);
                        continue;
                    }
                    NativeWorkflow.Require(line.SequenceEqual("LOCAL_RECREATE"u8) && !handled);
                    if (recreate is null) throw new InvalidOperationException("local-native-recreation-not-selected");
                    handled = true;
                    await recreate();
                    await childInput.WriteAsync("continue\n"u8.ToArray(), token);
                    await childInput.FlushAsync(token);
                }
                finally { Array.Clear(frame); }
            }
            process.StandardInput.Close();
            await process.WaitForExitAsync(token);
            NativeWorkflow.Require(process.ExitCode is 0 or 1);
            exitedSuccessfully = process.ExitCode == 0;
        }
        catch (Exception failure) { failures.Add(failure); }
        finally
        {
            bool teardownFailed = false;
            try
            {
                if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); }
            }
            catch (Exception failure)
            {
                failures.Add(failure);
                teardownFailed = true;
                try { await drainStop.CancelAsync(); }
                catch (Exception drainCancellationFailure) { failures.Add(drainCancellationFailure); }
            }
            try { await error; }
            catch (OperationCanceledException) when (teardownFailed || token.IsCancellationRequested)
            {
                if (!teardownFailed &&
                    !failures.Any(failure => failure is OperationCanceledException canceled && canceled.CancellationToken == token))
                    failures.Add(new OperationCanceledException(token));
            }
            catch (Exception failure) { failures.Add(failure); }
            try
            {
                // Read the durable effect witness even when the control channel or child
                // exit failed. Only a validated, bound report can authorize cleanup.
                if (File.Exists(report))
                {
                    var checkpoint = Manifest.Parse<LocalNativeReport>(
                        Manifest.ReadFile(Path.GetDirectoryName(report)!, Path.GetFileName(report), 131072));
                    bool completed = checkpoint.ExecutionCompleted;
                    observe(checkpoint);
                    if (exitedSuccessfully && !completed)
                        throw new InvalidOperationException("local-native-child-checkpoint-incomplete");
                }
                else if (exitedSuccessfully)
                    throw new InvalidOperationException("local-native-child-checkpoint-missing");
            }
            catch (Exception failure) { failures.Add(failure); }
        }
        ThrowFailures(failures, "local-native-child-finalization-failed");
    }

    private static string SplitCommand(ReadOnlySpan<byte> input, out ReadOnlySpan<byte> remainder)
    {
        int separator = input.IndexOf((byte)' ');
        NativeWorkflow.Require(separator > 0 && separator < input.Length - 1);
        remainder = input[(separator + 1)..];
        return Encoding.UTF8.GetString(input[..separator]);
    }

    internal static (string Id, DispatchEvidence Effect, string? Value) ParseRenewalFrame(ReadOnlySpan<byte> line)
    {
        NativeWorkflow.Require(line.StartsWith("LOCAL_RENEWED "u8));
        string id = SplitCommand(input: line["LOCAL_RENEWED "u8.Length..], remainder: out ReadOnlySpan<byte> renewal);
        string name = SplitCommand(input: renewal, remainder: out ReadOnlySpan<byte> value);
        NativeWorkflow.Require(Enum.TryParse<DispatchEvidence>(name, out var effect));
        return (id, effect, JsonSerializer.Deserialize<string>(value, NativeWorkflow.JsonOptions));
    }

    private static void ThrowFailures(List<Exception> failures, string reason)
    {
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException(reason, failures);
    }
    private static string Required(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ?
        value : throw new InvalidOperationException("local-native-authority-or-input-missing");
    private static string RequiredPath(string name)
    {
        string value = Required(name);
        NativeWorkflow.Require(Path.IsPathFullyQualified(value));
        return value;
    }
}
