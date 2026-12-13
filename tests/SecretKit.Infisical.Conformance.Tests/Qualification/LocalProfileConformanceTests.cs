using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Release;

namespace SecretKit.Infisical.Conformance.Tests;

// Never select this class for an offline run. Missing authority is a failure, not a skip.
public sealed class LocalProfileConformanceTests
{
    [Test]
    public async Task InstalledOwnedLocalProfileHasEveryNativeObservation() =>
        await LocalProfileConformance.RunCausalFromEnvironmentAsync();
}

public sealed class LocalProfileAdmissionTests
{
    internal static LocalNativeBinding Binding => new(Version: "0.1.0-local.20261024.1",
        ProfileSha256: new string('a', 64), SourceSha256: new string('b', 64), RecordSha256: new string('c', 64),
        LocalQualification.PackageIds.Select(id => new LocalNativePackage(id, Sha256: new string('d', 64))).ToArray());

    [Test]
    [Arguments(65536, 0, true)]
    [Arguments(65536, 1, false)]
    [Arguments(65537, 0, false)]
    public async Task PrivateEnvelopeEnforcesUtf8ByteLimitAndLeavesNextLine(
        int twoByteCharacters, int singleByteCharacters, bool admitted)
    {
        string payload = new string('\u00e9', twoByteCharacters) + new string('x', singleByteCharacters);
        using var reader = new StringReader(payload + "\ncontinue\n");
        if (!admitted)
        {
            await Assert.That(async () =>
            {
                byte[] unexpected = await NativeWorkflow.ReadEnvelopeAsync(reader, CancellationToken.None);
                Array.Clear(unexpected);
            }).Throws<InvalidOperationException>();
            return;
        }

        byte[] frame = await NativeWorkflow.ReadEnvelopeAsync(reader, CancellationToken.None);
        try
        {
            await Assert.That(frame.Length).IsEqualTo(131072);
            await Assert.That(payload.AsSpan().SequenceEqual(Encoding.UTF8.GetString(frame))).IsTrue();
            await Assert.That(await reader.ReadLineAsync()).IsEqualTo("continue");
        }
        finally { Array.Clear(frame); }
    }

    [Test]
    [Arguments("success")]
    [Arguments("flush-failed")]
    [Arguments("canceled")]
    public async Task PrivateFrameWriterClearsBorrowedBytesOnEveryExit(string outcome)
    {
        using var cancel = new CancellationTokenSource();
        using var stream = new PrivateFrameSink(outcome, cancel);
        using var json = JsonDocument.Parse("{\r\n  \"canary\": \"offline\"\r\n}");
        Func<Task> write = () => NativeWorkflow.WritePrivateFrameAsync(stream, json.RootElement, cancel.Token);

        switch (outcome)
        {
            case "success":
                await write();
                await Assert.That(Encoding.UTF8.GetString(stream.ToArray())).IsEqualTo("{\"canary\":\"offline\"}\n");
                break;
            case "flush-failed":
                await Assert.That(write).Throws<IOException>();
                break;
            case "canceled":
                await Assert.That(write).Throws<OperationCanceledException>();
                break;
        }

        await Assert.That(stream.BorrowedLength).IsEqualTo(20);
        await Assert.That(stream.BorrowedFrameIsCleared).IsTrue();
    }

    private sealed class PrivateFrameSink(string outcome, CancellationTokenSource cancel) : MemoryStream
    {
        private ReadOnlyMemory<byte> frame;
        public int BorrowedLength => frame.Length;
        public bool BorrowedFrameIsCleared => frame.Span.IndexOfAnyExcept((byte)0) < 0;

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (frame.IsEmpty && !buffer.Span.StartsWith("LOCAL_RENEWED "u8))
            {
                frame = buffer;
                if (outcome == "canceled")
                {
                    Write(buffer.Span[..1]);
                    cancel.Cancel();
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
            return base.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            outcome == "flush-failed" ? Task.FromException(new IOException("fixture-flush-failed")) :
            base.FlushAsync(cancellationToken);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RenewalFrameRoundTripsAndClearsBorrowedJson(bool failFlush)
    {
        const string canary = "offline-\"quoted\"";
        using var cancel = new CancellationTokenSource();
        using var stream = new PrivateFrameSink(failFlush ? "flush-failed" : "success", cancel);
        Func<Task> write = () => NativeWorkflow.WriteRenewalFrameAsync(stream, "Q01", DispatchEvidence.Applied,
            canary, cancel.Token);
        if (failFlush)
            await Assert.That(write).Throws<IOException>();
        else
            await write();

        await Assert.That(stream.BorrowedLength > canary.Length).IsTrue();
        await Assert.That(stream.BorrowedFrameIsCleared).IsTrue();
        if (!failFlush)
        {
            stream.Position = 0;
            using var reader = new StreamReader(stream, leaveOpen: true);
            byte[] frame = await NativeWorkflow.ReadEnvelopeAsync(reader, cancel.Token);
            try
            {
                var (id, effect, value) = LocalProfileConformance.ParseRenewalFrame(frame);
                await Assert.That(id).IsEqualTo("Q01");
                await Assert.That(effect).IsEqualTo(DispatchEvidence.Applied);
                await Assert.That(value).IsEqualTo(canary);
            }
            finally { Array.Clear(frame); }
        }
    }

    [Test]
    [Arguments("none")]
    [Arguments("lf")]
    [Arguments("crlf")]
    public async Task LocalChildRecreationRequiresTerminatedFrameAndPreservesCheckpoint(string terminator)
    {
        bool terminated = terminator != "none";
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        string run = Guid.NewGuid().ToString("N");
        var child = NativeWorkflow.EmptyReport(input) with { SuppliedRun = run };
        var directory = Directory.CreateTempSubdirectory("secretkit-local-child-frame-");
        string pending = Path.Combine(directory.FullName, "pending.json");
        string report = Path.Combine(directory.FullName, "report.json");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await File.WriteAllBytesAsync(pending, JsonSerializer.SerializeToUtf8Bytes(child, NativeWorkflow.JsonOptions));
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "IFS= read -r frame && IFS= read -r run && [ \"$run\" = \"$4\" ] && " +
                "mv -- \"$1\" \"$2\" || exit 2; printf LOCAL_RECREATE; " +
                "case \"$3\" in lf) printf '\\n';; crlf) printf '\\r\\n';; esac; " +
                "exec 1>&-; IFS= read -r reply && [ \"$reply\" = continue ] || exit 2; exit 1",
                "fixture", pending, report, terminator, JsonSerializer.Serialize(run) })
                start.ArgumentList.Add(argument);

            int recreations = 0;
            bool observed = false;
            string? refused = null;
            try
            {
                await LocalProfileConformance.LaunchAsync(start, report, "{}"u8.ToArray(), () =>
                {
                    recreations++;
                    return Task.CompletedTask;
                }, _ => observed = true, proof: null, deadline.Token, run);
            }
            catch (InvalidOperationException failure) { refused = failure.Message; }

            await Assert.That(observed).IsTrue();
            await Assert.That(recreations).IsEqualTo(terminated ? 1 : 0);
            await Assert.That(refused).IsEqualTo(terminated ? null : "local-native-envelope-incomplete");
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments("continue", "")]
    [Arguments("acknowledged", "")]
    [Arguments("continue", "\n")]
    [Arguments("acknowledged", "\r\n")]
    public async Task ChildRequiresTerminatedParentAcknowledgement(string expected, string terminator)
    {
        using var reader = new StringReader(expected + terminator);
        Func<Task> read = () => NativeWorkflow.RequireAcknowledgementAsync(reader, expected, CancellationToken.None);
        if (terminator.Length == 0)
            await Assert.That(read).Throws<InvalidOperationException>();
        else
            await read();
    }

    [Test]
    [Arguments(0, "missing", "local-native-child-checkpoint-missing")]
    [Arguments(0, "partial", "local-native-child-checkpoint-incomplete")]
    [Arguments(0, "complete", null)]
    [Arguments(1, "partial", null)]
    public async Task ZeroExitRequiresCompletedChildCheckpoint(int exit, string checkpoint, string? expectedError)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        string run = Guid.NewGuid().ToString("N");
        var child = NativeWorkflow.EmptyReport(input) with { SuppliedRun = run };
        child.ExecutionCompleted = checkpoint == "complete";
        var directory = Directory.CreateTempSubdirectory("secretkit-local-child-");
        string pending = Path.Combine(directory.FullName, "pending.json");
        string report = Path.Combine(directory.FullName, "report.json");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            if (checkpoint != "missing")
                await File.WriteAllBytesAsync(pending, JsonSerializer.SerializeToUtf8Bytes(child, NativeWorkflow.JsonOptions));
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "IFS= read -r frame && IFS= read -r run && [ \"$run\" = \"$4\" ] || exit 2; " +
                "if [ -f \"$1\" ]; then mv -- \"$1\" \"$2\" || exit 2; fi; exit \"$3\"",
                "fixture", pending, report, exit.ToString(CultureInfo.InvariantCulture), JsonSerializer.Serialize(run) })
                start.ArgumentList.Add(argument);

            bool? observedCompletion = null;
            string? reportedError = null;
            try
            {
                await LocalProfileConformance.LaunchAsync(start, report, "{}"u8.ToArray(), recreate: null,
                    observed => observedCompletion = observed.ExecutionCompleted, proof: null, deadline.Token, run);
            }
            catch (InvalidOperationException error) { reportedError = error.Message; }

            await Assert.That(observedCompletion).IsEqualTo(checkpoint == "missing" ? (bool?)null : child.ExecutionCompleted);
            await Assert.That(reportedError).IsEqualTo(expectedError);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task LocalChildCancellationSurvivesReportObservation(bool rejectReport)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        string run = Guid.NewGuid().ToString("N");
        var child = NativeWorkflow.EmptyReport(input) with { SuppliedRun = run };
        var directory = Directory.CreateTempSubdirectory("secretkit-local-child-");
        string pending = Path.Combine(directory.FullName, "pending.json");
        string report = Path.Combine(directory.FullName, "report.json");
        string childPid = Path.Combine(directory.FullName, "child.pid");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var refusal = new InvalidOperationException("offline-report-rejected");
        Process? childProcess = null;
        bool observed = false;
        bool exitedBeforeObservation = false;
        try
        {
            await File.WriteAllBytesAsync(pending, JsonSerializer.SerializeToUtf8Bytes(child, NativeWorkflow.JsonOptions));
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "IFS= read -r frame && IFS= read -r run && [ \"$run\" = \"$4\" ] && " +
                "mv -- \"$1\" \"$2\" && printf '%s\\n' \"$$\" > \"$3\" && " +
                "printf 'synthetic child diagnostic\\n' >&2 && printf 'LOCAL_RECREATE\\n' && IFS= read -r reply",
                "fixture", pending, report, childPid, JsonSerializer.Serialize(run) })
                start.ArgumentList.Add(argument);

            Exception? reported = null;
            try
            {
                await LocalProfileConformance.LaunchAsync(start, report, "{}"u8.ToArray(), () =>
                {
                    childProcess = Process.GetProcessById(int.Parse(File.ReadAllText(childPid), CultureInfo.InvariantCulture));
                    deadline.Cancel();
                    return Task.FromCanceled(deadline.Token);
                }, _ =>
                {
                    observed = true;
                    exitedBeforeObservation = childProcess?.HasExited is true;
                    if (rejectReport) throw refusal;
                }, proof: null, deadline.Token, run);
            }
            catch (Exception error) when (error is AggregateException or OperationCanceledException) { reported = error; }

            await Assert.That(observed).IsTrue();
            await Assert.That(exitedBeforeObservation).IsTrue();
            if (rejectReport)
            {
                var failures = (reported as AggregateException)?.InnerExceptions;
                await Assert.That(failures?.Count).IsEqualTo(2);
                await Assert.That((failures?[0] as OperationCanceledException)?.CancellationToken).IsEqualTo(deadline.Token);
                await Assert.That(ReferenceEquals(failures?[1], refusal)).IsTrue();
            }
            else
                await Assert.That((reported as OperationCanceledException)?.CancellationToken).IsEqualTo(deadline.Token);
        }
        finally
        {
            childProcess?.Dispose();
            directory.Delete(recursive: true);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task FullNativeGateRejectsSuccessfulLocalObservationsWithoutProviderAuthority(bool claimDeployment)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        var localEffectsOnly = initial with
        {
            ProofRun = Guid.NewGuid().ToString("N"),
            Cases = initial.Cases.Select(row => row.Id == "deployment-binding" && !claimDeployment ? row : row with
            {
                Status = "passed",
                Reason = row.Id switch
                {
                    "deployment-binding" or "actor-binding" or "policy-binding" => "owned-causal-observation",
                    "network" => "selected-origin-system-trust-and-proxy",
                    "cleanup" => "owned-resource-cleanup",
                    _ => "observed"
                }
            }).ToArray(),
            SupplementalCases = initial.SupplementalCases.Select(row =>
                row with { Status = "passed", Reason = "observed" }).ToArray(),
            ProducerCleanup = new("complete", OutstandingKnown: 0, Uncertain: 0),
            CreateEffect = DispatchEvidence.Applied,
            UpdateEffect = DispatchEvidence.Applied,
            ExecutionCompleted = true
        };

        await Assert.That(() => LocalProfileConformance.RequireFullNativeReport(localEffectsOnly))
            .Throws<InvalidOperationException>().WithMessage("local-native-provider-authority-unavailable");
    }

    [Test]
    [Arguments("none")]
    [Arguments("cases")]
    [Arguments("supplementalCases")]
    [Arguments("packages")]
    public async Task ChildReportRejectsNullRowsBeforeAdoptingEvidence(string collection)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var wire = JsonSerializer.SerializeToNode(NativeWorkflow.EmptyReport(input), NativeWorkflow.JsonOptions)!;
        if (collection == "packages")
            wire["binding"]!["packages"]![0] = null;
        else if (collection != "none")
            wire[collection]![0] = null;
        var report = Manifest.Parse<LocalNativeReport>(Encoding.UTF8.GetBytes(wire.ToJsonString()));

        if (collection == "none")
            LocalProfileConformance.ValidateChildReport(report, Binding, input.Settings, approvalSelected: false);
        else
            await Assert.That(() => LocalProfileConformance.ValidateChildReport(report, Binding, input.Settings, approvalSelected: false))
                .Throws<InvalidOperationException>().WithMessage("local-native-contract");
    }

    [Test]
    public async Task SuppliedChildCannotClaimCleanupEvenWithoutAnAppliedCreate()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var report = NativeWorkflow.EmptyReport(input);
        int cleanup = Array.IndexOf(NativeWorkflow.CaseIds, "cleanup");
        LocalProfileConformance.ValidateChildReport(report, Binding, input.Settings, approvalSelected: false);
        report.Cases[cleanup] = new(Id: "cleanup", Status: "passed", Reason: "owned-resource-cleanup");

        await Assert.That(() => LocalProfileConformance.ValidateChildReport(report, Binding, input.Settings, approvalSelected: false))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("forged-cleanup")]
    [Arguments("missing-run")]
    [Arguments("update-without-create")]
    [Arguments("create-pass-without-applied-receipt")]
    [Arguments("update-pass-without-applied-receipt")]
    [Arguments("unselected-approval-receipt")]
    [Arguments("unselected-approval-observation")]
    [Arguments("server-version-substitution")]
    [Arguments("edition-substitution")]
    [Arguments("deployment-binding")]
    [Arguments("actor-binding")]
    [Arguments("policy-binding")]
    public async Task SuppliedWriteRecoverySurvivesMissingOrRejectedChildReport(string fault)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        var child = NativeWorkflow.EmptyReport(input);
        if (fault == "missing-run") child.CreateEffect = DispatchEvidence.Applied;
        if (fault == "forged-cleanup")
        {
            child.CreateEffect = DispatchEvidence.Applied;
            child.Cases[Array.IndexOf(NativeWorkflow.CaseIds, "cleanup")] = new(Id: "cleanup", Status: "passed", Reason: "owned-resource-cleanup");
        }
        if (fault == "update-without-create")
        {
            child.ExecutionCompleted = true;
            child.UpdateEffect = DispatchEvidence.Applied;
        }
        if (fault is "create-pass-without-applied-receipt" or "update-pass-without-applied-receipt")
        {
            child.ExecutionCompleted = true;
            bool update = fault == "update-pass-without-applied-receipt";
            if (update)
            {
                child.CreateEffect = DispatchEvidence.Applied;
                child.Cases[Array.IndexOf(NativeWorkflow.CaseIds, "create")] = new(Id: "create", Status: "passed", Reason: "observed");
            }
            string id = update ? "update-value" : "create";
            child.Cases[Array.IndexOf(NativeWorkflow.CaseIds, id)] = new(id, Status: "passed", Reason: "observed");
        }
        if (fault == "unselected-approval-receipt")
            child.ApprovalEffect = DispatchEvidence.Pending;
        if (fault == "unselected-approval-observation")
            child.Cases[Array.IndexOf(NativeWorkflow.CaseIds, "pending-approval")] =
                new(Id: "pending-approval", Status: "passed", Reason: "observed");
        if (fault == "server-version-substitution")
            child = child with { DeclaredServerVersion = "1.0.0" };
        if (fault == "edition-substitution")
            child = child with { DeclaredEdition = "cloud" };
        if (fault is "server-version-substitution" or "edition-substitution")
            child.CreateEffect = DispatchEvidence.Applied;
        if (fault is "deployment-binding" or "actor-binding" or "policy-binding")
        {
            child.CreateEffect = DispatchEvidence.Applied;
            int index = Array.IndexOf(NativeWorkflow.CaseIds, fault);
            child.Cases[index] = child.Cases[index] with { Reason = "observed" };
        }
        int removals = 0;
        bool armedAtLaunch = false;
        try
        {
            await Assert.That(async () => await LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, initial, ledgerPath,
                async (ledger, observe) =>
                {
                    using var prelaunch = JsonDocument.Parse((await File.ReadAllLinesAsync(ledgerPath))[^1]);
                    armedAtLaunch = prelaunch.RootElement.GetProperty("operations").EnumerateArray()
                        .Count(o => o.GetProperty("effect").GetInt32() == (int)DispatchEvidence.PossiblyDispatched) == 2;
                    if (fault == "missing") throw new InvalidOperationException("missing-child-report");
                    observe(fault == "missing-run" ? child : child with { SuppliedRun = ledger.Run });
                },
                () => { removals++; return Task.FromResult(true); }, _ => Task.CompletedTask))
                .Throws<InvalidOperationException>();

            await Assert.That(armedAtLaunch).IsTrue();
            await Assert.That(removals).IsEqualTo(0);
            using var last = JsonDocument.Parse((await File.ReadAllLinesAsync(ledgerPath))[^1]);
            var root = last.RootElement;
            await Assert.That(root.GetProperty("resources").GetArrayLength()).IsEqualTo(0);
            var operations = root.GetProperty("operations").EnumerateArray().ToArray();
            await Assert.That(operations.Length).IsEqualTo(2);
            foreach (var operation in operations)
            {
                await Assert.That(operation.GetProperty("acknowledged").GetBoolean()).IsFalse();
                await Assert.That(operation.GetProperty("effect").GetInt32()).IsEqualTo((int)DispatchEvidence.PossiblyDispatched);
                var coordinates = operation.GetProperty("coordinates").EnumerateArray().Select(c => c.GetString());
                await Assert.That(coordinates.SequenceEqual(new[]
                {
                    input.Settings.OrganizationId, input.Settings.ProjectId, input.Settings.Environment,
                    input.Settings.Folder, input.Settings.WriteKey, input.Settings.Origin
                })).IsTrue();
            }
            await Assert.That(initial.ProducerCleanup).IsEqualTo(new LocalProducerCleanup("unavailable", OutstandingKnown: 0, Uncertain: 0));
        }
        finally { File.Delete(ledgerPath); }
    }

    [Test]
    public async Task CancelledSuppliedCreateCannotAuthorizeCleanupAfterRestart()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var late = NativeWorkflow.EmptyReport(input);
        var directory = Directory.CreateTempSubdirectory("secretkit-restart-");
        string original = Path.Combine(directory.FullName, "original.jsonl");
        string restarted = Path.Combine(directory.FullName, "restarted.jsonl");
        var cancellation = new OperationCanceledException("offline-reply-lost");
        Action<LocalNativeReport>? originalObserver = null;
        bool resourcePresent = false;
        Task<bool> Remove()
        {
            resourcePresent = false;
            return Task.FromResult(true);
        }

        try
        {
            await Assert.That(async () => await LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, NativeWorkflow.EmptyReport(input), original, (ledger, observe) =>
                {
                    originalObserver = observe;
                    resourcePresent = true;
                    late = late with { SuppliedRun = ledger.Run, CreateEffect = DispatchEvidence.Applied };
                    throw cancellation;
                }, Remove, _ => Task.CompletedTask)).Throws<OperationCanceledException>().WithMessage(cancellation.Message);
            string prior = await File.ReadAllTextAsync(original);
            await AssertUnsettledWritesAsync(original);
            var other = Request();
            other["settings"]!["writer"]!["token"] = "other-writer-canary";
            var next = LocalProfileConformance.Admit(Bytes(other), Binding);
            var initial = NativeWorkflow.EmptyReport(next);
            LocalNativeReport? persisted = null;
            await Assert.That(async () => await LocalProfileConformance.ObserveSuppliedWriteAsync(
                next, initial, restarted, (_, observe) =>
                {
                    observe(Manifest.Parse<LocalNativeReport>(JsonSerializer.SerializeToUtf8Bytes(late, NativeWorkflow.JsonOptions)));
                    return Task.CompletedTask;
                }, Remove, report => { persisted = report; return Task.CompletedTask; })).Throws<InvalidOperationException>();
            await Assert.That(() => originalObserver!(late)).Throws<InvalidOperationException>();
            await Assert.That(resourcePresent).IsTrue();
            await Assert.That(ReferenceEquals(persisted, initial)).IsTrue();
            await Assert.That(await File.ReadAllTextAsync(original) == prior).IsTrue();
            await AssertUnsettledWritesAsync(restarted);
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task AssertUnsettledWritesAsync(string path)
    {
        using var last = JsonDocument.Parse((await File.ReadAllLinesAsync(path))[^1]);
        var operations = last.RootElement.GetProperty("operations").EnumerateArray().ToArray();
        await Assert.That(operations.Select(o => o.GetProperty("kind").GetString())
            .SequenceEqual(["child-create", "child-update"])).IsTrue();
        await Assert.That(operations.All(o => !o.GetProperty("acknowledged").GetBoolean() &&
            o.GetProperty("effect").GetInt32() == (int)DispatchEvidence.PossiblyDispatched)).IsTrue();
        await Assert.That(last.RootElement.GetProperty("resources").GetArrayLength()).IsEqualTo(0);
    }

    [Test]
    public async Task OmittedCreateReceiptCannotClearPrearmedWriteUncertainty()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        var child = NativeWorkflow.EmptyReport(input);
        child.ExecutionCompleted = true;
        var wire = JsonSerializer.SerializeToNode(child, NativeWorkflow.JsonOptions)!.AsObject();
        wire.Remove("createEffect");
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        int removals = 0;
        LocalNativeReport? persisted = null;
        try
        {
            await Assert.That(async () => await LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, initial, ledgerPath, (_, observe) =>
                {
                    observe(Manifest.Parse<LocalNativeReport>(Encoding.UTF8.GetBytes(wire.ToJsonString())));
                    return Task.CompletedTask;
                },
                () => { removals++; return Task.FromResult(true); },
                report => { persisted = report; return Task.CompletedTask; }))
                .Throws<ReleaseException>().WithMessage("json-contract");

            await AssertUnsettledWritesAsync(ledgerPath);
            await Assert.That(removals).IsEqualTo(0);
            await Assert.That(ReferenceEquals(persisted, initial)).IsTrue();
        }
        finally { File.Delete(ledgerPath); }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SuppliedApprovalRecoveryRetainsSelectedCoordinatesWithoutGrantingCleanup(bool interrupted)
    {
        const string approvalKey = "SDK_12345678_APPROVAL";
        var request = Request();
        request["settings"]!["approvalKey"] = approvalKey;
        var input = LocalProfileConformance.Admit(Bytes(request), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        bool prearmed = false;
        int removals = 0;
        try
        {
            var report = await LocalProfileConformance.ObserveSuppliedWriteAsync(input, initial, ledgerPath,
                (ledger, observe) =>
                {
                    prearmed = ApprovalAttempt() == (DispatchEvidence.PossiblyDispatched, false);
                    var child = NativeWorkflow.EmptyReport(input);
                    if (interrupted) NativeWorkflow.MarkExecutionIncomplete(child);
                    else child.ApprovalEffect = DispatchEvidence.Pending;
                    observe(child with { SuppliedRun = ledger.Run });
                    return Task.CompletedTask;
                },
                () => { removals++; return Task.FromResult(true); }, _ => Task.CompletedTask);

            await Assert.That(prearmed).IsTrue();
            await Assert.That(ApprovalAttempt()).IsEqualTo(interrupted
                ? (DispatchEvidence.PossiblyDispatched, false) : (DispatchEvidence.Pending, true));
            await Assert.That(removals).IsEqualTo(0);
            await Assert.That(report.ProducerCleanup).IsEqualTo(new LocalProducerCleanup("unavailable", OutstandingKnown: 0, Uncertain: 0));
        }
        finally { File.Delete(ledgerPath); }

        (DispatchEvidence Effect, bool Acknowledged) ApprovalAttempt()
        {
            using var last = JsonDocument.Parse(File.ReadLines(ledgerPath).Last());
            var row = last.RootElement.GetProperty("operations").EnumerateArray()
                .SingleOrDefault(o => o.GetProperty("kind").GetString() == "child-approval");
            if (row.ValueKind == JsonValueKind.Undefined ||
                !row.GetProperty("coordinates").EnumerateArray().Select(c => c.GetString()).SequenceEqual(
                    [input.Settings.OrganizationId, input.Settings.ProjectId, input.Settings.Environment,
                        input.Settings.Folder, approvalKey, input.Settings.Origin]))
                return (DispatchEvidence.NotDispatched, false);
            return ((DispatchEvidence)row.GetProperty("effect").GetInt32(), row.GetProperty("acknowledged").GetBoolean());
        }
    }

    [Test]
    [Arguments(DispatchEvidence.NotDispatched, false, false)]
    [Arguments(DispatchEvidence.PossiblyDispatched, false, false)]
    [Arguments(DispatchEvidence.PossiblyDispatched, true, false)]
    [Arguments(DispatchEvidence.Pending, true, false)]
    [Arguments(DispatchEvidence.NotDispatched, true, true)]
    [Arguments(DispatchEvidence.Applied, false, true)]
    [Arguments(DispatchEvidence.Rejected, false, true)]
    [Arguments(DispatchEvidence.Conflict, false, true)]
    public async Task SuppliedCleanupRequiresSettledUpdateAfterAppliedCreate(
        DispatchEvidence update, bool completed, bool canRemove)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        string path = Path.Combine(Path.GetTempPath(), $"secretkit-update-{Guid.NewGuid():N}.jsonl");
        var cancellation = new OperationCanceledException("offline-update-interrupted");
        LocalNativeReport? persisted = null;
        bool resourcePresent = true;
        try
        {
            OperationCanceledException? failure = null;
            try
            {
                await LocalProfileConformance.ObserveSuppliedWriteAsync(input, NativeWorkflow.EmptyReport(input),
                    path, (ledger, observe) =>
                    {
                        observe(NativeWorkflow.EmptyReport(input) with
                        {
                            SuppliedRun = ledger.Run,
                            CreateEffect = DispatchEvidence.Applied,
                            UpdateEffect = update,
                            ExecutionCompleted = completed
                        });
                        throw cancellation;
                    },
                    () => { resourcePresent = false; return Task.FromResult(true); },
                    report => { persisted = report; return Task.CompletedTask; });
            }
            catch (OperationCanceledException error) { failure = error; }

            await Assert.That(ReferenceEquals(failure, cancellation)).IsTrue();
            await Assert.That(persisted?.UpdateEffect).IsEqualTo(update);
            using var last = JsonDocument.Parse((await File.ReadAllLinesAsync(path))[^1]);
            var operations = last.RootElement.GetProperty("operations").EnumerateArray().ToArray();
            await Assert.That(operations.Select(o => o.GetProperty("kind").GetString())
                .SequenceEqual(["child-create", "child-update"])).IsTrue();
            await Assert.That(operations[0].GetProperty("effect").GetInt32()).IsEqualTo((int)DispatchEvidence.Applied);
            bool missing = !completed && update == DispatchEvidence.NotDispatched;
            await Assert.That(operations[1].GetProperty("acknowledged").GetBoolean()).IsEqualTo(!missing);
            await Assert.That(operations[1].GetProperty("effect").GetInt32())
                .IsEqualTo((int)(missing ? DispatchEvidence.PossiblyDispatched : update));
            var resource = last.RootElement.GetProperty("resources").EnumerateArray().Single();
            await Assert.That(resourcePresent).IsEqualTo(!canRemove);
            await Assert.That(resource.GetProperty("removed").GetBoolean()).IsEqualTo(canRemove);
            await Assert.That(persisted?.Cases.Single(c => c.Id == "cleanup").Status)
                .IsEqualTo(canRemove ? "passed" : "unavailable");
        }
        finally { File.Delete(path); }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task SuppliedWriteRecoveryRecordsTheHostsActualCleanupOutcome(bool removed, bool cannotPersistReport)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var child = NativeWorkflow.EmptyReport(input);
        child.CreateEffect = DispatchEvidence.Applied;
        child.ExecutionCompleted = true;
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        try
        {
            Task<LocalNativeReport> Run() => LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, NativeWorkflow.EmptyReport(input), ledgerPath, (ledger, observe) =>
                {
                    observe(child with { SuppliedRun = ledger.Run });
                    return Task.CompletedTask;
                },
                () => Task.FromResult(removed),
                _ => cannotPersistReport ? throw new IOException("offline-report-write") : Task.CompletedTask);
            if (cannotPersistReport)
                await Assert.That(async () => await Run()).Throws<IOException>();
            else
                await Assert.That((await Run()).ProducerCleanup).IsEqualTo(new LocalProducerCleanup("unavailable", OutstandingKnown: 0, Uncertain: 0));

            using var last = JsonDocument.Parse((await File.ReadAllLinesAsync(ledgerPath))[^1]);
            var root = last.RootElement;
            var create = root.GetProperty("operations").EnumerateArray().Single(o => o.GetProperty("kind").GetString() == "child-create");
            await Assert.That(create.GetProperty("acknowledged").GetBoolean()).IsTrue();
            await Assert.That(create.GetProperty("effect").GetInt32()).IsEqualTo((int)DispatchEvidence.Applied);
            var resource = root.GetProperty("resources").EnumerateArray().Single();
            await Assert.That(resource.GetProperty("removed").GetBoolean()).IsEqualTo(removed);
        }
        finally { File.Delete(ledgerPath); }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task SuppliedWriteStillCleansUpAndReportsWhenJournalFails(bool failDuringAdoption)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        var child = NativeWorkflow.EmptyReport(input);
        child.CreateEffect = DispatchEvidence.Applied;
        child.UpdateEffect = DispatchEvidence.Applied;
        string journal = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        LocalNativeReport? written = null;
        bool resourcePresent = false;
        try
        {
            Task<LocalNativeReport> Run() => LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, initial, journal, (ledger, observe) =>
                {
                    resourcePresent = true;
                    if (failDuringAdoption) ledger.Dispose();
                    observe(child with { SuppliedRun = ledger.Run });
                    ledger.Dispose();
                    return Task.CompletedTask;
                },
                () =>
                {
                    bool removed = resourcePresent;
                    resourcePresent = false;
                    return Task.FromResult(removed);
                },
                final =>
                {
                    written = final;
                    return Task.CompletedTask;
                });

            if (failDuringAdoption)
            {
                AggregateException? reported = null;
                try { await Run(); }
                catch (AggregateException error) { reported = error; }
                await Assert.That(reported?.InnerExceptions.Count).IsEqualTo(2);
                await Assert.That(reported?.InnerExceptions.All(error => error is ObjectDisposedException)).IsTrue();
            }
            else
                await Assert.That(async () => await Run()).Throws<ObjectDisposedException>();
            await Assert.That(resourcePresent).IsFalse();
            await Assert.That(written?.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
            await Assert.That(written?.Cases.Single(c => c.Id == "cleanup").Status).IsEqualTo("passed");
        }
        finally { File.Delete(journal); }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CausalFinalizationAttemptsReportPersistenceWhenProducerCleanupFaults(bool persistenceFails)
    {
        var report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        var journalFailure = new IOException("offline-producer-cleanup-journal");
        var reportFailure = new IOException("offline-causal-report-write");
        LocalProducerCleanup? persistedCleanup = null;

        Task FinalizeAsync() => LocalProfileConformance.FinalizeCausalReportAsync(report,
            () => Task.FromException<LocalProducerCleanup>(journalFailure),
            () =>
            {
                persistedCleanup = report.ProducerCleanup;
                return persistenceFails ? Task.FromException(reportFailure) : Task.CompletedTask;
            });

        Exception? observed = null;
        try { await FinalizeAsync(); }
        catch (Exception error) { observed = error; }
        await Assert.That(persistedCleanup).IsEqualTo(new LocalProducerCleanup("unavailable", OutstandingKnown: 0, Uncertain: 0));
        if (persistenceFails)
            await Assert.That(observed is AggregateException aggregate &&
                aggregate.InnerExceptions.SequenceEqual([journalFailure, reportFailure])).IsTrue();
        else
            await Assert.That(ReferenceEquals(observed, journalFailure)).IsTrue();
    }

    [Test]
    public async Task CausalPhasesRetainExecutionAndBothReportWriteFailuresInOrder()
    {
        var report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        var execution = new InvalidOperationException("offline-causal-execution");
        var reconciliation = new IOException("offline-reconciliation-write");
        var persistence = new IOException("offline-final-write");
        var cleanup = new LocalProducerCleanup("incomplete", OutstandingKnown: 1, Uncertain: 2);
        Exception? observed = null;

        try
        {
            await LocalProfileConformance.RunCausalPhasesAsync(
                () => Task.FromException(execution),
                reconcile: _ => Task.FromException(reconciliation),
                finalize: _ => LocalProfileConformance.FinalizeCausalReportAsync(report, () => Task.FromResult(cleanup),
                    () => Task.FromException(persistence)));
        }
        catch (Exception error) { observed = error; }

        await Assert.That(report.ProducerCleanup).IsEqualTo(cleanup);
        await Assert.That(observed is AggregateException aggregate &&
            aggregate.InnerExceptions.SequenceEqual([execution, reconciliation, persistence])).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CausalReleaseFaultPreservesPriorPhaseFailures(bool phaseFails)
    {
        var execution = new InvalidOperationException("offline-causal-execution");
        var persistence = new IOException("offline-causal-persistence");
        var release = new IOException("offline-causal-release");
        Exception? observed = null;

        try
        {
            await LocalProfileConformance.RunWithReleaseAsync(
                () => LocalProfileConformance.RunCausalPhasesAsync(
                    () => phaseFails ? Task.FromException(execution) : Task.CompletedTask, reconcile: _ => Task.CompletedTask,
                    finalize: _ => phaseFails ? Task.FromException(persistence) : Task.CompletedTask),
                () => ValueTask.FromException(release));
        }
        catch (Exception error) { observed = error; }

        if (phaseFails)
            await Assert.That(observed is AggregateException
            {
                InnerExceptions: [AggregateException phases, var last]
            } && phases.InnerExceptions.SequenceEqual([execution, persistence]) && ReferenceEquals(last, release)).IsTrue();
        else
            await Assert.That(ReferenceEquals(observed, release)).IsTrue();
    }

    [Test]
    public async Task SuppliedWriteRetainsLaunchFailureWhenJournalAndReportWritesFail()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var initial = NativeWorkflow.EmptyReport(input);
        var child = NativeWorkflow.EmptyReport(input);
        child.CreateEffect = DispatchEvidence.Applied;
        child.UpdateEffect = DispatchEvidence.Rejected;
        var launchFailure = new InvalidOperationException("offline-launch");
        var reportFailure = new IOException("offline-report-write");
        string journal = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        bool removed = false;
        try
        {
            AggregateException? reported = null;
            try
            {
                await LocalProfileConformance.ObserveSuppliedWriteAsync(input, initial, journal, (ledger, observe) =>
                {
                    observe(child with { SuppliedRun = ledger.Run });
                    ledger.Dispose();
                    throw launchFailure;
                },
                () => Task.FromResult(removed = true),
                _ => throw reportFailure);
            }
            catch (AggregateException error) { reported = error; }

            await Assert.That(removed).IsTrue();
            await Assert.That(reported?.InnerExceptions.Count).IsEqualTo(3);
            await Assert.That(ReferenceEquals(reported?.InnerExceptions[0], launchFailure)).IsTrue();
            await Assert.That(reported?.InnerExceptions[1].GetType()).IsEqualTo(typeof(ObjectDisposedException));
            await Assert.That(ReferenceEquals(reported?.InnerExceptions[2], reportFailure)).IsTrue();
        }
        finally { File.Delete(journal); }
    }

    [Test]
    public async Task SuppliedRecreationRetainsDispatchFailureWhenReceiptWriteFails()
    {
        string path = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        var interruption = new OperationCanceledException("offline-recreation-interrupted");
        try
        {
            using var ledger = new LocalProducerLedger(owner: "fixture-owner", run: "fixture-run", path);
            Exception? observed = null;
            try
            {
                await LocalProfileConformance.TrackSuppliedMutationAsync(ledger, "host-recreate-create", [],
                    () => DispatchEvidence.PossiblyDispatched, () =>
                    {
                        ledger.Dispose();
                        throw interruption;
                    });
            }
            catch (Exception error) { observed = error; }

            await Assert.That(observed is AggregateException
            {
                InnerExceptions: [var first, ObjectDisposedException]
            } && ReferenceEquals(first, interruption)).IsTrue();
        }
        finally { File.Delete(path); }
    }

    [Test]
    public async Task InterruptedSuppliedRecreationRetainsSeparateDeleteAndCreateAttempts()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var settings = input.Settings;
        string?[] coordinates =
            [settings.OrganizationId, settings.ProjectId, settings.Environment, settings.Folder, settings.ReadKey, settings.Origin];
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-supplied-{Guid.NewGuid():N}.jsonl");
        bool removalPrearmed = false, replacementPrearmed = false;
        try
        {
            await Assert.That(async () => await LocalProfileConformance.ObserveSuppliedWriteAsync(
                input, NativeWorkflow.EmptyReport(input), ledgerPath, async (ledger, _) =>
                {
                    await LocalProfileConformance.TrackSuppliedMutationAsync(ledger, "host-recreate-delete", coordinates,
                        () => DispatchEvidence.Applied, () =>
                        {
                            removalPrearmed = ReadEffect("host-recreate-delete") == DispatchEvidence.PossiblyDispatched;
                            return Task.FromResult(true);
                        });
                    await LocalProfileConformance.TrackSuppliedMutationAsync(ledger, "host-recreate-create", coordinates,
                        () => DispatchEvidence.PossiblyDispatched, () =>
                        {
                            replacementPrearmed = ReadEffect("host-recreate-create") == DispatchEvidence.PossiblyDispatched;
                            throw new OperationCanceledException("offline-replacement-interrupted");
                        });
                }, () => throw new InvalidOperationException("unowned-cleanup"), _ => Task.CompletedTask))
                .Throws<OperationCanceledException>();

            await Assert.That(removalPrearmed && replacementPrearmed).IsTrue();
            await Assert.That(ReadEffect("host-recreate-delete")).IsEqualTo(DispatchEvidence.Applied);
            await Assert.That(ReadEffect("host-recreate-create")).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        finally { File.Delete(ledgerPath); }

        DispatchEvidence ReadEffect(string kind)
        {
            using var row = JsonDocument.Parse(File.ReadLines(ledgerPath).Last());
            var attempt = row.RootElement.GetProperty("operations").EnumerateArray()
                .Single(o => o.GetProperty("kind").GetString() == kind);
            if (!attempt.GetProperty("coordinates").EnumerateArray().Select(c => c.GetString()).SequenceEqual(coordinates))
                throw new InvalidOperationException("wrong-recreation-coordinates");
            return (DispatchEvidence)attempt.GetProperty("effect").GetInt32();
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ConfirmedCreateSurvivesFailedWitnessAndInterruption(bool interrupted)
    {
        LocalNativeReport report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        var reference = new SecretReference(new SecretAuthority(), new InfisicalSecretAddress(
            projectId: "project", environment: "environment", folder: "/", key: "key"));
        var issuer = new MutationReceiptIssuer();
        var receipt = issuer.Create(reference);
        string? durable = null;
        int removals = 0;
        Task Persist()
        {
            durable = JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions);
            return Task.CompletedTask;
        }
        try
        {
            await NativeWorkflow.CaptureCreateAsync(report, receipt, () =>
            {
                issuer.BeginDispatch(receipt, reference);
                issuer.Record(receipt, DispatchEvidence.Applied);
                return Task.FromResult(true);
            }, Persist);
            // The durable witness precedes any independent observer work.
            await Assert.That(JsonSerializer.Deserialize<LocalNativeReport>(durable!,
                NativeWorkflow.JsonOptions)!.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
            int create = Array.IndexOf(NativeWorkflow.CaseIds, "create");
            report.Cases[create] = new(Id: "create", Status: interrupted ? "unavailable" : "failed",
                Reason: interrupted ? "deadline-or-cancellation" : "observed");
            if (interrupted) throw new OperationCanceledException();
            report.ExecutionCompleted = true;
        }
        catch (OperationCanceledException) when (interrupted) { }
        finally
        {
            // The real host uses this same finalization after failed child/control execution.
            report = JsonSerializer.Deserialize<LocalNativeReport>(
                JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions), NativeWorkflow.JsonOptions)!;
            await LocalProfileConformance.ReconcileCleanupAsync(report, () =>
            {
                removals++;
                return Task.FromResult(true);
            }, Persist);
        }
        await Assert.That(removals).IsEqualTo(interrupted ? 0 : 1);
        await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(report.Cases.Single(c => c.Id == "create").Status)
            .IsEqualTo(interrupted ? "unavailable" : "failed");
        await Assert.That(report.Cases.Single(c => c.Id == "cleanup").Status).IsEqualTo(interrupted ? "unavailable" : "passed");
        LocalProfileConformance.ValidateReport(report, Binding);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ReceiptPersistenceFailureDoesNotReplaceDispatchFailure(bool canceled)
    {
        var report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        var reference = new SecretReference(new SecretAuthority(), new InfisicalSecretAddress(
            projectId: "project", environment: "environment", folder: "/", key: "key"));
        var issuer = new MutationReceiptIssuer();
        var receipt = issuer.Create(reference);
        Exception dispatch = canceled ? new OperationCanceledException() : new InvalidOperationException();
        var persistence = new IOException();

        var result = await Assert.That(() => NativeWorkflow.CaptureCreateAsync(report, receipt, () =>
        {
            issuer.BeginDispatch(receipt, reference);
            return Task.FromException<bool>(dispatch);
        }, () => Task.FromException(persistence))).Throws<AggregateException>();

        await Assert.That(result is { InnerExceptions: [var first, var second] } &&
            ReferenceEquals(first, dispatch) && ReferenceEquals(second, persistence)).IsTrue();
        await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(report.ExecutionCompleted).IsFalse();
    }

    [Test]
    public async Task ReportPublicationKeepsFirstWriteExclusiveAndUpdatesExistingCheckpoint()
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var report = NativeWorkflow.EmptyReport(input);
        var directory = Directory.CreateTempSubdirectory("secretkit-local-report-");
        string path = Path.Combine(directory.FullName, "report.json");
        try
        {
            await Assert.That(() => NativeWorkflow.WriteReportAsync(path, report, create: false))
                .Throws<FileNotFoundException>();
            await NativeWorkflow.WriteReportAsync(path, report, create: true);
            report.CreateEffect = DispatchEvidence.Applied;
            await Assert.That(() => NativeWorkflow.WriteReportAsync(path, report, create: true))
                .Throws<IOException>();
            await Assert.That(Manifest.Parse<LocalNativeReport>(await File.ReadAllBytesAsync(path)).CreateEffect)
                .IsEqualTo(DispatchEvidence.NotDispatched);

            await NativeWorkflow.WriteReportAsync(path, report, create: false);
            await Assert.That(Manifest.Parse<LocalNativeReport>(await File.ReadAllBytesAsync(path)).CreateEffect)
                .IsEqualTo(DispatchEvidence.Applied);
            await Assert.That(directory.GetFiles().Select(file => file.Name).ToArray()).IsEquivalentTo(["report.json"]);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments(DispatchEvidence.NotDispatched)]
    [Arguments(DispatchEvidence.Applied)]
    public async Task FailedReportUpdatePreservesTheLastPublishedReceipt(DispatchEvidence effect)
    {
        var input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        var report = NativeWorkflow.EmptyReport(input);
        report.CreateEffect = effect;
        var directory = Directory.CreateTempSubdirectory("secretkit-local-report-");
        string path = Path.Combine(directory.FullName, "report.json");
        try
        {
            await NativeWorkflow.WriteReportAsync(path, report, create: true);
            byte[] baseline = await File.ReadAllBytesAsync(path);
            await Assert.That(() => NativeWorkflow.WriteReportAsync(
                path, report with { ProducerCleanup = null! }, create: false)).Throws<JsonException>();

            byte[] retained = await File.ReadAllBytesAsync(path);
            await Assert.That(retained.SequenceEqual(baseline)).IsTrue();
            var checkpoint = Manifest.Parse<LocalNativeReport>(retained);
            LocalProfileConformance.ValidateChildReport(checkpoint, Binding, input.Settings, approvalSelected: false);
            int removals = 0;
            await LocalProfileConformance.ReconcileCleanupAsync(checkpoint, () =>
            {
                removals++;
                return Task.FromResult(true);
            }, () => Task.CompletedTask);
            await Assert.That(removals).IsEqualTo(0);
            await Assert.That(checkpoint.Cases.Single(c => c.Id == "cleanup").Status).IsEqualTo("unavailable");
            await Assert.That(checkpoint.ExecutionCompleted).IsFalse();
            await Assert.That(directory.GetFiles().Select(file => file.Name).ToArray()).IsEquivalentTo(["report.json"]);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments(DispatchEvidence.NotDispatched)]
    [Arguments(DispatchEvidence.PossiblyDispatched)]
    [Arguments(DispatchEvidence.Pending)]
    [Arguments(DispatchEvidence.Rejected)]
    [Arguments(DispatchEvidence.Conflict)]
    public async Task UnacknowledgedCreateNeverGrantsCleanupAuthority(DispatchEvidence effect)
    {
        LocalNativeReport report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        report.CreateEffect = effect;
        int removals = 0;
        bool persisted = false;
        await LocalProfileConformance.ReconcileCleanupAsync(report, () =>
        {
            removals++;
            return Task.FromResult(true);
        }, () => { persisted = true; return Task.CompletedTask; });
        await Assert.That(removals).IsEqualTo(0);
        await Assert.That(persisted).IsTrue();
        await Assert.That(report.CreateEffect).IsEqualTo(effect);
        await Assert.That(report.Cases.Single(c => c.Id == "cleanup").Status).IsEqualTo("unavailable");
    }

    [Test]
    public async Task CleanupFailureRetainsAppliedEffectAndPersistsUncertainty()
    {
        LocalNativeReport report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        report.CreateEffect = DispatchEvidence.Applied;
        report.UpdateEffect = DispatchEvidence.Applied;
        bool persisted = false;
        await LocalProfileConformance.ReconcileCleanupAsync(report,
            () => throw new OperationCanceledException(),
            () => { persisted = true; return Task.CompletedTask; });
        await Assert.That(persisted).IsTrue();
        await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(report.Cases.Single(c => c.Id == "cleanup").Reason).IsEqualTo("cleanup-unconfirmed");
    }

    [Test]
    public async Task ExplicitLocalSelectionKeepsFiveIndependentOwnedActors()
    {
        LocalNativeInput input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        await Assert.That(input.Settings.Runtime.Id).IsEqualTo("10000000-0000-0000-0000-000000000002");
        await Assert.That(input.Settings.Denied.Id).IsEqualTo("10000000-0000-0000-0000-000000000003");
        await Assert.That(input.Settings.Folder).IsEqualTo("/secretkit-sdk-12345678");
        await Assert.That(LocalProfileConformance.SameBinding(left: input.Binding, right: Binding)).IsTrue();
    }

    [Test]
    public async Task ExplicitHostReadTransportAdmitsDeliberatePolicyWithoutCredentialUse()
    {
        using var tokens = new LocalNativeTokens("offline-token-canary");
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ActivityHeadersPropagator = null,
            SslOptions = new() { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        };
        tokens.Dispose();
        await using var client = new InfisicalConnection(new Uri("https://provider.invalid"), tokens,
            new() { Transport = InfisicalTransportOptions.HostControlled(handler) });
        await Assert.That(client.Authority).IsNotNull();
    }

    [Test]
    [Arguments("authority")]
    [Arguments("profile")]
    [Arguments("schema")]
    [Arguments("public-mode")]
    [Arguments("unknown")]
    [Arguments("credential-alias")]
    [Arguments("actor-alias")]
    [Arguments("blank-token")]
    [Arguments("token-control")]
    [Arguments("foreign-folder")]
    [Arguments("traversal")]
    [Arguments("foreign-key")]
    [Arguments("duplicate-key")]
    [Arguments("owner")]
    [Arguments("organization")]
    [Arguments("project")]
    [Arguments("origin-path")]
    [Arguments("origin-user")]
    [Arguments("remote-http")]
    [Arguments("localhost")]
    [Arguments("tls-bypass")]
    [Arguments("zero-version")]
    [Arguments("null-actor")]
    [Arguments("auth-actor")]
    [Arguments("periodic-inference")]
    [Arguments("periodic-without-period")]
    [Arguments("recovery-replay")]
    public async Task InvalidInputsFailBeforeAnyDispatch(string fault)
    {
        JsonObject request = Request();
        JsonNode settings = request["settings"]!;
        switch (fault)
        {
            case "authority": request["authority"] = "not-authorized"; break;
            case "profile": request["profileId"] = "complete-live"; break;
            case "schema": request["schemaVersion"] = 2; break;
            case "public-mode": request["kind"] = "release-observation"; break;
            case "unknown": request["publisher"] = "not-authority"; break;
            case "credential-alias": settings["denied"]!["token"] = settings["runtime"]!["token"]!.DeepClone(); break;
            case "actor-alias": settings["observer"]!["id"] = settings["runtime"]!["id"]!.DeepClone(); break;
            case "blank-token": settings["writer"]!["token"] = ""; break;
            case "token-control": settings["runtime"]!["token"] = "canary\n"; break;
            case "foreign-folder": settings["folder"] = "/production"; break;
            case "traversal": settings["folder"] = "/secretkit-sdk-12345678/../production"; break;
            case "foreign-key": settings["readKey"] = "FOREIGN"; break;
            case "duplicate-key": settings["writeKey"] = settings["readKey"]!.DeepClone(); break;
            case "owner": settings["owner"] = "secretkit-sdk-1234567z"; break;
            case "organization": settings["organizationId"] = "not-generated"; break;
            case "project": settings["projectId"] = "not-generated"; break;
            case "origin-path": settings["origin"] = "https://provider.invalid/secrets"; break;
            case "origin-user": settings["origin"] = "https://user:credential@provider.invalid"; break;
            case "remote-http": settings["origin"] = "http://provider.invalid:12345"; break;
            case "localhost": settings["origin"] = "http://localhost:12345"; break;
            case "tls-bypass": settings["allowInvalidCertificates"] = true; break;
            case "zero-version": settings["selectedVersion"] = 0; break;
            case "null-actor": settings["runtime"] = null; break;
            case "auth-actor":
                settings["authentication"]!["actorId"] = settings["writer"]!["id"]!.DeepClone(); break;
            case "periodic-inference": settings["authentication"]!["periodic"] = true; break;
            case "periodic-without-period": settings["authentication"]!["lifetime"] = "periodic"; break;
            case "recovery-replay":
                settings["authentication"]!["recoveryClientSecret"] = settings["authentication"]!["clientSecret"]!.DeepClone();
                break;
            default: throw new InvalidOperationException();
        }
        await Assert.That(() => LocalProfileConformance.Admit(Bytes(request), Binding))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("profileSha256")]
    [Arguments("sourceSha256")]
    [Arguments("recordSha256")]
    [Arguments("version")]
    [Arguments("package-hash")]
    [Arguments("package-family")]
    [Arguments("package-duplicate")]
    public async Task LaunchMustMatchEveryFrozenWitness(string fault)
    {
        JsonObject request = Request();
        JsonNode binding = request["binding"]!;
        switch (fault)
        {
            case "package-hash": binding["packages"]![0]!["sha256"] = new string('e', 64); break;
            case "package-family": binding["packages"]![0]!["id"] = "SecretKit.AzureKeyVault"; break;
            case "package-duplicate":
                binding["packages"]![1]!["id"] = binding["packages"]![0]!["id"]!.DeepClone(); break;
            case "version": binding["version"] = "0.2.0"; break;
            default: binding[fault] = new string('e', 64); break;
        }
        await Assert.That(() => LocalProfileConformance.Admit(Bytes(request), Binding))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task DuplicatePropertiesAndOversizedInputsAreRejectedWithoutProtectedDiagnostics()
    {
        string json = Encoding.UTF8.GetString(Bytes(Request()));
        byte[] duplicate = Encoding.UTF8.GetBytes(json.Replace(oldValue: "\"schemaVersion\":1",
            newValue: "\"schemaVersion\":1,\"schemaVersion\":1", StringComparison.Ordinal));
        await Assert.That(() => NativeWorkflow.Parse(duplicate)).Throws<InvalidOperationException>();
        await Assert.That(() => NativeWorkflow.Parse(new byte[131073])).Throws<InvalidOperationException>();
        await using var stream = new MemoryStream(new byte[131073]);
        await Assert.That(async () => await NativeWorkflow.ReadBoundedAsync(stream, CancellationToken.None))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ProtectedInputRejectsLinksAndSharedUnixPermissions()
    {
        string directory = Path.Combine(Path.GetTempPath(), "secretkit-p7-input-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string input = Path.Combine(directory, "input.json");
        try
        {
            File.WriteAllBytes(input, Bytes(Request()));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(input, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                await Assert.That(LocalProfileConformance.ReadProtectedInput(input).Length > 0).IsTrue();
                File.SetUnixFileMode(input, UnixFileMode.UserRead | UnixFileMode.GroupRead);
                await Assert.That(() => LocalProfileConformance.ReadProtectedInput(input)).Throws<InvalidOperationException>();
                File.SetUnixFileMode(input, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                string link = Path.Combine(directory, "link.json");
                File.CreateSymbolicLink(path: link, pathToTarget: input);
                await Assert.That(() => LocalProfileConformance.ReadProtectedInput(link)).Throws<Exception>();
            }
            await Assert.That(() => LocalProfileConformance.ReadProtectedInput("relative.json"))
                .Throws<InvalidOperationException>();
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Test]
    public async Task AdmissionAndPreDispatchReportNeverExportProtectedInputs()
    {
        LocalNativeInput input = LocalProfileConformance.Admit(Bytes(Request()), Binding);
        LocalNativeReport report = NativeWorkflow.EmptyReport(input);
        LocalProfileConformance.ValidateReport(report, Binding);
        await Assert.That(JsonSerializer.Serialize(input, NativeWorkflow.JsonOptions)).IsEqualTo("{}");
        string serialized = JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions);
        foreach (string canary in new[] { "secretkit-sdk-12345678", "SDK_12345678_READ", "bootstrap-canary",
            "runtime-token-canary", "provider.invalid", "sensitive-environment", input.Settings.ProjectId })
            await Assert.That(serialized.Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(report.Cases.Length).IsEqualTo(21);
        await Assert.That(report.Cases.All(c => c.Status == "unavailable")).IsTrue();
    }

    [Test]
    [Arguments("missing-case")]
    [Arguments("duplicate-case")]
    [Arguments("invented-success")]
    [Arguments("raw-diagnostic")]
    [Arguments("stale-binding")]
    [Arguments("protected-metadata")]
    [Arguments("protected-run")]
    [Arguments("unproven-actor-binding")]
    public async Task ReportsCannotHideUnavailableCasesOrIntroduceDiagnostics(string fault)
    {
        LocalNativeReport report = NativeWorkflow.EmptyReport(LocalProfileConformance.Admit(Bytes(Request()), Binding));
        report = fault switch
        {
            "missing-case" => report with { Cases = report.Cases[1..] },
            "duplicate-case" => report with { Cases = [report.Cases[0], .. report.Cases[..^1]] },
            "invented-success" => report with { Cases = report.Cases.Select(c => c with { Status = "mock-pass" }).ToArray() },
            "raw-diagnostic" => report with { Cases = report.Cases.Select(c => c with { Reason = "credential-canary" }).ToArray() },
            "stale-binding" => report with { Binding = Binding with { SourceSha256 = new string('e', 64) } },
            "protected-metadata" => report with { DeclaredServerVersion = "credential-canary" },
            "protected-run" => report with { SuppliedRun = "credential-canary" },
            "unproven-actor-binding" => report with
            {
                Cases = report.Cases.Select(c => c.Id == "actor-binding" ? c with { Status = "passed" } : c).ToArray()
            },
            _ => throw new InvalidOperationException()
        };
        await Assert.That(() => LocalProfileConformance.ValidateReport(report, Binding)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task CurrentFrozenProfileVersionIsAdmittedWithoutAcceptingAStaleBinding()
    {
        using var fixture = new FrozenFixture(useCurrentVersion: true);
        LocalNativeBinding frozen = LocalProfileConformance.Freeze(root: fixture.Source, fixture.Originals, recordDirectory: fixture.Record);
        JsonObject request = Request();
        request["binding"] = JsonSerializer.SerializeToNode(frozen, NativeWorkflow.JsonOptions);

        var admitted = LocalProfileConformance.Admit(Bytes(request), frozen);
        await Assert.That(admitted.Binding.Version).IsEqualTo(frozen.Version);

        request["binding"]!["version"] = Binding.Version;
        await Assert.That(() => LocalProfileConformance.Admit(Bytes(request), frozen))
            .Throws<InvalidOperationException>().WithMessage("local-native-contract");
    }

    [Test]
    [Arguments("source")]
    [Arguments("profile")]
    [Arguments("original")]
    [Arguments("record")]
    public async Task FrozenLaunchReopensActualSourceProfileOriginalAndRecordBytes(string fault)
    {
        using var fixture = new FrozenFixture();
        LocalNativeBinding before = LocalProfileConformance.Freeze(root: fixture.Source, fixture.Originals, recordDirectory: fixture.Record);
        string path = fault switch
        {
            "source" => Path.Combine(fixture.Source, "input.cs"),
            "profile" => Path.Combine(fixture.Source, "docs/internal/local/infisical-runtime.json"),
            "original" => Path.Combine(fixture.Originals, $"SecretKit.Core.{before.Version}.nupkg"),
            "record" => Path.Combine(fixture.Record, LocalQualification.RecordFile),
            _ => throw new InvalidOperationException()
        };
        File.AppendAllText(path, contents: "changed-bytes");
        await Assert.That(() => LocalProfileConformance.Freeze(root: fixture.Source, fixture.Originals, recordDirectory: fixture.Record))
            .Throws<Exception>();
    }

    private static byte[] Bytes(JsonObject request) => JsonSerializer.SerializeToUtf8Bytes(request, NativeWorkflow.JsonOptions);
    internal static JsonObject Request()
    {
        LocalNativeActor Actor(int id, string role) => new(Id: $"10000000-0000-0000-0000-{id:D12}", Token: role + "-token-canary");
        var settings = new LocalNativeSettings("http://127.0.0.1:12345", AllowLoopbackDevelopmentHttp: true, Owner: "secretkit-sdk-12345678",
            OrganizationId: "20000000-0000-0000-0000-000000000001", ProjectId: "30000000-0000-0000-0000-000000000001",
            Environment: "sensitive-environment", Folder: "/secretkit-sdk-12345678", ReadKey: "SDK_12345678_READ", WriteKey: "SDK_12345678_WRITE",
            null, 1, ServerVersion: "0.166.3", Edition: "oss", Recreate: false, Setup: Actor(1, "setup"), Runtime: Actor(2, "runtime"), Denied: Actor(3, "denied"),
            Writer: Actor(4, "writer"), Observer: Actor(5, "observer"), new(ActorId: "10000000-0000-0000-0000-000000000002",
                ClientId: "client-canary", ClientSecret: "bootstrap-canary", PolicyEvidenceSha256: new string('f', 64), Lifetime: "finite", PeriodSeconds: null, RecoveryClientSecret: null, ObserveExpiry: false));
        return JsonSerializer.SerializeToNode(new LocalNativeWire(1, Kind: "local-native-run", ProfileId: "infisical-runtime",
            Authority: "owned-local-native-execution", Binding, JsonSerializer.SerializeToElement(settings, NativeWorkflow.JsonOptions)),
            NativeWorkflow.JsonOptions)!.AsObject();
    }

    private sealed class FrozenFixture : IDisposable
    {
        private readonly string root = Path.Combine(Path.GetTempPath(), "secretkit-p7-" + Guid.NewGuid().ToString("N"));
        internal string Source => Path.Combine(root, "source");
        internal string Originals => Path.Combine(root, "originals");
        internal string Record => Path.Combine(root, "record");
        internal FrozenFixture(bool useCurrentVersion = false)
        {
            string profile = Path.Combine(Source, "docs/internal/local/infisical-runtime.json");
            Directory.CreateDirectory(Path.GetDirectoryName(profile)!);
            Directory.CreateDirectory(Originals);
            DirectoryInfo? checkout = new(AppContext.BaseDirectory);
            while (checkout is not null && !File.Exists(Path.Combine(checkout.FullName, "SecretKit.slnx")))
                checkout = checkout.Parent;
            LocalProfile template = LocalQualification.ReadProfile(checkout!.FullName);
            string version = useCurrentVersion ? template.Version : Binding.Version;
            File.WriteAllText(path: profile, contents: JsonSerializer.Serialize(template with { Version = version },
                Manifest.JsonOptions));
            File.WriteAllText(path: Path.Combine(Source, "input.cs"), contents: "controlled source");
            File.WriteAllText(path: Path.Combine(Source, "THIRD-PARTY-NOTICES.md"), contents: "controlled notices");
            foreach (string id in LocalQualification.PackageIds)
            {
                string[] dependencies = id switch
                {
                    "SecretKit.Core" => [],
                    "SecretKit.Infisical" => ["SecretKit.Core"],
                    "SecretKit.Extensions.Configuration" => ["SecretKit.Core", "Microsoft.Extensions.Configuration"],
                    "SecretKit.Extensions.Hosting" => ["SecretKit.Core", "Microsoft.Extensions.DependencyInjection",
                        "Microsoft.Extensions.DependencyInjection.Abstractions", "Microsoft.Extensions.Http",
                        "Microsoft.Extensions.Http.Resilience", "Polly.Core"],
                    "SecretKit.Extensions.Hosting.Infisical" => ["SecretKit.Core", "SecretKit.Extensions.Hosting",
                        "SecretKit.Infisical", "Microsoft.Extensions.Hosting.Abstractions",
                        "Microsoft.Extensions.DependencyInjection.Abstractions",
                        "Microsoft.Extensions.Diagnostics.HealthChecks", "Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions",
                        "Microsoft.Extensions.Logging.Abstractions", "Microsoft.Extensions.Options"],
                    _ => throw new InvalidOperationException("Unexpected local package.")
                };
                string entries = string.Concat(dependencies.Select(d =>
                    $"""<dependency id="{d}" version="{(d.StartsWith("SecretKit.", StringComparison.Ordinal) ? "[" + version + "]" : "1.0.0")}" />"""));
                (string Name, string Content)[] files =
                [
                    (id + ".nuspec", $"""
                        <package><metadata><id>{id}</id><version>{version}</version>
                        <license type="expression">MIT</license>
                        <repository type="git" url="{Manifest.Repository}" commit="{new string('a', 40)}"/>
                        <dependencies><group targetFramework="net10.0">{entries}</group></dependencies>
                        </metadata></package>
                        """),
                    ("README.md", "controlled"),
                    ("THIRD-PARTY-NOTICES.md", "controlled notices")
                ];
                byte[] spdx = CreateSpdxManifest(id, version, files,
                    dependencies.Where(d => !d.StartsWith("SecretKit.", StringComparison.Ordinal)).ToArray());
                using var zip = ZipFile.Open(Path.Combine(Originals, $"{id}.{version}.nupkg"), ZipArchiveMode.Create);
                foreach ((string name, string content) in files)
                {
                    WriteBytes(zip, name, Encoding.UTF8.GetBytes(content));
                }

                WriteBytes(zip, SbomManifest.ManifestPath, spdx);
                WriteBytes(zip, SbomManifest.DigestPath, Encoding.ASCII.GetBytes(Manifest.Hash(spdx)));
            }
            _ = LocalQualification.Prepare(Source, Originals, output: Record);
        }

        private static void WriteBytes(ZipArchive zip, string name, byte[] content)
        {
            using Stream stream = zip.CreateEntry(name).Open();
            stream.Write(content);
        }

        private static byte[] CreateSpdxManifest(string id, string version, (string Name, string Content)[] files,
            string[] externalDependencies)
        {
            var fileNodes = files.Select((entry, index) => new
            {
                fileName = "./" + entry.Name,
                SPDXID = $"SPDXRef-File-{index}",
                checksums = new[]
                {
                    new { algorithm = "SHA256", checksumValue = Manifest.Hash(Encoding.UTF8.GetBytes(entry.Content)) }
                }
            }).ToArray();
            var packageNodes = externalDependencies.Select((dep, index) => new
            {
                SPDXID = $"SPDXRef-Package-{index}",
                name = dep,
                versionInfo = "1.0.0",
                externalRefs = new[]
                {
                    new
                    {
                        referenceCategory = "PACKAGE-MANAGER",
                        referenceType = "purl",
                        referenceLocator = $"pkg:nuget/{dep}@1.0.0"
                    }
                }
            }).Append(new
            {
                SPDXID = "SPDXRef-RootPackage",
                name = id,
                versionInfo = version,
                externalRefs = new[]
                {
                    new
                    {
                        referenceCategory = "PACKAGE-MANAGER",
                        referenceType = "purl",
                        referenceLocator = $"pkg:swid/ISLAMU/github.com/{id}@{version}?tag_id=00000000-0000-0000-0000-000000000000"
                    }
                }
            }).ToArray();

            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                spdxVersion = "SPDX-2.2",
                dataLicense = "CC0-1.0",
                SPDXID = "SPDXRef-DOCUMENT",
                name = $"{id} {version}",
                documentNamespace = $"{SbomManifest.NamespacePrefix}{id}/{version}/0000000000000000000000",
                creationInfo = new
                {
                    created = "2026-01-01T00:00:00Z",
                    creators = new[] { "Organization: ISLAMU", "Tool: Microsoft.SBOMTool-4.1.13" }
                },
                documentDescribes = new[] { "SPDXRef-RootPackage" },
                files = fileNodes,
                packages = packageNodes,
                externalDocumentRefs = Array.Empty<object>(),
                relationships = new[]
                {
                    new
                    {
                        relationshipType = "DESCRIBES",
                        relatedSpdxElement = "SPDXRef-RootPackage",
                        spdxElementId = "SPDXRef-DOCUMENT"
                    }
                }
            });
        }
        public void Dispose() => Directory.Delete(root, recursive: true);
    }
}
