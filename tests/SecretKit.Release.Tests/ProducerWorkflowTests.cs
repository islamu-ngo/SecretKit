using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Release.Tests;

public sealed class ProducerWorkflowTests
{
    private static string Workflow()
    {
        DirectoryInfo? root = new(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx")))
            root = root.Parent;
        return Path.Combine(root?.FullName ?? throw new InvalidOperationException(), ".github/workflows/verify.yml");
    }

    [Test]
    public void ProtectedProducerHasAllCurrentRunDependencies() =>
        WorkflowPolicy.ValidateProducer(File.ReadAllBytes(Workflow()));

    [Test]
    public async Task NativeCredentialsAreConfinedToTheSelectedHost()
    {
        JsonNode jobs = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()))["jobs"]!;
        JsonNode native = jobs["native"]!;
        JsonNode execution = Step(native, "harness");
        string command = execution["run"]!.GetValue<string>();
        await Assert.That(command.Contains("dotnet restore", StringComparison.Ordinal)).IsFalse();
        await Assert.That(command.Contains("dotnet build", StringComparison.Ordinal)).IsFalse();
        await Assert.That(command.Contains("candidate-measure", StringComparison.Ordinal)).IsFalse();
        await Assert.That(command.Contains("/*/*/NativeInfrastructureTests/InstalledNativeCasesRequireOwnedGateInputs",
            StringComparison.Ordinal)).IsTrue();
        foreach (string step in new[] { "build", "measure" })
            await Assert.That(Step(native, step)["env"]).IsNull();
    }

    [Test]
    [Arguments("prerequisites", "bootstrap", "candidate-policy inputs")]
    [Arguments("archive_evidence", "measure", "candidate-policy inputs")]
    [Arguments("compatibility", "measured_install", "candidate-policy inputs")]
    [Arguments("native", "build", "candidate-policy inputs")]
    [Arguments("native", "build", "PrepareInstalledConsumerWithoutCredentials")]
    [Arguments("native", "harness", "SECRETKIT_NATIVE_CONSUMER_SHA256")]
    [Arguments("native", "harness", "--treenode-filter")]
    [Arguments("native", "harness", "--zero-tests-policy strict")]
    [Arguments("candidate", "collect", "candidate-policy inputs")]
    [Arguments("candidate", "collect", "infisical-free-preview.json")]
    [Arguments("candidate", "collect", "azure-key-vault.json")]
    public async Task OnlyVerifiedPolicyMaySelectTheNativeHostAndIndependentInputs(string job, string step, string required)
    {
        JsonNode root = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()));
        JsonNode invocation = Step(root["jobs"]![job]!, step);
        invocation["run"] = invocation["run"]!.GetValue<string>()
            .Replace(oldValue: required, newValue: "untrusted", StringComparison.Ordinal);
        await Assert.That(() => WorkflowPolicy.ValidateProducer(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("missing", "workflow-step-order")]
    [Arguments("before-content", "workflow-step-order")]
    [Arguments("after-upload", "workflow-step-order")]
    [Arguments("other-job", "producer-attestation-step")]
    [Arguments("routine-authority", "producer-attestation-authority")]
    [Arguments("wrong-pin", "producer-attestation-step")]
    [Arguments("wrong-subject", "producer-attestation-subject")]
    [Arguments("extra-input", "workflow-action-inputs")]
    [Arguments("skip", "workflow-action-condition")]
    [Arguments("ignore-failure", "workflow-step-override")]
    [Arguments("read-only", "workflow-permissions")]
    [Arguments("extra-authority", "workflow-permissions")]
    public async Task OnlyCheckedCandidatePackagesCanBeAttested(string fault, string reason)
    {
        JsonNode root = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()));
        JsonNode jobs = root["jobs"]!;
        JsonNode candidate = jobs["candidate"]!;
        JsonArray steps = candidate["steps"]!.AsArray();
        JsonNode attestation = Step(candidate, "attest_packages");
        switch (fault)
        {
            case "missing": steps.Remove(attestation); break;
            case "before-content":
                steps.Remove(attestation);
                steps.Insert(steps.IndexOf(Step(candidate, "content")), attestation);
                break;
            case "after-upload":
                steps.Remove(attestation);
                steps.Add(attestation);
                break;
            case "other-job": jobs["prerequisites"]!["steps"]!.AsArray().Add(attestation.DeepClone()); break;
            case "routine-authority":
                jobs["offline"]!["permissions"] = new JsonObject { ["attestations"] = "write" };
                break;
            case "wrong-pin": attestation["uses"] = "actions/attest-build-provenance@v4"; break;
            case "wrong-subject": attestation["with"]!["subject-path"] = "candidate/**/*"; break;
            case "extra-input": attestation["with"]!["subject-digest"] = "sha256:other"; break;
            case "skip": attestation["if"] = "${{ false }}"; break;
            case "ignore-failure": attestation["continue-on-error"] = true; break;
            case "read-only": candidate["permissions"]!["attestations"] = "read"; break;
            case "extra-authority": candidate["permissions"]!["packages"] = "write"; break;
        }

        await Assert.That(() => WorkflowPolicy.ValidateProducer(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>().WithMessage(reason);
    }

    [Test]
    [Arguments("prerequisites", "preparation")]
    [Arguments("native", "job")]
    [Arguments("native", "harness")]
    [Arguments("compatibility", "measured_install")]
    [Arguments("archive_evidence", "job")]
    [Arguments("candidate", "runner")]
    [Arguments("candidate", "collect")]
    public async Task ProtectedStepsRejectAdditionalExecutableCommands(string job, string step)
    {
        JsonNode root = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()));
        Step(root["jobs"]![job]!, step)["run"] += "\nprintf extra-executable-command";

        await Assert.That(() => WorkflowPolicy.ValidateProducer(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments(true, ReleaseProfile.Complete, 9)]
    [Arguments(false, ReleaseProfile.Complete, 9)]
    [Arguments(true, ReleaseProfile.Preview, 5)]
    [Arguments(false, ReleaseProfile.Preview, 5)]
    public async Task RequiredWindowsDemoOutcomeControlsActualCandidateAssembly(bool windowsPassed, string policy, int count)
    {
        JsonNode workflow = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()));
        using var bundle = new TestBundle(policy);
        DateTimeOffset now = TestBundle.RunStart.AddMinutes(11);
        bundle.WriteRun(status: "in_progress", null);
        File.Delete(Path.Combine(bundle.OracleRoot, "artifact-metadata.json"));
        bundle.Write("candidate-inputs.json", new CandidateInputs(2, "candidate-inputs-not-approved", 1,
            bundle.Data with { Gates = [] }));
        File.Copy(sourceFileName: Path.Combine(bundle.OracleRoot, "THIRD-PARTY-NOTICES.md"),
            destFileName: Path.Combine(bundle.Root, "THIRD-PARTY-NOTICES.md"));
        ReportOrigin origin = bundle.Index.Reports.First(report => report.Kind == "native-operations");
        MachineReport report = Manifest.Parse<MachineReport>(
            File.ReadAllBytes(Path.Combine(bundle.OracleRoot, origin.Report.File)));
        string preparation = Path.Combine(bundle.Root, "preparation");
        string candidate = Path.Combine(bundle.Root, "candidate");
        Directory.CreateDirectory(preparation);
        File.WriteAllBytes(Path.Combine(preparation, "preparation.json"), JsonSerializer.SerializeToUtf8Bytes(
            new CandidatePreparation(1, TestBundle.Commit, 12, 1, ScopeSha256: bundle.Data.Scope.Sha256, Issuer: "setup-owner", Reviewer: "reviewer",
                ObservedAt: TestBundle.RunStart.AddMinutes(6), RetainUntil: now.AddDays(120), report.Prerequisites, bundle.Index.Attestations),
            Manifest.JsonOptions));
        foreach (ReportOrigin item in bundle.Index.Reports)
        {
            string artifact = Path.Combine(bundle.OracleRoot, $"{item.ArtifactId}-artifact.json");
            JsonNode metadata = JsonNode.Parse(File.ReadAllBytes(artifact))!;
            metadata["expires_at"] = now.AddDays(120);
            File.WriteAllText(path: artifact, contents: metadata.ToJsonString());
        }
        // Offline fixture of GitHub's required-job semantics, not a CI observation:
        // the Linux demo passed, but one failed Windows matrix child fails demos.
        var outcomes = workflow["jobs"]!.AsObject().ToDictionary(pair => pair.Key, _ => true);
        outcomes["demos"] = new[] { true, windowsPassed }.All(success => success);
        bool admitted = workflow["jobs"]!["candidate"]!["needs"]!.AsArray()
            .All(dependency => outcomes[dependency!.GetValue<string>()]);

        if (admitted)
            Candidate.Assemble(inputsDirectory: bundle.Root, independentDirectory: bundle.OracleRoot, preparationDirectory: preparation, output: candidate, now);

        await Assert.That(File.Exists(Path.Combine(candidate, "manifest.json"))).IsEqualTo(windowsPassed);
        if (windowsPassed)
        {
            Manifest.CheckCandidate(candidate, new IndependentEvidence(bundle.OracleRoot));
            await Assert.That(Directory.GetFiles(path: candidate, searchPattern: "*.nupkg").Length).IsEqualTo(count);
        }
    }

    [Test]
    public async Task NativeHarnessFileGuardsResolveInTheCheckout()
    {
        string workflow = Workflow();
        JsonNode root = WorkflowTests.ReadWorkflow(File.ReadAllBytes(workflow));
        string script = Step(root["jobs"]!["native"]!, "build")["run"]!.GetValue<string>();
        string[] files = script.Split('\n')
            .Where(line => line.StartsWith("test -f tests/", StringComparison.Ordinal))
            .Select(line => line.Split(' ')[2]).ToArray();
        await Assert.That(files.Length).IsGreaterThan(0);
        string checkout = Path.GetFullPath("../..", Path.GetDirectoryName(workflow)!);
        foreach (string file in files)
            await Assert.That(File.Exists(Path.Combine(checkout, file))).IsTrue();
    }

    [Test]
    [Arguments("dispatch")]
    [Arguments("pr")]
    [Arguments("permission")]
    [Arguments("no-native")]
    [Arguments("no-preparation")]
    [Arguments("unprotected")]
    [Arguments("self-index")]
    [Arguments("old-artifact")]
    [Arguments("short-retention")]
    [Arguments("ignored-failure")]
    [Arguments("missing-windows")]
    [Arguments("no-live-kind")]
    [Arguments("native-exclusion")]
    [Arguments("report-name")]
    [Arguments("unchecked-upload")]
    [Arguments("routine-secret")]
    [Arguments("build-secret")]
    [Arguments("measurement-secret")]
    [Arguments("shared-settings")]
    [Arguments("development-request")]
    [Arguments("invalid-time-budget")]
    [Arguments("unreviewed-policy")]
    [Arguments("unprotected-collector")]
    [Arguments("ordinary-windows-runner")]
    [Arguments("other-linux-runner")]
    public async Task UnsafeProducerBranchesAreRejected(string fault)
    {
        JsonNode root = WorkflowTests.ReadWorkflow(File.ReadAllBytes(Workflow()));
        JsonNode jobs = root["jobs"]!;
        JsonNode candidate = jobs["candidate"]!;
        switch (fault)
        {
            case "unreviewed-policy":
                jobs["prerequisites"]!["outputs"] = new JsonObject { ["policy"] = ReleaseProfile.Complete };
                break;
            case "unprotected-collector":
                jobs["native"]!["runs-on"] = "${{ matrix.runner }}";
                break;
            case "ordinary-windows-runner":
                jobs["native"]!["strategy"]!["matrix"]!["include"]![1]!["previewRunner"] = "windows-2025";
                break;
            case "other-linux-runner":
                jobs["native"]!["strategy"]!["matrix"]!["include"]![0]!["previewRunner"] = "self-hosted";
                break;
            case "build-secret":
                Step(jobs["native"]!, "build")["env"] = Step(jobs["native"]!, "harness")["env"]!.DeepClone();
                break;
            case "measurement-secret":
                Step(jobs["native"]!, "measure")["env"] = Step(jobs["native"]!, "harness")["env"]!.DeepClone();
                break;
            case "shared-settings":
                Step(jobs["native"]!, "harness")["env"]!["SECRETKIT_NATIVE_SETTINGS"] = "${{ secrets.SECRETKIT_NATIVE_SETTINGS }}";
                break;
            case "development-request":
                jobs["native"]!["env"]!["SECRETKIT_NATIVE_REQUEST"] = "dev";
                break;
            case "invalid-time-budget":
                jobs["native"]!["timeout-minutes"] = 15;
                break;
            case "dispatch": root["on"]!["workflow_dispatch"] = new JsonObject(); break;
            case "pr": candidate["if"] = "${{ github.event_name == 'pull_request' }}"; break;
            case "permission": jobs["native"]!["permissions"]!["id-token"] = "write"; break;
            case "no-native":
                candidate["needs"]!.AsArray().Remove(candidate["needs"]!.AsArray()
                    .Single(n => n!.GetValue<string>() == "native"));
                break;
            case "no-preparation":
                jobs["native"]!["needs"]!.AsArray().Remove(jobs["native"]!["needs"]!.AsArray()
                    .Single(n => n!.GetValue<string>() == "prerequisites"));
                break;
            case "unprotected": candidate["environment"] = "release-evidence"; break;
            case "self-index":
                Step(candidate, "collect")["env"]!["SECRETKIT_REVIEWED_EVIDENCE_INDEX"] = "${{ steps.collect.outputs.index }}";
                break;
            case "old-artifact":
                jobs["native"]!["steps"]!.AsArray().Single(s => s?["with"]?["path"]?.GetValue<string>() == "inputs")!
                    ["with"]!["name"] = "latest";
                break;
            case "short-retention": Step(candidate, "candidate_upload")["with"]!["retention-days"] = 14; break;
            case "ignored-failure": Step(jobs["native"]!, "harness")["continue-on-error"] = true; break;
            case "missing-windows": jobs["compatibility"]!["strategy"]!["matrix"]!["include"]!.AsArray().RemoveAt(1); break;
            case "no-live-kind": jobs["native"]!["strategy"]!["matrix"]!["kind"]!.AsArray().RemoveAt(1); break;
            case "native-exclusion":
                jobs["native"]!["strategy"]!["matrix"]!["exclude"] =
                    new JsonArray(new JsonObject { ["platform"] = "windows-x64-net10.0" });
                break;
            case "report-name":
                jobs["compatibility"]!["steps"]!.AsArray().Last()!["with"]!["name"] = "offline";
                break;
            case "unchecked-upload": Step(candidate, "content")["run"] = "true"; break;
            case "routine-secret":
                jobs["offline"]!["env"]!["NUGET_API_KEY"] = "${{ secrets.NUGET_API_KEY }}";
                break;
        }
        if (fault == "routine-secret")
        {
            string[] hosts = jobs["offline"]!["env"]!["SECRETKIT_TEST_HOSTS"]!.GetValue<string>().Split(' ');
            await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), hosts))
                .Throws<ReleaseException>();
        }
        else
            await Assert.That(() => WorkflowPolicy.ValidateProducer(JsonSerializer.SerializeToUtf8Bytes(root)))
                .Throws<ReleaseException>();
    }

    private static JsonNode Step(JsonNode job, string id) =>
        job["steps"]!.AsArray().Single(s => s?["id"]?.GetValue<string>() == id)!;
}
