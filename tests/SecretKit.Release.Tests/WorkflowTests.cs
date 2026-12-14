using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class WorkflowTests
{
    internal static JsonObject ReadWorkflow(byte[] bytes) =>
        JsonNode.Parse(WorkflowDocument.Parse(bytes).GetRawText())!.AsObject();

    [Test]
    [Arguments("missing-macos")]
    [Arguments("secret")]
    [Arguments("environment")]
    [Arguments("skip")]
    [Arguments("replay")]
    [Arguments("zero-discovery")]
    [Arguments("ambient-sdk")]
    public async Task OperatorSourceLaneRejectsMissingCoverageOrAdditionalAuthority(string fault)
    {
        JsonNode root = ReadWorkflow(File.ReadAllBytes(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!;
        JsonNode job = root["jobs"]!["operator"]!;
        switch (fault)
        {
            case "missing-macos": job["strategy"]!["matrix"]!["include"]!.AsArray().RemoveAt(2); break;
            case "secret": job["env"] = new JsonObject { ["TOKEN"] = "${{ secrets.TOKEN }}" }; break;
            case "environment": job["environment"] = "production"; break;
            case "skip": job["if"] = "${{ false }}"; break;
            case "ambient-sdk":
                job["steps"]!.AsArray().Single(s => s!["id"]?.GetValue<string>() == "sdk")!.AsObject().Remove("env");
                break;
            case "replay":
                job["steps"]!.AsArray().Single(s => s!["id"]?.GetValue<string>() == "sample")!["run"] += "\ntrue";
                break;
            case "zero-discovery":
                JsonNode step = job["steps"]!.AsArray().Single(s => s!["id"]?.GetValue<string>() == "tests")!;
                step["run"] = step["run"]!.GetValue<string>().Replace(oldValue: "--minimum-expected-tests 1", newValue: "--minimum-expected-tests 0", StringComparison.Ordinal);
                break;
        }

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(
            JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts())).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("offline", "dependency_audit", false)]
    [Arguments("offline", "dependency_audit", true)]
    [Arguments("offline", "dependency_audit_installed", false)]
    [Arguments("offline", "dependency_audit_installed", true)]
    [Arguments("install", "dependency_audit_installed", false)]
    [Arguments("install", "dependency_audit_installed", true)]
    [Arguments("demos", "dependency_audit_installed", false)]
    [Arguments("demos", "dependency_audit_installed", true)]
    public async Task ConnectedAuditCannotBeRemovedOrDemoted(string job, string id, bool demote)
    {
        JsonObject root = ReadWorkflow(File.ReadAllBytes(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!.AsObject();
        JsonArray steps = root["jobs"]![job]!["steps"]!.AsArray();
        JsonNode selected = steps.Single(step => step!["id"]?.GetValue<string>() == id)!;
        if (demote) selected["run"] += "\ntrue # ignore unavailable advisory data";
        else steps.Remove(selected);

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts()))
            .Throws<ReleaseException>();
    }

    private static string RepositoryRoot()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "SecretKit.slnx")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("Repository root unavailable.");
    }

    private static string[] OfflineHosts()
    {
        string root = RepositoryRoot();
        return XDocument.Load(Path.Combine(root, "SecretKit.slnx")).Descendants("Project")
            .Select(p => p.Attribute("Path")!.Value)
            .Where(p => p.StartsWith("tests/", StringComparison.Ordinal) &&
                !p.StartsWith("tests/fixtures/", StringComparison.Ordinal) &&
                !p.StartsWith("tests/Benchmarks/", StringComparison.Ordinal) &&
                p != "tests/SecretKit.Demo.Tests/SecretKit.Demo.Tests.csproj" &&
                p != "tests/SecretKit.Package.Tests/SecretKit.Package.Tests.csproj")
            .Select(Path.GetFileNameWithoutExtension).Select(p => p!).ToArray();
    }

    [Test]
    public async Task RoutineWorkflowIncludesEveryOfflineHostWithoutReleaseAuthority()
    {
        byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml"));
        WorkflowPolicy.ValidateRoutine(bytes, OfflineHosts());
    }

    [Test]
    [Arguments("missing", "workflow-step-order")]
    [Arguments("after-build", "workflow-step-order")]
    [Arguments("wrong-command", "workflow-executable-contract")]
    [Arguments("skip", "workflow-step-condition")]
    public async Task RoutineWorkflowRequiresThePinnedGeneratorCheckBeforeBuild(string fault, string reason)
    {
        JsonObject root = ReadWorkflow(await File.ReadAllBytesAsync(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")));
        JsonArray steps = root["jobs"]!["offline"]!["steps"]!.AsArray();
        JsonNode Step(string id) => steps.Single(step => step?["id"]?.GetValue<string>() == id)!;
        JsonNode generator = Step("verify_generated");
        switch (fault)
        {
            case "missing": steps.Remove(generator); break;
            case "after-build":
                steps.Remove(generator);
                steps.Insert(steps.IndexOf(Step("build")) + 1, generator);
                break;
            case "wrong-command": generator["run"] = "bash eng/verify-generated.sh || exit 0"; break;
            case "skip": generator["if"] = "${{ false }}"; break;
            default: throw new ArgumentOutOfRangeException(nameof(fault));
        }

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts()))
            .Throws<ReleaseException>().WithMessage(reason);
    }

    [Test]
    [Arguments("indentation")]
    [Arguments("continuation")]
    [Arguments("comment")]
    public void BenignJsonAndCommandWhitespaceRetainsWorkflowAdmission(string change)
    {
        JsonObject root = ReadWorkflow(File.ReadAllBytes(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!.AsObject();
        foreach (JsonNode? job in root["jobs"]!.AsObject().Select(pair => pair.Value))
            foreach (JsonNode? step in job!["steps"]!.AsArray())
                if (step!["run"] is JsonValue command)
                    step["run"] = change switch
                    {
                        "continuation" => command.GetValue<string>().Replace(oldValue: "verification ",
                            newValue: "verification \\\n  ", StringComparison.Ordinal),
                        "comment" => "# Reviewed workflow annotation\n" + command.GetValue<string>(),
                        _ => "\n  " + command.GetValue<string>().Replace(oldValue: "\n", newValue: "\n  ", StringComparison.Ordinal) + "\n\n"
                    };

        WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root,
            new JsonSerializerOptions { WriteIndented = false }), OfflineHosts());
    }

    [Test]
    [Arguments("format", "", "append")]
    [Arguments("offline", "restore", "append")]
    [Arguments("offline", "restore", "remove-preflight")]
    [Arguments("operator", "restore", "late-preflight")]
    [Arguments("offline", "offline_conformance_guards", "append")]
    [Arguments("offline", "installed_aot", "ignore")]
    [Arguments("offline", "tests", "append")]
    [Arguments("offline", "tests", "comment")]
    [Arguments("offline", "local_install", "ignore")]
    [Arguments("offline", "metadata", "ignore")]
    [Arguments("install", "test", "append")]
    [Arguments("demos", "test", "append")]
    public async Task ExecutableStepsCannotHideExtraCommandsOrIgnoredFailure(string job, string id, string fault)
    {
        JsonNode root = ReadWorkflow(File.ReadAllBytes(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!;
        JsonNode step = root["jobs"]![job]!["steps"]!.AsArray().First(item =>
            item!["run"] is not null && (id.Length == 0 || item["id"]?.GetValue<string>() == id))!;
        string command = step["run"]!.GetValue<string>();
        step["run"] = fault switch
        {
            "comment" => "# " + command,
            "remove-preflight" => command.Replace(oldValue: "bash eng/check-projects.sh\n", newValue: "", StringComparison.Ordinal),
            "late-preflight" => string.Join("\n", command.Split('\n').Reverse()),
            "ignore" => command + " || exit 0",
            _ => command + "\nprintf extra-executable-command"
        };

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts()))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("extra-step")]
    [Arguments("shell-override")]
    [Arguments("working-directory")]
    [Arguments("startup-script")]
    [Arguments("excluded-windows")]
    [Arguments("cross-run")]
    public async Task StructuralOverridesCannotBypassRequiredVerification(string fault)
    {
        JsonNode root = ReadWorkflow(File.ReadAllBytes(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!;
        JsonNode install = root["jobs"]!["install"]!;
        JsonNode test = install["steps"]!.AsArray().Single(item => item!["id"]?.GetValue<string>() == "test")!;
        switch (fault)
        {
            case "extra-step": install["steps"]!.AsArray().Add(new JsonObject { ["run"] = "echo extra" }); break;
            case "shell-override": test["shell"] = "bash --noprofile --norc -c 'exit 0' {0}"; break;
            case "working-directory": test["working-directory"] = "unreviewed"; break;
            case "startup-script": test["env"] = new JsonObject { ["BASH_ENV"] = "unreviewed.sh" }; break;
            case "excluded-windows":
                install["strategy"]!["matrix"]!["exclude"] = new JsonArray(
                    new JsonObject { ["platform"] = "windows-x64-net10.0" });
                break;
            case "cross-run":
                install["steps"]!.AsArray().Single(item =>
                    item!["uses"]?.GetValue<string>().StartsWith("actions/download-artifact@", StringComparison.Ordinal) == true)!
                    ["with"]!["run-id"] = "7";
                break;
        }

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts()))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("omitted-architecture-host")]
    [Arguments("omitted-coverage")]
    [Arguments("zero-discovery")]
    [Arguments("unsafe-authority")]
    [Arguments("tag-push")]
    [Arguments("wrong-order")]
    [Arguments("release-purpose")]
    [Arguments("ignored-failure")]
    [Arguments("missing-platform")]
    [Arguments("repacked-install")]
    [Arguments("wrong-artifact")]
    public async Task RoutineWorkflowRejectsMissingCoverageAndPromotion(string fault)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(
            Path.Combine(RepositoryRoot(), ".github", "workflows", "verify.yml")))!;
        JsonNode offline = root["jobs"]!["offline"]!;
        JsonArray steps = offline["steps"]!.AsArray();
        JsonNode Step(string id) => steps.Single(s => s?["id"]?.GetValue<string>() == id)!;
        switch (fault)
        {
            case "omitted-coverage":
                Step("tests")["run"] = Step("tests")["run"]!.GetValue<string>()
                    .Replace(oldValue: " --coverage", newValue: "", StringComparison.Ordinal);
                break;
            case "omitted-architecture-host":
                offline["env"]!["SECRETKIT_TEST_HOSTS"] = offline["env"]!["SECRETKIT_TEST_HOSTS"]!.GetValue<string>()
                    .Replace(oldValue: " SecretKit.Architecture.Tests", newValue: "", StringComparison.Ordinal);
                break;
            case "zero-discovery":
                Step("tests")["run"] = Step("tests")["run"]!.GetValue<string>()
                    .Replace(oldValue: "verification ordinary", newValue: "verification", StringComparison.Ordinal);
                break;
            case "unsafe-authority": root["permissions"]!["id-token"] = "write"; break;
            case "tag-push": root["on"]!["push"]!["tags"] = new JsonArray("v*"); break;
            case "wrong-order":
                JsonNode pack = Step("pack");
                steps.Remove(pack);
                steps.Add(pack);
                break;
            case "release-purpose": Step("metadata")["env"]!["PURPOSE"] = "release-ready"; break;
            case "ignored-failure": Step("tests")["continue-on-error"] = true; break;
            case "missing-platform":
                root["jobs"]!["install"]!["strategy"]!["matrix"]!["include"]!.AsArray().RemoveAt(1);
                break;
            case "repacked-install":
                root["jobs"]!["install"]!["steps"]!.AsArray()
                    .Single(s => s?["id"]?.GetValue<string>() == "test")!["run"] = "dotnet pack\n--minimum-expected-tests 27";
                break;
            case "wrong-artifact":
                root["jobs"]!["install"]!["steps"]!.AsArray()
                    .Single(s => s?["uses"]?.GetValue<string>().StartsWith("actions/download-artifact@", StringComparison.Ordinal) == true)!
                    ["with"]!["name"] = "unbound-originals";
                break;
        }

        await Assert.That(() => WorkflowPolicy.ValidateRoutine(JsonSerializer.SerializeToUtf8Bytes(root), OfflineHosts()))
            .Throws<ReleaseException>();
    }

    [Test]
    public async Task ActualWorkflowIsOfflineParseableAndSatisfiesAuthorityPolicy()
    {
        byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml"));
        WorkflowPolicy.Validate(bytes);
        await Assert.That(WorkflowDocument.Parse(bytes).GetProperty("jobs").EnumerateObject().Count()).IsEqualTo(3);
    }

    [Test]
    [Arguments("missing", "workflow-transaction-order")]
    [Arguments("after-authorization", "workflow-transaction-order")]
    [Arguments("observe", "workflow-transaction-order")]
    [Arguments("skip", "workflow-attestation-step")]
    [Arguments("ignore-failure", "workflow-ignored-failure")]
    [Arguments("wrong-token", "workflow-attestation-token")]
    [Arguments("write-token", "workflow-permissions")]
    [Arguments("read-at-root", "workflow-permissions")]
    [Arguments("read-in-observe", "workflow-observation-authority")]
    [Arguments("root-working-directory", "workflow-default-override")]
    public async Task PublicationProvenanceCannotBeSkippedMovedOrGrantedMutationAuthority(string fault,
        string reason)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode jobs = root["jobs"]!;
        JsonNode publish = jobs["publish_one"]!;
        JsonArray steps = publish["steps"]!.AsArray();
        JsonNode Step(string id) => steps.Single(s => s?["id"]?.GetValue<string>() == id)!;
        JsonNode attestation = Step("verify_provenance");
        switch (fault)
        {
            case "missing": steps.Remove(attestation); break;
            case "after-authorization":
                steps.Remove(attestation);
                steps.Insert(steps.IndexOf(Step("action_authorization")) + 1, attestation);
                break;
            case "observe": jobs["observe"]!["steps"]!.AsArray().Add(attestation.DeepClone()); break;
            case "skip": attestation["if"] = "${{ false }}"; break;
            case "ignore-failure": attestation["continue-on-error"] = true; break;
            case "wrong-token": attestation["env"]!["GH_TOKEN"] = "${{ secrets.OTHER_TOKEN }}"; break;
            case "write-token": publish["permissions"]!["attestations"] = "write"; break;
            case "read-at-root": root["permissions"]!["attestations"] = "read"; break;
            case "read-in-observe": jobs["observe"]!["permissions"] = new JsonObject { ["attestations"] = "read" }; break;
            case "root-working-directory":
                root["defaults"] = new JsonObject { ["run"] = new JsonObject { ["working-directory"] = "bundle" } };
                break;
        }

        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>().WithMessage(reason);
    }

    [Test]
    [Arguments(".packages[].file", ".packages[0].file")]
    [Arguments("--repo islamu-ngo/SecretKit", "--repo fork/SecretKit")]
    [Arguments(".github/workflows/verify.yml", ".github/workflows/publish.yml")]
    [Arguments("--source-digest \"$SECRETKIT_APPROVED_SOURCE_COMMIT\"", "--source-digest \"$GITHUB_SHA\"")]
    [Arguments("refs/heads/main", "refs/heads/other")]
    [Arguments("https://slsa.dev/provenance/v1", "https://example.invalid/other")]
    [Arguments("-- \"bundle/$file\"", "-- \"bundle/$file\" || true")]
    public async Task PublicationRejectsAlteredExactByteProvenanceProgram(string expected, string replacement)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode attestation = root["jobs"]!["publish_one"]!["steps"]!.AsArray()
            .Single(s => s?["id"]?.GetValue<string>() == "verify_provenance")!;
        string script = attestation["run"]!.GetValue<string>();
        attestation["run"] = script.Replace(oldValue: expected, newValue: replacement, StringComparison.Ordinal);

        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>().WithMessage("workflow-required-hash-program");
    }

    [Test]
    [Arguments("observe", "artifact_metadata", "SOURCE_COMMIT")]
    [Arguments("publish_one", "artifact_metadata", "SOURCE_COMMIT")]
    [Arguments("observe", "artifact_metadata", "EVIDENCE_INDEX")]
    [Arguments("publish_one", "artifact_metadata", "ARTIFACT")]
    [Arguments("observe", "producer_job", "SOURCE_RUN")]
    [Arguments("publish_one", "producer_job", "SOURCE_COMMIT")]
    public async Task IndependentCollectorCannotSelectUnapprovedSources(string job, string step, string binding)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode collector = root["jobs"]![job]!["steps"]!.AsArray()
            .Single(s => s?["id"]?.GetValue<string>() == step)!;
        collector["env"]![binding] = "unverified";
        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>().WithMessage("workflow-independent-source");
    }

    [Test]
    [Arguments("observe", "infisical-free-preview")]
    [Arguments("publish_one", "infisical-free-preview")]
    [Arguments("observe", "azure-key-vault")]
    [Arguments("publish_one", "azure-key-vault")]
    public async Task IndependentInventoryCannotBeReplacedInEitherProtectedJob(string job, string inventory)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode collector = root["jobs"]![job]!["steps"]!.AsArray()
            .Single(s => s?["id"]?.GetValue<string>() == "artifact_metadata")!;
        collector["run"] = collector["run"]!.GetValue<string>()
            .Replace(oldValue: inventory, newValue: "supplied", StringComparison.Ordinal);
        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>().WithMessage("workflow-required-hash-program");
    }

    [Test]
    [Arguments("program")]
    [Arguments("runner-hash")]
    [Arguments("runner-source")]
    public async Task OnlyTheVerifiedRunnerCanReachProtectedJobs(string fault)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode verify = root["jobs"]!["verify"]!;
        switch (fault)
        {
            case "program": verify["steps"]![3]!["run"] = "true"; break;
            case "runner-hash": verify["outputs"]!["runner_sha256"] = "unverified"; break;
            case "runner-source": verify["steps"]![4]!["run"] += "\nprintf substituted"; break;
        }
        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("original_admission", 0)]
    [Arguments("runner_integrity", 0)]
    [Arguments("artifact_metadata", 0)]
    [Arguments("artifact_metadata", 1)]
    [Arguments("journal_metadata", 0)]
    [Arguments("action_authorization", 0)]
    [Arguments("checkpoint_metadata", 0)]
    public async Task ProtectedPublishRejectsAnIgnoredHashFailure(string stepId, int checkIndex)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode step = root["jobs"]!["publish_one"]!["steps"]!.AsArray()
            .Single(s => s?["id"]?.GetValue<string>() == stepId)!;
        string[] lines = step["run"]!.GetValue<string>().Split('\n');
        int lineIndex = Enumerable.Range(start: 0, count: lines.Length)
            .Where(i => lines[i].TrimEnd().EndsWith("sha256sum --check --status", StringComparison.Ordinal))
            .ElementAt(checkIndex);
        lines[lineIndex] = lines[lineIndex].TrimEnd() + " || true";
        step["run"] = string.Join('\n', lines);

        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("pull-request")]
    [Arguments("global-token")]
    [Arguments("publish-contents-write")]
    [Arguments("environment")]
    [Arguments("floating-action")]
    [Arguments("rebuild")]
    [Arguments("checkpoint")]
    [Arguments("checkout-credentials")]
    [Arguments("ignore-failure")]
    [Arguments("artifact-source")]
    [Arguments("execute-flag")]
    [Arguments("step-overrides-protected-value")]
    [Arguments("shell-startup-override")]
    [Arguments("job-working-directory")]
    [Arguments("login-endpoint")]
    [Arguments("observation-token")]
    [Arguments("observation-login")]
    [Arguments("observation-dispatch")]
    [Arguments("missing-original-hash")]
    [Arguments("missing-action-hash")]
    [Arguments("wrong-package")]
    [Arguments("recovered-dispatch")]
    [Arguments("initializing-publish")]
    [Arguments("missing-producer-job")]
    [Arguments("missing-checkpoint-proof")]
    [Arguments("login-before-proof")]
    [Arguments("mutable-head")]
    [Arguments("missing-mode")]
    [Arguments("extra-dispatch")]
    [Arguments("action-on-observation")]
    [Arguments("skipped-verification")]
    [Arguments("key-before-validation")]
    [Arguments("missing-result")]
    [Arguments("wrong-checkpoint-name")]
    public async Task UnsafeWorkflowMachineValuesAreRejected(string fault)
    {
        JsonNode root = ReadWorkflow(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "publish.yml")));
        JsonNode publish = root["jobs"]!["publish_one"]!;
        JsonNode observe = root["jobs"]!["observe"]!;
        JsonArray steps = publish["steps"]!.AsArray();
        JsonNode Step(string id) => steps.Single(s => s?["id"]?.GetValue<string>() == id)!;
        switch (fault)
        {
            case "pull-request": root["on"]!["pull_request"] = new JsonObject(); break;
            case "global-token": root["permissions"]!["id-token"] = "write"; break;
            case "publish-contents-write": publish["permissions"]!["contents"] = "write"; break;
            case "environment": publish["environment"] = "unprotected"; break;
            case "floating-action": root["jobs"]!["verify"]!["steps"]![0]!["uses"] = "actions/checkout@v4"; break;
            case "checkout-credentials": root["jobs"]!["verify"]!["steps"]![0]!["with"]!["persist-credentials"] = true; break;
            case "rebuild": steps.Add(new JsonObject { ["run"] = "dotnet pack" }); break;
            case "checkpoint": Step("before")["if"] = "${{ false }}"; break;
            case "ignore-failure": steps[0]!["continue-on-error"] = true; break;
            case "artifact-source": Step("artifact_download")["with"]!["repository"] = "fork/SecretKit"; break;
            case "execute-flag": publish["env"]!["SECRETKIT_EXECUTE"] = "true"; break;
            case "step-overrides-protected-value":
                Step("verify_artifacts")["env"] = new JsonObject
                {
                    ["SECRETKIT_APPROVED_MANIFEST_SHA256"] = "${{ inputs.manifest_sha256 }}"
                };
                break;
            case "shell-startup-override":
                Step("runner_integrity")["env"]!["BASH_ENV"] = "/dev/null";
                break;
            case "job-working-directory":
                publish["defaults"]!["run"]!["working-directory"] = "bundle";
                break;
            case "login-endpoint": Step("login")["with"]!["token-service-url"] = "https://example.invalid"; break;
            case "observation-token": observe["permissions"] = new JsonObject { ["id-token"] = "write" }; break;
            case "observation-login": observe["steps"]!.AsArray().Add(Step("login").DeepClone()); break;
            case "observation-dispatch": observe["steps"]!.AsArray().Add(Step("dispatch").DeepClone()); break;
            case "missing-original-hash": publish["env"]!.AsObject().Remove("SECRETKIT_APPROVED_ORIGINAL_ADMISSION_SHA256"); break;
            case "missing-action-hash": publish["env"]!.AsObject().Remove("SECRETKIT_APPROVED_ACTION_AUTHORIZATION_SHA256"); break;
            case "wrong-package": Step("prepare")["env"]!["PACKAGE_ID"] = "SecretKit.Core"; break;
            case "recovered-dispatch": Step("dispatch")["if"] = "${{ inputs.journal_artifact_id != '' }}"; break;
            case "initializing-publish": steps.Add(new JsonObject { ["id"] = "initialize", ["run"] = "dotnet runner/SecretKit.Release.dll initialize bundle journal" }); break;
            case "missing-producer-job": Step("producer_job")["run"] = "true"; break;
            case "missing-checkpoint-proof": Step("dispatch")["env"]!.AsObject().Remove("SECRETKIT_CHECKPOINT_METADATA_FILE"); break;
            case "login-before-proof":
                JsonNode login = Step("login");
                steps.Remove(login);
                steps.Insert(0, login);
                break;
            case "mutable-head": Step("prepare")["run"] += "\necho SECRETKIT_APPROVED_JOURNAL_HEAD=new >> \"$GITHUB_ENV\""; break;
            case "missing-mode": root["on"]!["workflow_dispatch"]!["inputs"]!.AsObject().Remove("mode"); break;
            case "extra-dispatch": steps.Add(Step("dispatch").DeepClone()); break;
            case "action-on-observation": observe["env"]!["SECRETKIT_ACTION_AUTHORIZATION_FILE"] = "action.json"; break;
            case "skipped-verification": Step("verify_artifacts")["if"] = "${{ false }}"; break;
            case "key-before-validation":
                Step("prepare")["env"]!["NUGET_API_KEY"] = "${{ steps.login.outputs.NUGET_API_KEY }}";
                break;
            case "missing-result": Step("after")["if"] = "${{ false }}"; break;
            case "wrong-checkpoint-name": Step("before")["with"]!["name"] = "recovered-checkpoint"; break;
        }

        await Assert.That(() => WorkflowPolicy.Validate(JsonSerializer.SerializeToUtf8Bytes(root)))
            .Throws<ReleaseException>();
    }

    [Test]
    public async Task SourceRunMustBeSuccessfulSameRepositoryMainPush()
    {
        using var bundle = new TestBundle();
        bundle.Write("artifact-metadata.json", new
        {
            id = 34,
            expired = false,
            digest = "sha256:" + bundle.Approval.ArtifactDigest,
            workflow_run = new { id = 12, head_sha = TestBundle.Commit }
        });
        var run = new
        {
            id = 12,
            head_sha = TestBundle.Commit,
            head_branch = "main",
            @event = "push",
            status = "completed",
            conclusion = "success",
            path = ".github/workflows/verify.yml",
            repository = new { full_name = Manifest.RepositoryName },
            head_repository = new { full_name = Manifest.RepositoryName }
        };
        bundle.Write("run-metadata.json", run);
        Program.VerifyArtifactMetadata(bundle.Root, bundle.Approval);
        bundle.Write("run-metadata.json", run with { @event = "pull_request" });
        await Assert.That(() => Program.VerifyArtifactMetadata(bundle.Root, bundle.Approval)).Throws<ReleaseException>();
        bundle.Write("run-metadata.json", run with { head_repository = new { full_name = "fork/SecretKit" } });
        await Assert.That(() => Program.VerifyArtifactMetadata(bundle.Root, bundle.Approval)).Throws<ReleaseException>();
    }
}
