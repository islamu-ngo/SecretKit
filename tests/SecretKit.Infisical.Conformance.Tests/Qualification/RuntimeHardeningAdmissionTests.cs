using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class RuntimeHardeningAdmissionTests
{
    internal static RuntimeHardeningSelection Selection => new()
    {
        SchemaVersion = 1,
        Profile = "runtime-hardening",
        PackageProfile = "infisical-runtime",
        Authority = "selected-runtime-read-login-renew",
        Binding = new()
        {
            Archives = LocalProfileAdmissionTests.Binding,
            SourceRevision = new string('a', 40),
            Sdk = "10.0.404",
            Runtime = "10.0.10",
            Platform = "linux-x64"
        },
        Provider = new(Deployment: "owned-deployment", Version: "1.2.3", Edition: "oss"),
        Policy = new()
        {
            Lifetime = "finite",
            TtlSeconds = 60,
            MaximumTtlSeconds = 120,
            PeriodSeconds = null,
            UseLimit = 0,
            RenewBeforeSeconds = 10,
            RequestTimeoutSeconds = 5,
            Evidence = "provider-observed",
            EvidenceSha256 = RuntimeHardeningProfile.PolicyHash(new(TtlSeconds: 60, MaximumTtlSeconds: 120, UseLimit: 0, PeriodSeconds: 0))
        },
        Network = new()
        {
            Origin = "https://provider.invalid/",
            Mode = "SafeDefault",
            Tls = "hostname-validity-chain",
            Proxy = "none",
            ProxyEvidenceSha256 = null,
            PrivateRootsSha256 = null,
            HostPipelineSha256 = null
        }
    };

    private static byte[] Bytes(RuntimeHardeningSelection selection) =>
        JsonSerializer.SerializeToUtf8Bytes(selection, NativeWorkflow.JsonOptions);

    [Test]
    [Arguments("", false)]
    [Arguments("SCENARIO", false)]
    [Arguments("REPORT", true)]
    [Arguments("SCENARIO,REPORT", true)]
    public async Task ChildProtocolSignalsWhetherATerminalReportWasObserved(string kinds, bool terminal)
    {
        const string runId = "11111111111111111111111111111111";
        using var output = ChildProtocol(runId, kinds);

        bool observed = await RuntimeHardeningProfileTests.DrainProtocolAsync(output, runId, CancellationToken.None);

        await Assert.That(observed).IsEqualTo(terminal);
    }

    [Test]
    [Arguments("REPORT,REPORT")]
    [Arguments("REPORT,SCENARIO")]
    public async Task ChildProtocolRejectsRecordsAfterTheTerminalReport(string kinds)
    {
        const string runId = "11111111111111111111111111111111";
        using var output = ChildProtocol(runId, kinds);

        await Assert.That(() => RuntimeHardeningProfileTests.DrainProtocolAsync(output, runId, CancellationToken.None))
            .Throws<InvalidOperationException>();
    }

    private static StringReader ChildProtocol(string runId, string kinds) => new(string.Concat(
        kinds.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(record => JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            profile = "runtime-hardening",
            runId,
            record
        }, NativeWorkflow.JsonOptions) + "\n")));

    [Test]
    [Arguments(0, "SCENARIO", true)]
    [Arguments(0, "SCENARIO,REPORT", false)]
    [Arguments(1, "REPORT", false)]
    [Arguments(1, "", false)]
    public async Task ChildExitAndTerminalReportJointlyDetermineLaunchOutcome(int exit, string kinds, bool rejected)
    {
        const string runId = "11111111111111111111111111111111";
        using var stdout = ChildProtocol(runId, kinds);
        var start = new ProcessStartInfo("/bin/sh");
        foreach (string argument in new[] { "-c", "printf '%s' \"$1\"; exit \"$2\"", "fixture",
            stdout.ReadToEnd(), exit.ToString(CultureInfo.InvariantCulture) })
            start.ArgumentList.Add(argument);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task<int> launch = RuntimeHardeningProfileTests.LaunchAsync(start, [], runId, deadline.Token);

        if (rejected)
            await Assert.That(() => launch).Throws<InvalidOperationException>().WithMessage("local-native-contract");
        else
            await Assert.That(await launch).IsEqualTo(exit);
    }

    [Test]
    [Arguments(0, "SCENARIO", true, true, "local-native-contract")]
    [Arguments(1, "REPORT", true, true, "local-native-contract")]
    [Arguments(0, "REPORT", false, true, "controlled-source-binding-changed")]
    [Arguments(0, "REPORT", true, false, "local-native-contract")]
    [Arguments(0, "REPORT", true, true, null)]
    public async Task ParentPreservesChildEvidenceAndRequiresSuccessfulAdmission(
        int exit, string kinds, bool bindingMatches, bool everyCasePassed, string? failure)
    {
        var directory = Directory.CreateTempSubdirectory("runtime-hardening-finalize-");
        try
        {
            RuntimeHardeningSelection selection = Selection;
            RuntimeHardeningReport observed = Observed();
            if (!everyCasePassed)
                observed.Cases[0] = observed.Cases[0] with { Status = "unavailable", Reason = "not-observed" };
            string parent = Path.Combine(directory.FullName, "parent.json");
            string child = Path.Combine(directory.FullName, "child.json");
            string fixture = Path.Combine(directory.FullName, "fixture.json");
            await RuntimeHardeningProfileTests.PersistAsync(parent,
                RuntimeHardeningProfile.EmptyReport(selection, observed.RunId), create: true);
            await RuntimeHardeningProfileTests.PersistAsync(fixture, observed, create: true);
            using var stdout = ChildProtocol(observed.RunId, kinds);
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "mv -- \"$1\" \"$2\" || exit 3; printf '%s' \"$3\"; exit \"$4\"",
                "fixture", fixture, child, stdout.ReadToEnd(), exit.ToString(CultureInfo.InvariantCulture) })
                start.ArgumentList.Add(argument);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            Task attempt = RuntimeHardeningProfileTests.CompleteAttemptAsync(reportPath: parent, childReport: child, selection,
                RuntimeHardeningProfile.EmptyReport(selection, observed.RunId),
                () => RuntimeHardeningProfileTests.LaunchAsync(start, [], observed.RunId, deadline.Token), () =>
                {
                    if (!bindingMatches) throw new InvalidOperationException("controlled-source-binding-changed");
                });
            if (failure is null)
                await attempt;
            else
                await Assert.That(() => attempt).Throws<InvalidOperationException>().WithMessage(failure);

            RuntimeHardeningReport reopened = RuntimeHardeningProfile.ReadProduced(
                await File.ReadAllBytesAsync(parent), selection, observed.RunId);
            await Assert.That(reopened.ExecutionCompleted).IsEqualTo(failure is null);
            await Assert.That(reopened.LossEvidence).IsEqualTo("possibly-dispatched");
            await Assert.That(reopened.RecoveryReadObserved).IsTrue();
            await Assert.That(reopened.Cases.SequenceEqual(observed.Cases)).IsTrue();
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    public async Task BrokenChildInputClosesTheChildBeforeTheRunDeadline()
    {
        const string runId = "11111111111111111111111111111111";
        var directory = Directory.CreateTempSubdirectory("runtime-hardening-input-");
        try
        {
            string pidPath = Path.Combine(directory.FullName, "child.pid");
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "mkfifo held && exec 3<>held && printf '%s\\n' \"$$\" > \"$1\" && " +
                "exec 1>&-; dd bs=4096 count=1 of=/dev/null 2>/dev/null; exec 0<&-; IFS= read -r hold <&3",
                "fixture", pidPath })
                start.ArgumentList.Add(argument);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            await Assert.That(() => RuntimeHardeningProfileTests.LaunchAsync(start, new byte[131072], runId, deadline.Token))
                .Throws<IOException>();

            await Assert.That(deadline.IsCancellationRequested).IsFalse();
            await AssertChildStoppedAsync(pidPath);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    public async Task RejectedChildProtocolClosesTheChildBeforeTheRunDeadline()
    {
        const string runId = "11111111111111111111111111111111";
        var directory = Directory.CreateTempSubdirectory("runtime-hardening-child-");
        try
        {
            using var stdout = ChildProtocol(runId, kinds: "REPORT,REPORT");
            string pidPath = Path.Combine(directory.FullName, "child.pid");
            var start = new ProcessStartInfo("/bin/sh") { WorkingDirectory = directory.FullName };
            foreach (string argument in new[] { "-c",
                "mkfifo held && exec 3<>held && printf '%s\\n' \"$$\" > \"$1\" && " +
                "printf '%s' \"$2\" && IFS= read -r hold <&3",
                "fixture", pidPath, stdout.ReadToEnd() })
                start.ArgumentList.Add(argument);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            await Assert.That(() => RuntimeHardeningProfileTests.LaunchAsync(start, [], runId, deadline.Token))
                .Throws<InvalidOperationException>().WithMessage("local-native-contract");

            await Assert.That(deadline.IsCancellationRequested).IsFalse();
            await AssertChildStoppedAsync(pidPath);
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task AssertChildStoppedAsync(string pidPath)
    {
        int pid = int.Parse(await File.ReadAllTextAsync(pidPath), CultureInfo.InvariantCulture);
        bool running;
        try
        {
            using var process = Process.GetProcessById(pid);
            running = !process.HasExited;
        }
        catch (ArgumentException) { running = false; }
        await Assert.That(running).IsFalse();
    }

    [Test]
    public async Task LeftoverStagingFileDoesNotPreventPublishingRuntimeCheckpoint()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("runtime-hardening-report-");
        try
        {
            string path = Path.Combine(directory.FullName, "report.json");
            RuntimeHardeningSelection selection = Selection;
            RuntimeHardeningReport initial = RuntimeHardeningProfile.EmptyReport(selection);
            await RuntimeHardeningProfileTests.PersistAsync(path, initial, create: true);
            string leftover = path + "." + initial.RunId + ".tmp";
            await File.WriteAllTextAsync(path: leftover, contents: "interrupted-staging-canary");
            RuntimeHardeningReport updated = initial with { LoginEvidence = "applied" };
            await RuntimeHardeningProfileTests.PersistAsync(path, updated, create: false);

            var observed = RuntimeHardeningProfile.ReadProduced(
                await File.ReadAllBytesAsync(path), selection, initial.RunId);
            await Assert.That(observed.LoginEvidence).IsEqualTo("applied");
            await Assert.That(await File.ReadAllTextAsync(leftover)).IsEqualTo("interrupted-staging-canary");
            await Assert.That(Directory.GetFiles(directory.FullName).Length).IsEqualTo(2);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Test]
    public async Task ExactFrozenBindingAdmitsWithoutCreatingNativeObservations()
    {
        RuntimeHardeningSelection selected = RuntimeHardeningProfile.Admit(Bytes(Selection), Selection.Binding);
        RuntimeHardeningReport report = RuntimeHardeningProfile.EmptyReport(selected);
        await Assert.That(report.Cases.Select(c => c.Id).SequenceEqual(
            new[] { "RH01", "RH02", "RH03", "RH04", "RH05", "RH06", "RH07", "RH08", "RH09" })).IsTrue();
        await Assert.That(report.Cases.All(c => c.Status == "unavailable")).IsTrue();
        await Assert.That(RuntimeHardeningProfile.Accepts(report, selected)).IsFalse();
    }

    [Test]
    [Arguments("sourceRevision")]
    [Arguments("sdk")]
    [Arguments("runtime")]
    [Arguments("platform")]
    [Arguments("archives")]
    public async Task MissingSourceArchiveOrExecutionBindingFails(string field)
    {
        JsonObject request = JsonNode.Parse(Bytes(Selection))!.AsObject();
        request["binding"]!.AsObject().Remove(field);
        await Assert.That(() => RuntimeHardeningProfile.Admit(
            JsonSerializer.SerializeToUtf8Bytes(request), Selection.Binding)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("profile", "infisical-runtime")]
    [Arguments("packageProfile", "runtime-hardening")]
    [Arguments("authority", "owned-local-native-execution")]
    [Arguments("binding.sourceRevision", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [Arguments("binding.sdk", "10.0.303")]
    [Arguments("binding.runtime", "10.0.11")]
    [Arguments("binding.platform", "win-x64")]
    [Arguments("provider.version", "")]
    [Arguments("provider.deployment", "")]
    [Arguments("provider.edition", "unknown")]
    [Arguments("network.origin", "http://provider.invalid/")]
    [Arguments("network.mode", "default")]
    [Arguments("network.tls", "accept-any")]
    [Arguments("network.proxy", "ambient")]
    [Arguments("network.privateRootsSha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [Arguments("network.hostPipelineSha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [Arguments("policy.lifetime", "unknown")]
    [Arguments("policy.evidence", "jwt-decoded")]
    [Arguments("policy.evidenceSha256", "")]
    public async Task ContradictorySelectionFailsClosed(string path, string value)
    {
        JsonObject request = JsonNode.Parse(Bytes(Selection))!.AsObject();
        string[] parts = path.Split('.');
        JsonObject owner = parts.Length == 1 ? request : request[parts[0]]!.AsObject();
        owner[parts[^1]] = value;
        await Assert.That(() => RuntimeHardeningProfile.Admit(
            JsonSerializer.SerializeToUtf8Bytes(request), Selection.Binding)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("binding")]
    [Arguments("provider")]
    [Arguments("policy")]
    [Arguments("network")]
    public async Task AbsentPrerequisiteNeverBecomesAnOptionalGate(string field)
    {
        JsonObject request = JsonNode.Parse(Bytes(Selection))!.AsObject();
        request.Remove(field);
        await Assert.That(() => RuntimeHardeningProfile.Admit(
            JsonSerializer.SerializeToUtf8Bytes(request), Selection.Binding)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("ttlSeconds", 0)]
    [Arguments("maximumTtlSeconds", 30)]
    [Arguments("periodSeconds", 60)]
    [Arguments("useLimit", 1)]
    [Arguments("renewBeforeSeconds", 60)]
    [Arguments("requestTimeoutSeconds", 0)]
    public async Task ContradictoryFinitePolicyRejectsBeforeDispatch(string field, int value)
    {
        JsonObject request = JsonNode.Parse(Bytes(Selection))!.AsObject();
        request["policy"]![field] = value;
        await Assert.That(() => RuntimeHardeningProfile.Admit(
            JsonSerializer.SerializeToUtf8Bytes(request), Selection.Binding)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("SafeDefault", "none")]
    [Arguments("SafeWithPrivateTrust", "explicit")]
    [Arguments("HostControlled", "explicit")]
    public async Task ExplicitNetworkSelectionsRequireTheirOwnEvidence(string mode, string proxy)
    {
        var network = Selection.Network with
        {
            Mode = mode,
            Proxy = proxy,
            ProxyEvidenceSha256 = proxy == "explicit" ? new string('c', 64) : null,
            PrivateRootsSha256 = mode == "SafeWithPrivateTrust" ? new string('d', 64) : null,
            HostPipelineSha256 = mode == "HostControlled" ? new string('e', 64) : null
        };
        RuntimeHardeningSelection selected = Selection with { Network = network };
        _ = RuntimeHardeningProfile.Admit(Bytes(selected), selected.Binding);
        if (mode != "SafeDefault")
        {
            selected = selected with { Network = network with { ProxyEvidenceSha256 = null } };
            await Assert.That(() => RuntimeHardeningProfile.Admit(Bytes(selected), selected.Binding))
                .Throws<InvalidOperationException>();
        }
    }

    [Test]
    [Arguments("archive")]
    [Arguments("source")]
    [Arguments("record")]
    public async Task ChangedOriginalArchiveOrSourceRecordRejects(string defect)
    {
        LocalNativeBinding archives = Selection.Binding.Archives;
        archives = defect switch
        {
            "archive" => archives with
            {
                Packages = archives.Packages.Select((p, i) =>
                i == 0 ? p with { Sha256 = new string('e', 64) } : p).ToArray()
            },
            "source" => archives with { SourceSha256 = new string('e', 64) },
            _ => archives with { RecordSha256 = new string('e', 64) }
        };
        var selected = Selection with { Binding = Selection.Binding with { Archives = archives } };
        await Assert.That(() => RuntimeHardeningProfile.Admit(Bytes(selected), Selection.Binding))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("RH01")]
    [Arguments("RH02")]
    [Arguments("RH03")]
    [Arguments("RH04")]
    [Arguments("RH05")]
    [Arguments("RH06")]
    [Arguments("RH07")]
    [Arguments("RH08")]
    [Arguments("RH09")]
    public async Task EachMissingOrFailedNativeObservationPreventsAcceptance(string id)
    {
        RuntimeHardeningReport report = Observed();
        foreach (string status in new[] { "failed", "unavailable" })
        {
            var changed = report with
            {
                Cases = report.Cases.Select(c =>
                c.Id == id ? c with { Status = status } : c).ToArray()
            };
            await Assert.That(RuntimeHardeningProfile.Accepts(changed, Selection)).IsFalse();
        }
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { Cases = report.Cases.Where(c => c.Id != id).ToArray() }, Selection)).IsFalse();
    }

    [Test]
    public async Task DeclaredPolicyAndUnboundLoginNeverBecomeNativeProof()
    {
        var declared = Selection with { Policy = Selection.Policy with { Evidence = "declared" } };
        _ = RuntimeHardeningProfile.Admit(Bytes(declared), declared.Binding);
        RuntimeHardeningReport report = Observed();
        await Assert.That(RuntimeHardeningProfile.Accepts(report, Selection)).IsTrue();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { SelectionSha256 = RuntimeHardeningProfile.SelectionHash(declared) }, declared)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with { FreshLoginRun = null }, Selection)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { CausalTokenHandoffRun = new string('c', 32) }, Selection)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { PolicyObservationSha256 = new string('c', 64) }, Selection)).IsFalse();
    }

    [Test]
    public async Task DuplicateJsonAndExtraNativeCasesCannotMasqueradeAsComplete()
    {
        string json = JsonSerializer.Serialize(Selection, NativeWorkflow.JsonOptions);
        byte[] duplicate = System.Text.Encoding.UTF8.GetBytes("{\"schemaVersion\":1," + json[1..]);
        await Assert.That(() => RuntimeHardeningProfile.Admit(duplicate, Selection.Binding))
            .Throws<InvalidOperationException>();
        var report = Observed();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { Cases = [.. report.Cases, report.Cases[0]] }, Selection)).IsFalse();
    }

    [Test]
    public async Task PeriodicPolicyMustBindItsActualPeriod()
    {
        var selected = Selection with
        { Policy = Selection.Policy with { Lifetime = "periodic", MaximumTtlSeconds = 0, PeriodSeconds = 60 } };
        _ = RuntimeHardeningProfile.Admit(Bytes(selected), selected.Binding);
        selected = selected with { Policy = selected.Policy with { PeriodSeconds = 30 } };
        await Assert.That(() => RuntimeHardeningProfile.Admit(Bytes(selected), selected.Binding))
            .Throws<InvalidOperationException>();
    }

    internal static RuntimeHardeningInput Input(RuntimeHardeningSelection? selection = null)
    {
        selection ??= Selection;
        var input = new RuntimeHardeningInput
        {
            SchemaVersion = 1,
            Profile = "runtime-hardening",
            SelectionSha256 = RuntimeHardeningProfile.SelectionHash(selection),
            Authority = "selected-runtime-read-login-renew",
            ReadAuthority = "owned-read-fixtures",
            Bootstrap = new(IdentityId: "10000000-0000-0000-0000-000000000001", ClientId: "runtime-client", ClientSecret: "fresh-bootstrap-canary"),
            RecoveryBootstrap = new(IdentityId: "10000000-0000-0000-0000-000000000001", ClientId: "runtime-client", ClientSecret: "recovery-bootstrap-canary"),
            AllowedReads = [new(ProjectId: "20000000-0000-0000-0000-000000000001", Environment: "dev", Folder: "/owned", Key: "FIRST"),
            new(ProjectId: "20000000-0000-0000-0000-000000000001", Environment: "dev", Folder: "/owned", Key: "SECOND")],
            DeniedRead = new(ProjectId: "20000000-0000-0000-0000-000000000001", Environment: "dev", Folder: "/owned", Key: "DENIED"),
            CrossScopeRead = new(ProjectId: "20000000-0000-0000-0000-000000000002", Environment: "dev", Folder: "/owned", Key: "FOREIGN"),
            AcknowledgeManagedStringExport = true,
            AcknowledgeResponseLoss = true,
            PublicRootsDer = [],
            ProxyUri = null,
            ResponseLossPipelineSha256 = "",
            DeadlineSeconds = 300
        };
        return input with { ResponseLossPipelineSha256 = RuntimeHardeningProfile.PipelineHash(selection, input) };
    }

    [Test]
    public async Task NativeWireBindsFrozenSelectionAndSeparateSamePrincipalRecovery()
    {
        var input = RuntimeHardeningProfile.AdmitInput(
            JsonSerializer.SerializeToUtf8Bytes(Input(), NativeWorkflow.JsonOptions), Selection);
        await Assert.That(input.Bootstrap.IdentityId == input.RecoveryBootstrap.IdentityId).IsTrue();
        await Assert.That(input.Bootstrap.ClientSecret != input.RecoveryBootstrap.ClientSecret).IsTrue();
        await Assert.That(input.ToString()).IsEqualTo("[RuntimeHardeningInput]");
        await Assert.That(input.Bootstrap.ToString()).IsEqualTo("[RuntimeHardeningBootstrap]");
        await Assert.That(input.AllowedReads[0].ToString()).IsEqualTo("[RuntimeHardeningRead]");
        await Assert.That(Selection.ToString()).IsEqualTo("[RuntimeHardeningSelection]");
    }

    [Test]
    [Arguments("selectionSha256")]
    [Arguments("authority")]
    [Arguments("readAuthority")]
    [Arguments("bootstrap")]
    [Arguments("recoveryBootstrap")]
    [Arguments("allowedReads")]
    [Arguments("deniedRead")]
    [Arguments("crossScopeRead")]
    [Arguments("acknowledgeManagedStringExport")]
    [Arguments("acknowledgeResponseLoss")]
    [Arguments("responseLossPipelineSha256")]
    public async Task MissingNativePrerequisiteFailsBeforeDispatch(string field)
    {
        var wire = JsonNode.Parse(JsonSerializer.Serialize(Input(), NativeWorkflow.JsonOptions))!.AsObject();
        wire.Remove(field);
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(
            JsonSerializer.SerializeToUtf8Bytes(wire), Selection)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("stale-selection")]
    [Arguments("recovery-principal")]
    [Arguments("recovery-client")]
    [Arguments("recovery-replay")]
    [Arguments("managed-strings")]
    [Arguments("response-loss")]
    [Arguments("arbitrary-pipeline")]
    [Arguments("ambient-proxy")]
    [Arguments("extra-roots")]
    [Arguments("cross-scope-alias")]
    [Arguments("denied-alias")]
    [Arguments("duplicate-required")]
    [Arguments("unsafe-path")]
    [Arguments("short-deadline")]
    [Arguments("supplied-token")]
    public async Task InvalidNativeProtocolCannotAcquireCredentials(string defect)
    {
        var wire = JsonNode.Parse(JsonSerializer.Serialize(Input(), NativeWorkflow.JsonOptions))!.AsObject();
        switch (defect)
        {
            case "stale-selection": wire["selectionSha256"] = new string('f', 64); break;
            case "recovery-principal": wire["recoveryBootstrap"]!["identityId"] = "10000000-0000-0000-0000-000000000002"; break;
            case "recovery-client": wire["recoveryBootstrap"]!["clientId"] = "other"; break;
            case "recovery-replay": wire["recoveryBootstrap"]!["clientSecret"] = "fresh-bootstrap-canary"; break;
            case "managed-strings": wire["acknowledgeManagedStringExport"] = false; break;
            case "response-loss": wire["acknowledgeResponseLoss"] = false; break;
            case "arbitrary-pipeline": wire["responseLossPipelineSha256"] = new string('e', 64); break;
            case "ambient-proxy": wire["proxyUri"] = "http://proxy.invalid:8080/"; break;
            case "extra-roots": wire["publicRootsDer"] = new JsonArray("ZmFrZQ=="); break;
            case "cross-scope-alias": wire["crossScopeRead"] = wire["allowedReads"]![0]!.DeepClone(); break;
            case "denied-alias": wire["deniedRead"] = wire["allowedReads"]![0]!.DeepClone(); break;
            case "duplicate-required": wire["allowedReads"]![1] = wire["allowedReads"]![0]!.DeepClone(); break;
            case "unsafe-path": wire["allowedReads"]![0]!["folder"] = "/owned/../other"; break;
            case "short-deadline": wire["deadlineSeconds"] = 1; break;
            case "supplied-token": wire["token"] = "never-admitted"; break;
        }
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(
            JsonSerializer.SerializeToUtf8Bytes(wire), Selection)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task PolicyDigestUsesReturnedIntegralProjectionNotSelectedEvidence()
    {
        var policy = new RuntimeHardeningObservedPolicy(TtlSeconds: 60, MaximumTtlSeconds: 120, UseLimit: 0, PeriodSeconds: 0);
        string expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes("runtime-hardening-universal-policy-v1\n60\n120\n0\n0\n"))).ToLowerInvariant();
        await Assert.That(RuntimeHardeningProfile.PolicyHash(policy)).IsEqualTo(expected);
        await Assert.That(RuntimeHardeningProfile.PolicyMatches(policy, Selection.Policy)).IsTrue();
        await Assert.That(RuntimeHardeningProfile.PolicyMatches(policy with { TtlSeconds = 59 }, Selection.Policy)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.PolicyHash(policy with { PeriodSeconds = 60 }) == expected).IsFalse();
        var report = Observed();
        await Assert.That(report.PolicyObservationSha256 == Selection.Policy.EvidenceSha256).IsTrue();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with
        { ObservedPolicy = policy with { MaximumTtlSeconds = 121 } }, Selection)).IsFalse();
    }

    [Test]
    public async Task NewProducerRunRejectsReplayedIncompleteAndUnboundEvidence()
    {
        var report = Observed();
        RuntimeHardeningProfile.ValidateProduced(report, Selection, report.RunId);
        await Assert.That(() => RuntimeHardeningProfile.ValidateProduced(report, Selection,
            new string('c', 32))).Throws<InvalidOperationException>();
        await Assert.That(RuntimeHardeningProfile.Accepts(report with { ExecutionCompleted = false }, Selection)).IsFalse();
        await Assert.That(() => RuntimeHardeningProfile.ValidateProduced(report with
        { SelectionSha256 = new string('f', 64) }, Selection, report.RunId)).Throws<InvalidOperationException>();
        await Assert.That(() => RuntimeHardeningProfile.ValidateProduced(report with
        { Cases = [.. report.Cases, report.Cases[0]] }, Selection, report.RunId)).Throws<InvalidOperationException>();
        string json = JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions);
        await Assert.That(json.Contains("provider.invalid", StringComparison.Ordinal)).IsFalse();
        await Assert.That(json.Contains("bootstrap-canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task NativeHostPipelineHashBindsOriginRoutesProxyRootsAndTimeout()
    {
        var selected = Selection with { Network = Selection.Network with { Mode = "HostControlled" } };
        var input = Input(selected);
        selected = selected with
        { Network = selected.Network with { HostPipelineSha256 = RuntimeHardeningProfile.PipelineHash(selected, input) } };
        input = Input(selected);
        _ = RuntimeHardeningProfile.Admit(Bytes(selected), selected.Binding);
        _ = RuntimeHardeningProfile.AdmitInput(JsonSerializer.SerializeToUtf8Bytes(input, NativeWorkflow.JsonOptions), selected);
        foreach (var changed in new[]
        {
            selected with { Network = selected.Network with { Origin = "https://different.invalid/" } },
            selected with { Network = selected.Network with { ProxyEvidenceSha256 = new string('a', 64) } },
            selected with { Network = selected.Network with { PrivateRootsSha256 = new string('a', 64) } },
            selected with { Policy = selected.Policy with { RequestTimeoutSeconds = 6 } }
        })
            await Assert.That(RuntimeHardeningProfile.PipelineHash(changed, input) == input.ResponseLossPipelineSha256).IsFalse();
        var changedRead = input with { DeniedRead = input.DeniedRead with { Key = "OTHER" } };
        await Assert.That(RuntimeHardeningProfile.PipelineHash(selected, changedRead) == input.ResponseLossPipelineSha256).IsFalse();
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(
            JsonSerializer.SerializeToUtf8Bytes(changedRead, NativeWorkflow.JsonOptions), selected)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ExplicitProxyAdmissionRequiresItsCanonicalPublicConfiguration()
    {
        const string proxy = "http://proxy.invalid:8080/";
        var selected = Selection with
        {
            Network = Selection.Network with
            { Proxy = "explicit", ProxyEvidenceSha256 = RuntimeHardeningProfile.ProxyHash(proxy) }
        };
        var input = Input(selected) with { ProxyUri = proxy };
        _ = RuntimeHardeningProfile.AdmitInput(JsonSerializer.SerializeToUtf8Bytes(input, NativeWorkflow.JsonOptions), selected);
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(JsonSerializer.SerializeToUtf8Bytes(
            input with { ProxyUri = "http://different.invalid:8080/" }, NativeWorkflow.JsonOptions), selected))
            .Throws<InvalidOperationException>();
        await Assert.That(() => RuntimeHardeningProfile.ProxyHash("http://user:password@proxy.invalid:8080/"))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task PrivateTrustAdmissionHashesPublicDerAndRejectsChangedRoots()
    {
        using var key = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=offline-root",
            key, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(notBefore: DateTimeOffset.UnixEpoch, notAfter: DateTimeOffset.UnixEpoch.AddDays(1));
        string der = Convert.ToBase64String(certificate.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert));
        var selected = Selection with
        {
            Network = Selection.Network with
            { Mode = "SafeWithPrivateTrust", PrivateRootsSha256 = RuntimeHardeningProfile.RootsHash([der]) }
        };
        var input = Input(selected) with { PublicRootsDer = [der] };
        _ = RuntimeHardeningProfile.AdmitInput(JsonSerializer.SerializeToUtf8Bytes(input, NativeWorkflow.JsonOptions), selected);
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(JsonSerializer.SerializeToUtf8Bytes(
            input with { PublicRootsDer = [] }, NativeWorkflow.JsonOptions), selected)).Throws<InvalidOperationException>();
        await Assert.That(() => RuntimeHardeningProfile.RootsHash([der, der])).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("fractional")]
    [Arguments("string")]
    [Arguments("duplicate")]
    [Arguments("unknown")]
    public async Task ProducedPolicyMustHaveEveryIntegralObservedField(string defect)
    {
        var report = Observed();
        JsonObject json = JsonNode.Parse(JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions))!.AsObject();
        switch (defect)
        {
            case "missing": json["observedPolicy"]!.AsObject().Remove("periodSeconds"); break;
            case "fractional": json["observedPolicy"]!["ttlSeconds"] = 60.5; break;
            case "string": json["observedPolicy"]!["ttlSeconds"] = "60"; break;
            case "unknown": json["observedPolicy"]!["selectedPolicyClaim"] = "never-proof"; break;
        }
        string text = json.ToJsonString();
        if (defect == "duplicate") text = "{\"schemaVersion\":1," + text[1..];
        await Assert.That(() => RuntimeHardeningProfile.ReadProduced(
            System.Text.Encoding.UTF8.GetBytes(text), Selection, report.RunId)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task NativeWireRejectsOversizeAndDuplicatesWithoutProtectedDiagnostics()
    {
        string json = JsonSerializer.Serialize(Input(), NativeWorkflow.JsonOptions);
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(
            System.Text.Encoding.UTF8.GetBytes("{\"schemaVersion\":1," + json[1..]), Selection))
            .Throws<InvalidOperationException>();
        await Assert.That(() => RuntimeHardeningProfile.AdmitInput(new byte[131073], Selection))
            .Throws<InvalidOperationException>();
        var report = RuntimeHardeningProfile.EmptyReport(Selection);
        string partial = JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions);
        var parsed = RuntimeHardeningProfile.ReadProduced(System.Text.Encoding.UTF8.GetBytes(partial), Selection, report.RunId);
        await Assert.That(parsed.Cases.All(c => c.Status == "unavailable")).IsTrue();
        await Assert.That(RuntimeHardeningProfile.Accepts(parsed, Selection)).IsFalse();
    }

    [Test]
    public async Task FailedRecoveryRetainsRealRenewalUncertaintyWithoutQualifying()
    {
        var partial = Observed() with
        {
            ExecutionCompleted = false,
            RecoveryLoginEvidence = "rejected",
            RecoveryReadObserved = false,
            Cases = Observed().Cases.Select(c => c.Id == "RH06" ?
                c with { Status = "unavailable", Reason = "observation-unavailable" } : c).ToArray()
        };
        var reopened = RuntimeHardeningProfile.ReadProduced(
            JsonSerializer.SerializeToUtf8Bytes(partial, NativeWorkflow.JsonOptions), Selection, partial.RunId);
        await Assert.That(reopened.LossEvidence).IsEqualTo("possibly-dispatched");
        await Assert.That(reopened.ResponseLossObserved && reopened.RecoveryRequiredObserved).IsTrue();
        await Assert.That(reopened.RecoveryLoginEvidence).IsEqualTo("rejected");
        await Assert.That(RuntimeHardeningProfile.Accepts(reopened, Selection)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.Accepts(Observed() with { ResponseLossObserved = false }, Selection)).IsFalse();
        await Assert.That(RuntimeHardeningProfile.Accepts(Observed() with { LoginEvidence = "possibly-dispatched" }, Selection)).IsFalse();
    }

    // Synthetic protocol fixtures are never written as native results.
    private static RuntimeHardeningReport Observed() => RuntimeHardeningProfile.EmptyReport(Selection, new string('a', 32)) with
    {
        FreshLoginRun = new string('a', 32),
        CausalTokenHandoffRun = new string('a', 32),
        PolicyObservationSha256 = RuntimeHardeningProfile.PolicyHash(new(TtlSeconds: 60, MaximumTtlSeconds: 120, UseLimit: 0, PeriodSeconds: 0)),
        ObservedPolicy = new(TtlSeconds: 60, MaximumTtlSeconds: 120, UseLimit: 0, PeriodSeconds: 0),
        ExecutionCompleted = true,
        LoginEvidence = "applied",
        RenewalEvidence = "applied",
        LossEvidence = "possibly-dispatched",
        ResponseLossObserved = true,
        RecoveryRequiredObserved = true,
        RecoveryLoginEvidence = "applied",
        RecoveryReadObserved = true,
        Cases = new[] { "RH01", "RH02", "RH03", "RH04", "RH05", "RH06", "RH07", "RH08", "RH09" }
            .Select(id => new LocalNativeCase(id, Status: "passed", Reason: "observed")).ToArray()
    };
}
