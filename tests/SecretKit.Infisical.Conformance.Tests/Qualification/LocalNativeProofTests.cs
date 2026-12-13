using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class LocalNativeProofTests
{
    [Test]
    public async Task EnterpriseCausalOwnerAdmitsItsActualEffectsWithoutPromotingTheControlledFixture()
    {
        await using var fixture = await EnterpriseFixture.Run();
        var proof = fixture.Owner.EnterpriseProof;
        var observation = fixture.Owner.AdmitEnterprise(proof, proof.Expectation);

        await Assert.That(observation.Kind).IsEqualTo("controlled-owner-observation");
        await Assert.That(observation.NativeQualified).IsFalse();
        await Assert.That(observation.Evidence.ScenarioIds).IsEquivalentTo(["S24"]);
        await Assert.That(observation.Evidence.Binding.RunId).IsEqualTo(fixture.Owner.RunId);
        await Assert.That(fixture.FinalReport.Cases.Single(row => row.Id == "deployment-binding"))
            .IsEqualTo(new LocalNativeCase(Id: "deployment-binding", Status: "unavailable", Reason: "authoritative-proof-unavailable"));
        await Assert.That(observation.Evidence.Binding.DeploymentSha256).IsNull();
        await Assert.That(fixture.Backend.OwnedResourcesRemain).IsFalse();
        await Assert.That(() => fixture.Sandbox.RequireNativeInspection()).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("owner")]
    [Arguments("counterfeit")]
    [Arguments("scenario")]
    [Arguments("provider")]
    [Arguments("kind")]
    [Arguments("run")]
    [Arguments("profile-bytes")]
    [Arguments("source")]
    [Arguments("source-content")]
    [Arguments("cohort")]
    [Arguments("archive")]
    [Arguments("network")]
    [Arguments("deployment")]
    [Arguments("principal")]
    [Arguments("policy")]
    [Arguments("effects")]
    [Arguments("authorization")]
    [Arguments("sdk")]
    [Arguments("runtime")]
    [Arguments("platform")]
    [Arguments("old-report")]
    public async Task EnterpriseOwnerRejectsSubstitutedCustodyOrSelection(string fault)
    {
        await using var fixture = await EnterpriseFixture.Run();
        var proof = fixture.Owner.EnterpriseProof;
        var expected = proof.Expectation;
        var original = expected.Binding;
        string other = SecretKit.Release.Manifest.Hash("different-evidence"u8.ToArray());
        expected = fault switch
        {
            "scenario" => expected with { ScenarioIds = ["S05"] },
            "provider" => expected with { Provider = "AzureKeyVault" },
            "kind" => expected with { Kind = "source-offline" },
            "run" => expected with { Binding = original with { RunId = Guid.NewGuid().ToString("N") } },
            "profile-bytes" => expected with { Binding = original with { ProfileSha256 = other } },
            "source" => expected with { Binding = original with { SourceRevision = new string('f', 40) } },
            "source-content" => expected with { Binding = original with { SourceContentSha256 = other } },
            "cohort" => expected with { Binding = original with { CohortSha256 = other } },
            "archive" => expected with
            {
                Binding = original with
                {
                    Archives = original.Archives!.Select((archive, index) =>
                        index == 0 ? archive with { Sha256 = other } : archive).ToArray()
                }
            },
            "network" => expected with { Binding = original with { TransportSha256 = other } },
            "deployment" => expected with { Binding = original with { DeploymentSha256 = other } },
            "principal" => expected with { Binding = original with { PrincipalSha256 = other } },
            "policy" => expected with { Binding = original with { PolicySha256 = other } },
            "effects" => expected with { Binding = original with { EffectSha256 = null } },
            "authorization" => expected with { Binding = original with { AuthorizationSha256 = other } },
            "sdk" => expected with { Binding = original with { Sdk = "10.0.998" } },
            "runtime" => expected with { Binding = original with { Runtime = "10.0.998" } },
            "platform" => expected with { Binding = original with { Platform = "foreign-platform" } },
            _ => expected
        };
        if (fault == "old-report")
        {
            await using var previous = await EnterpriseFixture.Run();
            expected = expected with
            {
                Binding = original with { EvidenceSha256 = previous.Owner.EnterpriseProof.Expectation.Binding.EvidenceSha256 }
            };
        }
        if (fault == "counterfeit") proof = new(expected);
        await using var foreign = new LocalNativeProof(fixture.Sandbox, Selection(fixture.Server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: fixture.Clock);
        var selectedOwner = fault == "owner" ? foreign : fixture.Owner;

        await Assert.That(() => selectedOwner.AdmitEnterprise(proof, expected)).Throws<InvalidOperationException>();
        var retained = fixture.Owner.EnterpriseProof;
        await Assert.That(fixture.Owner.AdmitEnterprise(retained, retained.Expectation).Kind)
            .IsEqualTo("controlled-owner-observation");
    }

    [Test]
    public async Task EnterpriseOwnerRequiresItsActualCleanupBeforeAdmission()
    {
        await using var fixture = await EnterpriseFixture.Run(completeCleanup: false);
        var proof = fixture.Owner.EnterpriseProof;

        await Assert.That(() => fixture.Owner.AdmitEnterprise(proof, proof.Expectation))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task EnterpriseChildEvidenceRemainsBoundAfterParentCleanup()
    {
        await using var fixture = await EnterpriseFixture.Run();
        var report = fixture.FinalReport;
        var proof = fixture.Owner.EnterpriseProof;

        await Assert.That(report.Cases.Single(row => row.Id == "cleanup").Status).IsEqualTo("passed");
        await Assert.That(EnterpriseHardeningNativeProof.ReportHash(report))
            .IsEqualTo(proof.Expectation.Binding.EvidenceSha256);

        var changed = report with
        {
            Cases = report.Cases.Select(row => row.Id == "read-native"
                ? row with { Status = "failed" }
                : row).ToArray()
        };
        await Assert.That(EnterpriseHardeningNativeProof.ReportHash(changed))
            .IsNotEqualTo(proof.Expectation.Binding.EvidenceSha256);
    }

    [Test]
    [Arguments("create")]
    [Arguments("update")]
    [Arguments("update-denied")]
    [Arguments("incomplete")]
    [Arguments("policy")]
    public async Task EnterpriseSelectionCannotIssueAProofWithoutRequiredCausalEvidence(string fault)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock) { PermitForeignRuntime = fault == "policy" };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var owner = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        owner.SelectEnterprise(EnterpriseSelection());
        var input = owner.AdmitProduced(await owner.ProduceAsync(default));
        if (fault == "update-denied")
        {
            LocalNativeSettings settings = input.Settings;
            backend.DeniedUpdate = (settings.Writer.Id, settings.ProjectId, settings.Environment,
                settings.Folder, settings.WriteKey);
        }
        var report = NativeWorkflow.EmptyReport(input);
        owner.BeginChild();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () => Task.CompletedTask,
            owner.ExchangeAsync, owner.AcknowledgeRenewalAsync, clock, clock.Probe);
        if (fault == "create") report.CreateEffect = DispatchEvidence.NotDispatched;
        if (fault == "update") report.UpdateEffect = DispatchEvidence.NotDispatched;
        if (fault == "incomplete") report.ExecutionCompleted = false;

        if (fault is "create" or "update")
            await Assert.That(() => owner.ObserveChildReport(report)).Throws<InvalidOperationException>();
        else
        {
            if (fault == "update-denied")
            {
                await Assert.That(report.ExecutionCompleted).IsTrue();
                await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
                await Assert.That(report.UpdateEffect).IsEqualTo(DispatchEvidence.Rejected);
                await Assert.That(report.Cases.Single(row => row.Id == "update-value").Status).IsEqualTo("failed");
            }
            owner.ObserveChildReport(report);
        }
        await Assert.That(() => owner.EnterpriseProof).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task EnterpriseOwnerCannotAcceptAPrintedOrRecreatedProof()
    {
        await using var fixture = await EnterpriseFixture.Run();
        var proof = fixture.Owner.EnterpriseProof;
        var printed = JsonSerializer.Serialize(proof);
        var recreated = new EnterpriseHardeningNativeProof(proof.Expectation);

        await Assert.That(printed).IsEqualTo("{}");
        await Assert.That(() => fixture.Owner.AdmitEnterprise(recreated, proof.Expectation))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("profile")]
    [Arguments("scenario")]
    public async Task EnterpriseOwnerRejectsAnUnmappedProfileOrScenarioBeforeIssuance(string fault)
    {
        await using var server = new ProofServer();
        using var sandbox = Sandbox(server.Origin);
        await using var owner = new LocalNativeProof(sandbox, Selection(server.Origin), LocalProfileAdmissionTests.Binding);
        var selected = fault == "profile"
            ? EnterpriseSelection() with { Profile = "runtime-hardening" }
            : EnterpriseSelection() with { Scenario = "S06" };

        await Assert.That(() => owner.SelectEnterprise(selected)).Throws<InvalidOperationException>();
    }

    private static EnterpriseHardeningNativeSelection EnterpriseSelection() => new()
    {
        Profile = "enterprise-hardening",
        Scenario = "S24",
        ProfileSha256 = SecretKit.Release.Manifest.Hash("controlled-enterprise-profile"u8.ToArray()),
        SourceRevision = new string('a', 40),
        CohortSha256 = SecretKit.Release.Manifest.Hash("controlled-cohort"u8.ToArray()),
        Sdk = "10.0.999",
        Runtime = Environment.Version.ToString(),
        Platform = System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier
    };

    [Test]
    [Arguments("present")]
    [Arguments("denied")]
    [Arguments("malformed")]
    public async Task FixturePreReadPresenceDenialAndUnrelatedFailurePreventCreation(string condition)
    {
        var backend = new CausalBackend(new ProofTime());
        int creates = 0;
        await using var server = new ProofServer((method, uri, headers, body) =>
        {
            if (uri.AbsolutePath.StartsWith("/api/v4/secrets/", StringComparison.Ordinal))
            {
                if (method == "POST") creates++;
                if (method == "GET")
                {
                    if (condition == "denied") return (403, new { });
                    if (condition == "malformed") return (200, new { });
                    var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
                    return (200, new
                    {
                        secret = new
                        {
                            id = "existing",
                            _id = "existing",
                            secretComment = "",
                            createdAt = "2026-01-01T00:00:00Z",
                            updatedAt = "2026-01-01T00:00:00Z",
                            workspace = query["projectId"],
                            environment = query["environment"],
                            secretPath = query["secretPath"],
                            secretKey = Uri.UnescapeDataString(uri.AbsolutePath.Split('/')[^1]),
                            secretValue = "preexisting-canary",
                            secretValueHidden = false,
                            type = "shared",
                            version = 1
                        }
                    });
                }
            }
            return backend.Handle(method, uri, headers, body);
        });
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin), LocalProfileAdmissionTests.Binding);

        await Assert.That(async () => await proof.ProduceAsync(CancellationToken.None)).Throws<InvalidOperationException>();
        await proof.CleanupAsync(CancellationToken.None);

        await Assert.That(creates).IsEqualTo(0);
        await Assert.That(backend.OwnedResourcesRemain).IsFalse();
    }

    [Test]
    public async Task FixtureCreationCollisionCannotOverwriteOrAdoptAnExistingResource()
    {
        var backend = new CausalBackend(new ProofTime());
        Uri? collided = null;
        var setupHeaders = new Dictionary<string, string> { ["Authorization"] = "Bearer setup-token-canary" };
        await using var server = new ProofServer((method, uri, headers, body) =>
        {
            if (method == "POST" && uri.AbsolutePath.StartsWith("/api/v4/secrets/", StringComparison.Ordinal) && collided is null)
            {
                collided = uri;
                JsonNode existing = JsonNode.Parse(body)!;
                existing["secretValue"] = "preexisting-canary";
                backend.Handle(method, uri, headers, existing.ToJsonString());
            }
            return backend.Handle(method, uri, headers, body);
        });
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin), LocalProfileAdmissionTests.Binding);

        await Assert.That(async () => await proof.ProduceAsync(CancellationToken.None)).Throws<InvalidOperationException>();
        await proof.CleanupAsync(CancellationToken.None);

        await Assert.That(collided).IsNotNull();
        var selection = Selection(server.Origin);
        var query = new UriBuilder(collided!) { Query = $"projectId={selection.ProjectId}&environment={selection.Environment}&secretPath={Uri.EscapeDataString(selection.Folder)}" };
        var observed = backend.Handle("GET", query.Uri, setupHeaders, "");
        JsonNode retained = JsonSerializer.SerializeToNode(observed.Item2)!["secret"]!;
        await Assert.That(observed.Item1).IsEqualTo(200);
        await Assert.That(retained["secretValue"]!.GetValue<string>()).IsEqualTo("preexisting-canary");
        await Assert.That(retained["version"]!.GetValue<int>()).IsEqualTo(1);
    }

    private sealed class EnterpriseFixture : IAsyncDisposable
    {
        internal readonly ProofTime Clock = new();
        internal readonly CausalBackend Backend;
        internal readonly ProofServer Server;
        internal readonly OwnedSandbox Sandbox;
        internal readonly LocalNativeProof Owner;
        internal LocalNativeReport FinalReport { get; private set; } = null!;
        private EnterpriseFixture()
        {
            Backend = new(Clock);
            Server = new(Backend.Handle);
            Sandbox = LocalNativeProofTests.Sandbox(Server.Origin);
            Owner = new(Sandbox, Selection(Server.Origin), LocalProfileAdmissionTests.Binding, timeProvider: Clock);
        }
        internal static async Task<EnterpriseFixture> Run(bool completeCleanup = true)
        {
            var fixture = new EnterpriseFixture();
            try
            {
                fixture.Owner.SelectEnterprise(EnterpriseSelection());
                var input = fixture.Owner.AdmitProduced(await fixture.Owner.ProduceAsync(default));
                var report = NativeWorkflow.EmptyReport(input);
                fixture.Owner.BeginChild();
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                await NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () => Task.CompletedTask,
                    fixture.Owner.ExchangeAsync, fixture.Owner.AcknowledgeRenewalAsync, fixture.Clock, fixture.Clock.Probe);
                fixture.Owner.ObserveChildReport(report);
                await LocalProfileConformance.ReconcileCleanupAsync(report, () => fixture.Owner.RemoveSecretAsync(
                    project: input.Settings.ProjectId, input.Settings.Environment, input.Settings.Folder, key: input.Settings.WriteKey,
                    deadline.Token), () => Task.CompletedTask);
                if (completeCleanup) report.ProducerCleanup = await fixture.Owner.CleanupAsync(deadline.Token);
                fixture.FinalReport = report;
                return fixture;
            }
            catch { await fixture.DisposeAsync(); throw; }
        }
        public async ValueTask DisposeAsync()
        {
            try { await Owner.DisposeAsync(); }
            finally { Sandbox.Dispose(); await Server.DisposeAsync(); }
        }
    }

    [Test]
    public async Task UncertainForeignMembershipProtectsBothOwnedParentsDuringCleanup()
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock) { LoseForeignMembershipAcknowledgement = true };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        await Assert.That(async () => await proof.ProduceAsync(CancellationToken.None))
            .Throws<InvalidOperationException>();
        LocalProducerCleanup cleanup = await proof.CleanupAsync(CancellationToken.None);
        await Assert.That(cleanup.Status).IsEqualTo("incomplete");
        await Assert.That(backend.OnlyUncertainForeignMembershipAndBothParentsRemain).IsTrue();
    }

    [Test]
    public async Task RejectedRecoveryRenewalSettlesItsProducerLedgerBeforeCleanup()
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock) { RenewalFault = "q06-denied" };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        var report = NativeWorkflow.EmptyReport(input);
        proof.BeginChild();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () => Task.CompletedTask,
            proof.ExchangeAsync, proof.AcknowledgeRenewalAsync, clock, clock.Probe);
        proof.ObserveChildReport(report);
        await Assert.That(report.SupplementalCases.Single(c => c.Id == "Q06").Status).IsEqualTo("failed");
        await LocalProfileConformance.ReconcileCleanupAsync(report,
            () => proof.RemoveSecretAsync(project: input.Settings.ProjectId, input.Settings.Environment,
                input.Settings.Folder, key: input.Settings.WriteKey, deadline.Token), () => Task.CompletedTask);
        await Assert.That(await proof.CleanupAsync(deadline.Token))
            .IsEqualTo(new LocalProducerCleanup("complete", OutstandingKnown: 0, Uncertain: 0));
        await Assert.That(backend.OwnedResourcesRemain).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ProducedChainChallengesTheSameRuntimeActorInPopulatedForeignScope(bool permitForeignRuntime)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock) { PermitForeignRuntime = permitForeignRuntime };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        var selection = Selection(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, selection, LocalProfileAdmissionTests.Binding, timeProvider: clock);
        byte[] bytes = await proof.ProduceAsync(CancellationToken.None);
        var input = proof.AdmitProduced(bytes);
        var report = NativeWorkflow.EmptyReport(input);
        proof.BeginChild();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () => Task.CompletedTask,
            proof.ExchangeAsync, proof.AcknowledgeRenewalAsync, clock, clock.Probe);
        report = JsonSerializer.Deserialize<LocalNativeReport>(JsonSerializer.Serialize(report,
            NativeWorkflow.JsonOptions), NativeWorkflow.JsonOptions)!;
        proof.ObserveChildReport(report);
        LocalProfileConformance.ValidateReport(report, input.Binding, proof);
        await Assert.That(report.Cases.Single(c => c.Id == "actor-binding").Status)
            .IsEqualTo(permitForeignRuntime ? "failed" : "passed");
        await Assert.That(report.Cases.Single(c => c.Id == "policy-binding").Status)
            .IsEqualTo(permitForeignRuntime ? "failed" : "passed");
        await Assert.That(backend.ForeignObserverReads).IsEqualTo(2);
        await Assert.That(backend.ForeignRuntimeReads).IsEqualTo(2);
        await Assert.That(report.SupplementalCases.Select(c => c.Id))
            .IsEquivalentTo(["Q01", "Q02", "Q03", "Q04", "Q05", "Q06"]);
        await Assert.That(report.SupplementalCases.All(c => c.Status == "passed")).IsTrue();
        await Assert.That(backend.OneUseReads).IsEqualTo(2);
        await Assert.That(backend.OneUseRenewals).IsEqualTo(0);
        await Assert.That(backend.ConsumedBootstrapAttempts).IsEqualTo(1);
        await Assert.That(backend.RecoveryBootstraps).IsEqualTo(2);
        await LocalProfileConformance.ReconcileCleanupAsync(report,
            () => proof.RemoveSecretAsync(project: input.Settings.ProjectId, input.Settings.Environment,
                input.Settings.Folder, key: input.Settings.WriteKey, deadline.Token), () => Task.CompletedTask);
        report.ProducerCleanup = await proof.CleanupAsync(deadline.Token);
        await Assert.That(report.ProducerCleanup).IsEqualTo(new LocalProducerCleanup("complete", OutstandingKnown: 0, Uncertain: 0));
        await Assert.That(backend.OwnedResourcesRemain).IsFalse();
        string output = JsonSerializer.Serialize(report, NativeWorkflow.JsonOptions);
        foreach (string canary in new[] { input.Settings.Runtime.Token, input.Settings.ProjectId,
            input.Settings.Issuance!.ExpectedReadValue, input.Settings.Issuance.ForeignValue })
            await Assert.That(output.Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments("token")]
    [Arguments("run")]
    [Arguments("namespace")]
    [Arguments("candidate")]
    [Arguments("trial-order")]
    public async Task ProducedEnvelopeCannotBeSubstitutedOrImportedAsSetupSelection(string fault)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock);
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        byte[] bytes = await proof.ProduceAsync(CancellationToken.None);
        await Assert.That(() => LocalProfileConformance.Admit(bytes, LocalProfileAdmissionTests.Binding))
            .Throws<InvalidOperationException>();
        JsonNode substituted = JsonNode.Parse(bytes)!;
        switch (fault)
        {
            case "token": substituted["settings"]!["runtime"]!["token"] = "substituted-issued-token"; break;
            case "run": substituted["settings"]!["issuance"]!["runId"] = Guid.NewGuid().ToString("N"); break;
            case "namespace": substituted["settings"]!["projectId"] = Guid.NewGuid().ToString(); break;
            case "candidate": substituted["binding"]!["sourceSha256"] = new string('f', 64); break;
            case "trial-order": substituted["settings"]!["issuance"]!["trialIds"]![0] = "Q02"; break;
        }
        await Assert.That(() => proof.AdmitProduced(JsonSerializer.SerializeToUtf8Bytes(substituted, NativeWorkflow.JsonOptions)))
            .Throws<InvalidOperationException>();
        var report = NativeWorkflow.EmptyReport(proof.AdmitProduced(bytes)) with { ProofRun = Guid.NewGuid().ToString("N") };
        await Assert.That(() => LocalProfileConformance.ValidateReport(report, report.Binding, proof))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("duplicate")]
    [Arguments("substituted")]
    [Arguments("omitted-property")]
    public async Task ReportParserAndAdmissionRequireTheCompleteTrialDenominator(string fault)
    {
        var input = LocalProfileConformance.Admit(JsonSerializer.SerializeToUtf8Bytes(LocalProfileAdmissionTests.Request(),
            NativeWorkflow.JsonOptions), LocalProfileAdmissionTests.Binding);
        var report = NativeWorkflow.EmptyReport(input);
        if (fault == "omitted-property")
        {
            var wire = JsonSerializer.SerializeToNode(report, NativeWorkflow.JsonOptions)!.AsObject();
            wire.Remove("supplementalCases");
            await Assert.That(() => JsonSerializer.Deserialize<LocalNativeReport>(wire.ToJsonString(),
                NativeWorkflow.JsonOptions)).Throws<JsonException>();
            return;
        }
        report = report with
        {
            SupplementalCases = fault switch
            {
                "missing" => report.SupplementalCases[1..],
                "duplicate" => [report.SupplementalCases[0], .. report.SupplementalCases[..^1]],
                _ => [new(Id: "Q99", Status: "passed", Reason: "observed"), .. report.SupplementalCases[1..]]
            }
        };
        await Assert.That(() => LocalProfileConformance.ValidateReport(report, input.Binding))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("partial-setup")]
    [Arguments("failed-launch")]
    [Arguments("child-failure")]
    [Arguments("observer-failure")]
    [Arguments("cancelled")]
    public async Task WholeProducerFinalizationCleansOnlyAcknowledgedResources(string failure)
    {
        using var ledger = new LocalProducerLedger(owner: "protected-owner", run: "protected-run");
        var live = new HashSet<string>(StringComparer.Ordinal);
        var history = new List<string>();
        try
        {
            ledger.Add("identity:acknowledged", 20, null);
            live.Add("identity:acknowledged");
            if (failure == "partial-setup") throw new IOException();
            ledger.Add("configuration:acknowledged", 40, "identity:acknowledged");
            live.Add("configuration:acknowledged");
            if (failure == "failed-launch") throw new IOException();
            ledger.Add("bootstrap:acknowledged", 50, "configuration:acknowledged");
            live.Add("bootstrap:acknowledged");
            int unknown = ledger.Begin("uncertain-issuance");
            ledger.Effect(unknown, DispatchEvidence.PossiblyDispatched);
            if (failure == "cancelled") throw new OperationCanceledException();
            throw new IOException();
        }
        catch (Exception error) when (error is IOException or OperationCanceledException) { }
        finally
        {
            var cleanup = await ledger.CleanupAsync((handle, _) =>
            {
                history.Add(handle);
                return Task.FromResult(live.Remove(handle));
            }, CancellationToken.None);
            await Assert.That(cleanup.OutstandingKnown).IsEqualTo(0);
            await Assert.That(cleanup.Uncertain).IsEqualTo(failure is "partial-setup" or "failed-launch" ? 0 : 1);
        }
        await Assert.That(live.Count).IsEqualTo(0);
        await Assert.That(history.Last()).IsEqualTo("identity:acknowledged");
        await Assert.That(history.Any(h => h.Contains("uncertain", StringComparison.Ordinal))).IsFalse();
        // Calling teardown again cannot replay acknowledged or uncertain removals.
        await ledger.CleanupAsync((_, _) => throw new InvalidOperationException(), CancellationToken.None);
    }

    [Test]
    public async Task UncertainChildCleanupPreservesParentsAndStillCleansIndependentResources()
    {
        using var ledger = new LocalProducerLedger(owner: "protected-owner", run: "protected-run");
        ledger.Add("identity:a", 20, null);
        ledger.Add("bootstrap:a", 50, "identity:a");
        ledger.Add("identity:b", 20, null);
        var removed = new List<string>();
        var result = await ledger.CleanupAsync((handle, _) =>
        {
            removed.Add(handle);
            return Task.FromResult(handle != "bootstrap:a");
        }, CancellationToken.None);
        await Assert.That(result).IsEqualTo(new LocalProducerCleanup("incomplete", OutstandingKnown: 2, Uncertain: 0));
        await Assert.That(removed.Contains("identity:a", StringComparer.Ordinal)).IsFalse();
        await Assert.That(removed.Contains("identity:b", StringComparer.Ordinal)).IsTrue();
    }

    [Test]
    public async Task PartialTypedSetupFailureStillRemovesTheAcknowledgedProject()
    {
        var backend = new CausalBackend(new ProofTime()) { FailFixtureCreate = true };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin), LocalProfileAdmissionTests.Binding);
        await Assert.That(async () => await proof.ProduceAsync(CancellationToken.None)).Throws<InvalidOperationException>();
        var cleanup = await proof.CleanupAsync(CancellationToken.None);
        await Assert.That(cleanup).IsEqualTo(new LocalProducerCleanup("complete", OutstandingKnown: 0, Uncertain: 0));
        await Assert.That(backend.OwnedResourcesRemain).IsFalse();
    }

    [Test]
    [Arguments("denied")]
    [Arguments("unknown")]
    [Arguments("cancelled")]
    [Arguments("unavailable")]
    public async Task TrialCannotPromoteRejectedUnknownCancelledOrUnestablishedEvidence(string fault)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock);
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin), LocalProfileAdmissionTests.Binding,
            timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        var started = await proof.ExchangeAsync(id: "Q01", operation: "start", CancellationToken.None);
        backend.RenewalFault = fault;
        using var handler = Handler();
        using var cancellation = new CancellationTokenSource();
        LocalNativeTrial trial = fault == "unavailable" ? started.Issued! with { PeriodSeconds = 60 } : started.Issued!;
        if (fault == "cancelled") cancellation.Cancel();
        var observed = await NativeLifetimeTrials.RunAsync(trial, input.Settings, handler, clock,
            (operation, ct) => proof.ExchangeAsync(id: "Q01", operation, ct),
            (value, effect, ct) => proof.AcknowledgeRenewalAsync(id: "Q01", value, effect, ct),
            cancellation.Token, clock.Probe);
        await Assert.That(observed.Status).IsEqualTo(fault == "denied" ? "failed" : "unavailable");
        var cleanup = await proof.CleanupAsync(CancellationToken.None);
        await Assert.That(cleanup.Uncertain).IsEqualTo(fault == "unknown" ? 1 : 0);
    }

    [Test]
    [Arguments("settled", true, true)]
    [Arguments("same-actor-active", true, false)]
    [Arguments("same-actor-unknown", true, false)]
    [Arguments("other-actor-active", true, true)]
    [Arguments("same-actor-unknown", false, true)]
    public async Task LifetimeReportAdmissionPreservesActorIsolationAndIncompleteRecovery(
        string renewal, bool passing, bool accepted)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock);
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        byte[] produced = await proof.ProduceAsync(deadline.Token);
        LocalNativeInput input;
        try { input = proof.AdmitProduced(produced); }
        finally { Array.Clear(produced); }
        proof.BeginChild();
        LocalNativeTrial trial = (await proof.ExchangeAsync(id: "Q01", operation: "start", deadline.Token)).Issued!;
        using var handler = Handler();
        LocalNativeCase observed = await NativeLifetimeTrials.RunAsync(trial, input.Settings, handler, clock,
            (operation, ct) => proof.ExchangeAsync(trial.Id, operation, ct),
            (value, effect, ct) => proof.AcknowledgeRenewalAsync(trial.Id, value, effect, ct),
            deadline.Token, clock.Probe);
        await Assert.That(observed.Status).IsEqualTo("passed");
        if (renewal != "settled")
        {
            string actorTrial = trial.Id;
            if (renewal == "other-actor-active")
                actorTrial = (await proof.ExchangeAsync(id: "Q02", operation: "start", deadline.Token)).Issued!.Id;
            await proof.AcknowledgeRenewalAsync(id: actorTrial, null, DispatchEvidence.PossiblyDispatched, deadline.Token);
            if (renewal == "same-actor-unknown")
                await proof.AcknowledgeRenewalAsync(id: actorTrial, null, DispatchEvidence.PossiblyDispatched, deadline.Token);
        }

        LocalNativeReport report = NativeWorkflow.EmptyReport(input);
        if (passing)
            report.SupplementalCases[Array.IndexOf(NativeLifetimeTrials.Ids, trial.Id)] = observed;
        LocalNativeReport? adopted = null;
        void Observe() => proof.ObserveChildReport(report, validated => adopted = validated);
        if (accepted)
            Observe();
        else
            await Assert.That(Observe).Throws<InvalidOperationException>();
        await Assert.That(adopted is not null).IsEqualTo(accepted);
        if (!passing && adopted is { } incomplete)
        {
            await Assert.That(incomplete.ExecutionCompleted).IsFalse();
            await Assert.That(incomplete.SupplementalCases.Single(row => row.Id == trial.Id))
                .IsEqualTo(new LocalNativeCase(trial.Id, Status: "unavailable", Reason: "not-observed"));
            LocalProducerCleanup cleanup = await proof.CleanupAsync(deadline.Token);
            await Assert.That(cleanup.Uncertain).IsEqualTo(3); // The two prearmed child writes and the original renewal.
            await Assert.That(backend.HasConfiguration(trial.ActorId)).IsTrue();
        }
    }

    [Test]
    [Arguments(DispatchEvidence.Rejected, false)]
    [Arguments(DispatchEvidence.Rejected, true)]
    [Arguments(DispatchEvidence.PossiblyDispatched, true)]
    public async Task ContradictoryRenewalValuePreservesOriginalRecovery(DispatchEvidence effect, bool contradictory)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock);
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        var directory = Directory.CreateTempSubdirectory("secretkit-renewal-recovery-");
        string ledgerPath = Path.Combine(directory.FullName, "ledger.jsonl");
        try
        {
            await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
                LocalProfileAdmissionTests.Binding, ledgerPath, clock);
            byte[] produced = await proof.ProduceAsync(CancellationToken.None);
            try { _ = proof.AdmitProduced(produced); }
            finally { Array.Clear(produced); }
            LocalNativeTrial trial = (await proof.ExchangeAsync(id: "Q01", operation: "start", CancellationToken.None)).Issued!;
            string configuration = "configuration:" + trial.ActorId;
            await proof.AcknowledgeRenewalAsync(id: "Q01", null, DispatchEvidence.PossiblyDispatched, CancellationToken.None);

            Func<Task> acknowledge = () => proof.AcknowledgeRenewalAsync(id: "Q01",
                value: contradictory ? "synthetic-replacement" : null, effect, CancellationToken.None);
            if (contradictory)
                await Assert.That(acknowledge).Throws<InvalidOperationException>();
            else
                await acknowledge();

            LocalProducerCleanup cleanup = await proof.CleanupAsync(CancellationToken.None);
            string[] records = await File.ReadAllLinesAsync(ledgerPath);
            using var final = JsonDocument.Parse(records[^1]);
            var renewal = final.RootElement.GetProperty("operations").EnumerateArray()
                .Single(row => row.GetProperty("kind").GetString() == "renewal");
            var resource = final.RootElement.GetProperty("resources").EnumerateArray()
                .Single(row => row.GetProperty("handle").GetString() == configuration);
            await Assert.That(renewal.GetProperty("parents").EnumerateArray().Single().GetString()).IsEqualTo(configuration);
            await Assert.That(renewal.GetProperty("effect").GetInt32())
                .IsEqualTo((int)(contradictory ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Rejected));
            await Assert.That(renewal.GetProperty("acknowledged").GetBoolean()).IsFalse();
            await Assert.That(cleanup.Uncertain).IsEqualTo(contradictory ? 1 : 0);
            await Assert.That(resource.GetProperty("removed").GetBoolean()).IsEqualTo(!contradictory);
            await Assert.That(backend.HasConfiguration(trial.ActorId)).IsEqualTo(contradictory);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments("handoff-time")]
    [Arguments("run")]
    [Arguments("candidate")]
    [Arguments("project")]
    public async Task TrialScopeAndOriginalExpiryRejectStaleHandoffBeforeAnySelectedOperation(string fault)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock);
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        LocalNativeTrial trial = (await proof.ExchangeAsync(id: "Q01", operation: "start", CancellationToken.None)).Issued!;
        trial = fault switch
        {
            "run" => trial with { Scope = trial.Scope with { RunId = Guid.NewGuid().ToString("N") } },
            "candidate" => trial with { Scope = trial.Scope with { RecordSha256 = new string('f', 64) } },
            "project" => trial with { Scope = trial.Scope with { ProjectId = Guid.NewGuid().ToString() } },
            _ => trial
        };
        if (fault == "handoff-time") await clock.Probe(trial.CompletedAt.AddSeconds(9), CancellationToken.None);
        using var handler = Handler();
        var result = await NativeLifetimeTrials.RunAsync(trial, input.Settings, handler, clock,
            (_, _) => throw new InvalidOperationException("Unexpected exchange."),
            (_, _, _) => throw new InvalidOperationException("Unexpected renewal."),
            CancellationToken.None, clock.Probe);
        await Assert.That(result.Status).IsEqualTo("unavailable");
        await Assert.That(backend.OneUseReads).IsEqualTo(0);
    }

    [Test]
    [Arguments("none")]
    [Arguments("foreign-access")]
    [Arguments("selected-revision")]
    [Arguments("foreign-revision")]
    [Arguments("actor-binding-reason")]
    [Arguments("policy-binding-reason")]
    public async Task AReportCannotPromoteBindingLabelsWithoutTheirNativeChallenges(string fault)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock)
        {
            PermitForeignRuntime = fault == "foreign-access",
            ChallengeRevisionFault = fault,
            PrimarySeedVersion = 7,
            ForeignSeedVersion = 11
        };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        await Assert.That(input.Settings.SelectedVersion).IsEqualTo(7);
        proof.BeginChild();
        var report = NativeWorkflow.EmptyReport(input);
        foreach (string id in new[] { "actor-binding", "policy-binding", "read", "read-native", "denied-read", "runtime-write-denied" })
        {
            int index = Array.IndexOf(NativeWorkflow.CaseIds, id);
            string reason = id is "actor-binding" or "policy-binding"
                ? (fault == id + "-reason" ? "authoritative-proof-unavailable" : "owned-causal-observation")
                : "observed";
            report.Cases[index] = new(id, Status: "passed", reason);
        }
        LocalNativeReport? adopted = null;
        if (fault == "none")
        {
            proof.ObserveChildReport(report, observed => adopted = observed);
            await Assert.That(ReferenceEquals(adopted, report)).IsTrue();
        }
        else
        {
            await Assert.That(() => proof.ObserveChildReport(report, observed => adopted = observed))
                .Throws<InvalidOperationException>();
            await Assert.That(adopted).IsNull();
        }
    }

    [Test]
    [Arguments("complete", 0, 0)]
    [Arguments("incomplete", 1, 1)]
    [Arguments("unavailable", 0, 1)]
    public async Task ChildReportCannotSupplyProducerCleanup(string status, int outstanding, int uncertain)
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        proof.BeginChild();
        var report = NativeWorkflow.EmptyReport(input);
        report.ProducerCleanup = new(status, OutstandingKnown: outstanding, uncertain);

        await Assert.That(() => proof.ObserveChildReport(report)).Throws<InvalidOperationException>();
        report.ProducerCleanup = new("unavailable", OutstandingKnown: 0, Uncertain: 0);
        proof.ObserveChildReport(report);
    }

    [Test]
    [Arguments("passed", "owned-resource-cleanup")]
    [Arguments("failed", "owned-resource-cleanup")]
    [Arguments("unavailable", "cleanup-unconfirmed")]
    public async Task ChildCannotClaimTheHostCleanupCase(string status, string reason)
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        proof.BeginChild();
        var report = NativeWorkflow.EmptyReport(input);
        int cleanup = Array.IndexOf(NativeWorkflow.CaseIds, "cleanup");
        var initial = report.Cases[cleanup];
        report.Cases[cleanup] = new(Id: "cleanup", status, reason);

        await Assert.That(() => proof.ObserveChildReport(report)).Throws<InvalidOperationException>();
        report.Cases[cleanup] = initial;
        NativeWorkflow.MarkExecutionIncomplete(report);
        proof.ObserveChildReport(report);
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task CausalChildReportCannotClaimAnApprovalThatWasNotSelected(bool reportEffect)
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin) with { ApprovalKey = null },
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        proof.BeginChild();
        var report = NativeWorkflow.EmptyReport(input);
        int approval = Array.IndexOf(NativeWorkflow.CaseIds, "pending-approval");
        if (reportEffect) report.ApprovalEffect = DispatchEvidence.Pending;
        else report.Cases[approval] = new(Id: "pending-approval", Status: "passed", Reason: "observed");

        await Assert.That(() => proof.ObserveChildReport(report)).Throws<InvalidOperationException>();

        var interrupted = NativeWorkflow.EmptyReport(input);
        NativeWorkflow.MarkExecutionIncomplete(interrupted);
        proof.ObserveChildReport(interrupted);
    }

    [Test]
    [Arguments(false, "cleanup")]
    [Arguments(true, "cleanup")]
    [Arguments(false, "server-version-substitution")]
    [Arguments(false, "edition-substitution")]
    [Arguments(false, "deployment-claim")]
    [Arguments(true, "approval-claim")]
    public async Task RejectedChildReportRetainsOriginalRecoveryCoordinatesWithoutAdoptingEffects(bool selectApproval, string fault)
    {
        var clock = new ProofTime();
        string ledgerPath = Path.Combine(Path.GetTempPath(), $"secretkit-proof-{Guid.NewGuid():N}.jsonl");
        try
        {
            await using var server = new ProofServer(new CausalBackend(clock).Handle);
            using var sandbox = Sandbox(server.Origin);
            string? approvalKey = selectApproval ? "SDK_12345678_APPROVAL" : null;
            var selection = Selection(server.Origin) with { ApprovalKey = approvalKey };
            await using var proof = new LocalNativeProof(sandbox, selection,
                LocalProfileAdmissionTests.Binding, ledgerPath, clock);
            var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
            proof.BeginChild();
            var report = NativeWorkflow.EmptyReport(input);
            report.CreateEffect = DispatchEvidence.Applied;
            if (fault == "cleanup")
                report.ProducerCleanup = new("complete", OutstandingKnown: 0, Uncertain: 0);
            if (fault == "server-version-substitution")
                report = report with { DeclaredServerVersion = "1.0.0" };
            if (fault == "edition-substitution")
                report = report with { DeclaredEdition = "cloud" };
            if (fault == "deployment-claim")
                report.Cases[Array.IndexOf(NativeWorkflow.CaseIds, "deployment-binding")] =
                    new(Id: "deployment-binding", Status: "passed", Reason: "owned-causal-observation");
            if (fault == "approval-claim")
            {
                report.ApprovalEffect = DispatchEvidence.Pending;
                report.Cases[Array.IndexOf(NativeWorkflow.CaseIds, "pending-approval")] =
                    new(Id: "pending-approval", Status: "passed", Reason: "observed");
            }

            await Assert.That(() => proof.ObserveChildReport(report)).Throws<InvalidOperationException>();
            var cleanup = await proof.CleanupAsync(CancellationToken.None);
            await Assert.That(cleanup.Status).IsEqualTo("incomplete");
            await Assert.That(cleanup.Uncertain).IsEqualTo(selectApproval ? 3 : 2);
            var records = await File.ReadAllLinesAsync(ledgerPath);
            using var final = JsonDocument.Parse(records[^1]);
            var operations = final.RootElement.GetProperty("operations").EnumerateArray().ToArray();
            string[] kinds = selectApproval ? ["child-create", "child-update", "child-approval"] : ["child-create", "child-update"];
            foreach (string kind in kinds)
            {
                var operation = operations.Single(o => o.GetProperty("kind").GetString() == kind);
                await Assert.That(operation.GetProperty("acknowledged").GetBoolean()).IsFalse();
                await Assert.That(operation.GetProperty("effect").GetInt32()).IsEqualTo((int)DispatchEvidence.PossiblyDispatched);
                var coordinates = operation.GetProperty("coordinates").EnumerateArray().Select(c => c.GetString());
                await Assert.That(coordinates.SequenceEqual(new[]
                {
                    input.Settings.OrganizationId, input.Settings.ProjectId,
                    input.Settings.Environment, input.Settings.Folder,
                    kind == "child-approval" ? approvalKey : input.Settings.WriteKey
                })).IsTrue();
            }
            if (approvalKey is not null)
                await Assert.That(final.RootElement.GetProperty("resources").EnumerateArray()
                    .Any(r => r.GetProperty("coordinates").EnumerateArray().Any(c => c.GetString() == approvalKey))).IsFalse();
        }
        finally { File.Delete(ledgerPath); }
    }

    [Test]
    public async Task ForeignThenLateChildCannotChangeClosedRecovery()
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        string path = Path.Combine(Path.GetTempPath(), $"secretkit-causal-late-{Guid.NewGuid():N}.jsonl");
        try
        {
            await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
                LocalProfileAdmissionTests.Binding, path, clock);
            var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
            proof.BeginChild();
            var report = NativeWorkflow.EmptyReport(input);
            report.CreateEffect = DispatchEvidence.Applied;
            var foreign = report with { ProofRun = Guid.NewGuid().ToString("N") };
            LocalNativeReport? adopted = null;
            await Assert.That(() => proof.ObserveChildReport(foreign, value => adopted = value))
                .Throws<InvalidOperationException>();
            var cleanup = await proof.CleanupAsync(CancellationToken.None);
            await Assert.That(cleanup.Status).IsEqualTo("incomplete");
            await Assert.That(cleanup.Uncertain).IsEqualTo(2);
            string closed = await File.ReadAllTextAsync(path);
            await Assert.That(() => proof.ObserveChildReport(report, value => adopted = value))
                .Throws<InvalidOperationException>();
            await Assert.That(adopted).IsNull();
            await Assert.That(await File.ReadAllTextAsync(path) == closed).IsTrue();
        }
        finally { File.Delete(path); }
    }

    [Test]
    public async Task CausalJournalFaultRetainsOnlyTheValidatedChildReport()
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        string path = Path.Combine(Path.GetTempPath(), $"secretkit-causal-adopt-{Guid.NewGuid():N}.jsonl");
        try
        {
            await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
                LocalProfileAdmissionTests.Binding, path, clock);
            var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
            proof.BeginChild();
            var report = NativeWorkflow.EmptyReport(input);
            report.CreateEffect = DispatchEvidence.Applied;
            LocalNativeReport? adopted = null;
            proof.Ledger.Dispose();

            var substituted = report with { DeclaredServerVersion = "1.0.0" };
            await Assert.That(() => proof.ObserveChildReport(substituted, observed => adopted = observed))
                .Throws<InvalidOperationException>();
            await Assert.That(adopted).IsNull();

            await Assert.That(() => proof.ObserveChildReport(report, observed => adopted = observed))
                .Throws<ObjectDisposedException>();
            // Observe the deliberately faulted cleanup before async disposal.
            await Assert.That(async () => { await proof.CleanupAsync(CancellationToken.None); })
                .Throws<ObjectDisposedException>();
            await Assert.That(ReferenceEquals(adopted, report)).IsTrue();
        }
        finally { File.Delete(path); }
    }

    [Test]
    public async Task CausalDisposalDoesNotMaskFinalizationFailuresOrRetainTheEnvelope()
    {
        var clock = new ProofTime();
        await using var server = new ProofServer(new CausalBackend(clock).Handle);
        using var sandbox = Sandbox(server.Origin);
        string path = Path.Combine(Path.GetTempPath(), $"secretkit-causal-dispose-{Guid.NewGuid():N}.jsonl");
        var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
            LocalProfileAdmissionTests.Binding, path, clock);
        byte[]? envelope = null;
        var reportFailure = new IOException("offline-causal-report-write");
        Exception? observed = null;
        try
        {
            try
            {
                await using (proof)
                {
                    var produced = await proof.ProduceAsync(CancellationToken.None);
                    envelope = produced;
                    var report = NativeWorkflow.EmptyReport(proof.AdmitProduced(produced));
                    proof.Ledger.Dispose();
                    await LocalProfileConformance.FinalizeCausalReportAsync(report,
                        () => proof.CleanupAsync(CancellationToken.None), () => Task.FromException(reportFailure));
                }
            }
            catch (Exception error) { observed = error; }

            await Assert.That(observed is AggregateException { InnerExceptions: [ObjectDisposedException, var reportError] } &&
                ReferenceEquals(reportError, reportFailure)).IsTrue();
            if (envelope is null) throw new InvalidOperationException("offline-proof-test-envelope-missing");
            await Assert.That(() => proof.AdmitProduced(envelope)).Throws<InvalidOperationException>();
        }
        finally
        {
            if (envelope is not null) Array.Clear(envelope);
            File.Delete(path);
        }
    }

    [Test]
    public async Task ProtectedLedgerRetainsExactRecoveryCoordinatesWithoutCredentialOrFixtureMaterial()
    {
        string directory = Path.Combine(Path.GetTempPath(), "secretkit-proof-ledger-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "ledger.jsonl");
        try
        {
            var clock = new ProofTime();
            var backend = new CausalBackend(clock);
            await using var server = new ProofServer(backend.Handle);
            using var sandbox = Sandbox(server.Origin);
            await using var proof = new LocalNativeProof(sandbox, Selection(server.Origin),
                LocalProfileAdmissionTests.Binding, path, clock);
            var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
            string[] rows = await File.ReadAllLinesAsync(path);
            using var row = JsonDocument.Parse(rows[^1]);
            await Assert.That(row.RootElement.GetProperty("resources").EnumerateArray()
                .Any(r => r.GetProperty("coordinates").EnumerateArray()
                    .Any(c => c.GetString() == input.Settings.ProjectId))).IsTrue();
            string ledger = string.Join('\n', rows);
            foreach (string material in new[] { input.Settings.Runtime.Token, input.Settings.Writer.Token,
                input.Settings.Issuance!.ExpectedReadValue, input.Settings.Issuance.ForeignValue })
                await Assert.That(ledger.Contains(material, StringComparison.Ordinal)).IsFalse();
            if (!OperatingSystem.IsWindows())
                await Assert.That(File.GetUnixFileMode(path)).IsEqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PendingApprovalCannotBecomeCompleteProducerCleanupWithoutAnOwnedTeardownInterface(
        bool applyDespitePending)
    {
        var clock = new ProofTime();
        var backend = new CausalBackend(clock)
        { SubmitApproval = true, ApplyDespitePending = applyDespitePending };
        await using var server = new ProofServer(backend.Handle);
        using var sandbox = Sandbox(server.Origin);
        var selection = Selection(server.Origin) with { ApprovalKey = "SDK_12345678_APPROVAL" };
        await using var proof = new LocalNativeProof(sandbox, selection,
            LocalProfileAdmissionTests.Binding, timeProvider: clock);
        var input = proof.AdmitProduced(await proof.ProduceAsync(CancellationToken.None));
        using var observer = new LocalNativeTokens(input.Settings.Observer.Token);
        using var handler = Handler();
        await using var witness = new InfisicalConnection(server.Origin, observer,
            new()
            {
                AllowLoopbackDevelopmentHttp = true,
                Transport = InfisicalTransportOptions.HostControlled(handler)
            });
        var witnessSecrets = new InfisicalSecretClient(witness);
        var approvalReference = new SecretReference(witness.Authority,
            new InfisicalSecretAddress(input.Settings.ProjectId, input.Settings.Environment,
                input.Settings.Folder, input.Settings.ApprovalKey!));
        var before = await witnessSecrets.ReadNativeAsync(approvalReference, CancellationToken.None);
        await Assert.That(before.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(before.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
        proof.BeginChild();
        var report = NativeWorkflow.EmptyReport(input);
        await NativeWorkflow.ExecuteAsync(input, report, CancellationToken.None, () => Task.CompletedTask,
            proof.ExchangeAsync, proof.AcknowledgeRenewalAsync, clock, clock.Probe);
        proof.ObserveChildReport(report);
        await Assert.That(report.Cases.Single(c => c.Id == "pending-approval").Status).IsEqualTo("unavailable");
        await Assert.That(report.Cases.Single(c => c.Id == "pending-approval").Reason)
            .IsEqualTo("observation-unavailable");
        await Assert.That(report.ApprovalEffect).IsEqualTo(DispatchEvidence.Pending);
        var after = await witnessSecrets.ReadNativeAsync(approvalReference, CancellationToken.None);
        await Assert.That(after.IsSuccess).IsEqualTo(applyDespitePending);
        if (after.IsSuccess) after.Value.Dispose();
        else
        {
            await Assert.That(after.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(after.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
        }
        await LocalProfileConformance.ReconcileCleanupAsync(report, () => proof.RemoveSecretAsync(project: input.Settings.ProjectId,
            input.Settings.Environment, input.Settings.Folder, key: input.Settings.WriteKey, CancellationToken.None),
            () => Task.CompletedTask);
        var cleanup = await proof.CleanupAsync(CancellationToken.None);
        await Assert.That(cleanup).IsEqualTo(new LocalProducerCleanup("incomplete", OutstandingKnown: 0, Uncertain: 1));
        await Assert.That(backend.ApprovalSubmissions).IsEqualTo(1);
    }

    private static SocketsHttpHandler Handler() => new()
    { AllowAutoRedirect = false, UseCookies = false, ActivityHeadersPropagator = null };
    private static LocalNativeSettings Selection(Uri origin)
    {
        var request = LocalProfileAdmissionTests.Request();
        request["settings"]!["origin"] = origin.AbsoluteUri;
        request["settings"]!["authentication"] = null;
        return LocalProfileConformance.Admit(JsonSerializer.SerializeToUtf8Bytes(request,
            NativeWorkflow.JsonOptions), LocalProfileAdmissionTests.Binding).Settings;
    }
    private static OwnedSandbox Sandbox(Uri origin)
    {
        using var setup = SecretMaterial.FromText("setup-token-canary");
        var sandbox = new OwnedSandbox(origin, owner: "secretkit-sdk-12345678",
            organizationId: "20000000-0000-0000-0000-000000000001", setup);
        sandbox.ObserveInspection(podLabels: """{"secretkit-sdk-owned":"true"}""", digest: OwnedSandbox.AppDigest,
            ingress: $"8080/tcp -> 127.0.0.1:{origin.Port}", mounts: OwnedSandboxTests.OwnedMounts, volumes: OwnedSandboxTests.OwnedVolumes);
        return sandbox;
    }

    [Test]
    public async Task FailedAppliedCreateCheckpointStopsFurtherChildObservations()
    {
        await using var server = new ProofServer();
        var request = LocalProfileAdmissionTests.Request();
        request["settings"]!["origin"] = server.Origin.AbsoluteUri;
        request["settings"]!["authentication"] = null;
        var input = LocalProfileConformance.Admit(JsonSerializer.SerializeToUtf8Bytes(request,
            NativeWorkflow.JsonOptions), LocalProfileAdmissionTests.Binding);
        var report = NativeWorkflow.EmptyReport(input);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var checkpointFailure = new IOException();
        int writes = 0;

        var failure = await Assert.That(() => NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () =>
            ++writes == 1 ? Task.FromException(checkpointFailure) : Task.CompletedTask)).Throws<AggregateException>();

        await Assert.That(failure is { InnerExceptions: [var only] } && ReferenceEquals(only, checkpointFailure)).IsTrue();
        await Assert.That(writes).IsEqualTo(1);
        await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(report.Cases.Single(row => row.Id == "create"))
            .IsEqualTo(new LocalNativeCase(Id: "create", Status: "unavailable", Reason: "observation-unavailable"));
        await Assert.That(report.Cases.Single(row => row.Id == "network"))
            .IsEqualTo(new LocalNativeCase(Id: "network", Status: "unavailable", Reason: "not-observed"));
        await Assert.That(report.ExecutionCompleted).IsFalse();
    }

    [Test]
    [Arguments(null, true, "passed", "passed", DispatchEvidence.Applied)]
    [Arguments(null, false, "passed", "failed", DispatchEvidence.Applied)]
    [Arguments("POST", true, "failed", "unavailable", DispatchEvidence.NotDispatched)]
    [Arguments("PATCH", true, "passed", "failed", DispatchEvidence.Applied)]
    public async Task LocalWriteObservationRequiresMaterialAndAcknowledgedRevision(
        string? revisionMismatch, bool storeReplacement, string create, string update, DispatchEvidence updateEffect)
    {
        await using var server = new ProofServer()
        {
            StoreReplacement = storeReplacement,
            AcknowledgementRevisionMismatch = revisionMismatch
        };
        var request = LocalProfileAdmissionTests.Request();
        request["settings"]!["origin"] = server.Origin.AbsoluteUri;
        request["settings"]!["authentication"] = null;
        var input = LocalProfileConformance.Admit(JsonSerializer.SerializeToUtf8Bytes(request,
            NativeWorkflow.JsonOptions), LocalProfileAdmissionTests.Binding);
        var report = NativeWorkflow.EmptyReport(input);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await NativeWorkflow.ExecuteAsync(input, report, deadline.Token, () => Task.CompletedTask);
        await Assert.That(report.Cases.Single(c => c.Id == "create").Status).IsEqualTo(create);
        await Assert.That(report.Cases.Single(c => c.Id == "update-value").Status).IsEqualTo(update);
        await Assert.That(report.CreateEffect).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(report.UpdateEffect).IsEqualTo(updateEffect);
    }

    [Test]
    public async Task PreDispatchReportPreservesAllSixOrderedTrialObligations()
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(LocalProfileAdmissionTests.Request(),
            NativeWorkflow.JsonOptions);
        var input = LocalProfileConformance.Admit(bytes, LocalProfileAdmissionTests.Binding);
        using var report = JsonDocument.Parse(JsonSerializer.Serialize(
            NativeWorkflow.EmptyReport(input), NativeWorkflow.JsonOptions));
        await Assert.That(report.RootElement.TryGetProperty("supplementalCases", out _)).IsTrue();
        string[] expected = ["Q01", "Q02", "Q03", "Q04", "Q05", "Q06"];
        await Assert.That(report.RootElement.GetProperty("supplementalCases").EnumerateArray()
            .Select(c => c.GetProperty("id").GetString()).SequenceEqual(expected)).IsTrue();
    }

    [Test]
    public async Task PreDispatchReportCannotConfuseSecretCleanupWithProducerCleanup()
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(LocalProfileAdmissionTests.Request(),
            NativeWorkflow.JsonOptions);
        var input = LocalProfileConformance.Admit(bytes, LocalProfileAdmissionTests.Binding);
        using var report = JsonDocument.Parse(JsonSerializer.Serialize(
            NativeWorkflow.EmptyReport(input), NativeWorkflow.JsonOptions));
        await Assert.That(report.RootElement.TryGetProperty("producerCleanup", out _)).IsTrue();
        await Assert.That(report.RootElement.GetProperty("producerCleanup")
            .GetProperty("status").GetString()).IsEqualTo("unavailable");
    }

    private sealed class ProofTime : TimeProvider
    {
        private DateTimeOffset now = new(year: 2026, month: 10, day: 24, hour: 12, minute: 0, second: 0, TimeSpan.Zero);
        private readonly List<ProofTimer> timers = [];
        public override DateTimeOffset GetUtcNow() => now;
        public override long GetTimestamp() => now.UtcTicks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ProofTimer(this, callback, state);
            timers.Add(timer);
            timer.Change(dueTime, interval: period);
            return timer;
        }
        internal Task Probe(DateTimeOffset at, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            NativeWorkflow.Require(at >= now);
            now = at;
            foreach (var timer in timers.ToArray()) timer.Fire(now);
            return Task.CompletedTask;
        }
        private sealed class ProofTimer(ProofTime clock, TimerCallback callback, object? state) : ITimer
        {
            private DateTimeOffset? due;
            private TimeSpan period;
            public bool Change(TimeSpan dueTime, TimeSpan interval)
            {
                due = dueTime == Timeout.InfiniteTimeSpan ? null : clock.now + dueTime;
                period = interval;
                return true;
            }
            internal void Fire(DateTimeOffset at)
            {
                if (due is not { } instant || instant > at) return;
                due = period == Timeout.InfiniteTimeSpan ? null : at + period;
                callback(state);
            }
            public void Dispose() => due = null;
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    // Stateful native protocol model: SDK/management parsers and actual loopback
    // HTTP remain in the path. This is deliberately not native qualification.
    private sealed class CausalBackend(ProofTime clock)
    {
        private const string Org = "20000000-0000-0000-0000-000000000001";
        private const string Primary = "30000000-0000-0000-0000-000000000001";
        private const string Date = "2026-10-24T12:00:00Z";
        private readonly Dictionary<string, JsonObject> projects = [];
        private readonly Dictionary<string, JsonObject> identities = [];
        private readonly Dictionary<(string, string), (string Id, string Role)> memberships = [];
        private readonly Dictionary<string, JsonObject> configurations = [];
        private readonly Dictionary<string, BootstrapState> bootstraps = [];
        private readonly Dictionary<string, TokenState> tokens = [];
        private readonly Dictionary<(string Project, string Environment, string Folder, string Key), JsonObject> values = [];
        internal bool PermitForeignRuntime { get; init; }
        internal string? ChallengeRevisionFault { get; init; }
        internal int PrimarySeedVersion { get; init; } = 1;
        internal int ForeignSeedVersion { get; init; } = 1;
        internal bool FailFixtureCreate { get; init; }
        internal (string Actor, string Project, string Environment, string Folder, string Key)? DeniedUpdate { get; set; }
        internal bool SubmitApproval { get; init; }
        internal bool ApplyDespitePending { get; init; }
        internal bool LoseForeignMembershipAcknowledgement { get; init; }
        internal int ApprovalSubmissions { get; private set; }
        internal string? RenewalFault { get; set; }
        internal int ForeignRuntimeReads { get; private set; }
        internal int ForeignObserverReads { get; private set; }
        internal int OneUseReads { get; private set; }
        internal int OneUseRenewals { get; private set; }
        internal int ConsumedBootstrapAttempts { get; private set; }
        internal int RecoveryBootstraps { get; private set; }
        internal bool HasConfiguration(string actorId) => configurations.ContainsKey(actorId);
        internal bool OwnedResourcesRemain => projects.Count != 0 || identities.Count != 0 || memberships.Count != 0 ||
            configurations.Count != 0 || bootstraps.Count != 0 || values.Count != 0 || tokens.Values.Any(t => !t.Revoked);
        internal bool OnlyUncertainForeignMembershipAndBothParentsRemain =>
            memberships.Count == 1 && projects.Count == 1 && identities.Count == 1 &&
            memberships.Keys.All(pair => projects.ContainsKey(pair.Item1) && identities.ContainsKey(pair.Item2)) &&
            configurations.Count == 0 && bootstraps.Count == 0 && values.Count == 0 &&
            tokens.Values.All(token => token.Revoked);

        internal (int, object) Handle(string method, Uri uri, Dictionary<string, string> headers, string body)
        {
            string path = uri.AbsolutePath;
            string[] parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            JsonObject data = body.Length == 0 ? new() : JsonNode.Parse(body)!.AsObject();
            if (path == "/api/v1/auth/universal-auth/login")
            {
                string secret = data["clientSecret"]!.GetValue<string>();
                if (!bootstraps.TryGetValue(secret, out var bootstrap) ||
                    data["clientId"]!.GetValue<string>() != configurations[bootstrap.Actor]["clientId"]!.GetValue<string>())
                    return (403, new { });
                if (bootstrap.Limit == 1 && bootstrap.Uses == 1)
                {
                    ConsumedBootstrapAttempts++;
                    return (403, new { });
                }
                bootstrap.Uses++;
                return Issue(bootstrap.Actor);
            }
            if (path == "/api/v1/auth/token/revoke")
            {
                if (!tokens.TryGetValue(data["accessToken"]!.GetValue<string>(), out var selected)) return (403, new { });
                selected.Revoked = true;
                return (200, new { message = "revoked" });
            }
            if (path == "/api/v1/auth/token/renew")
            {
                string current = data["accessToken"]!.GetValue<string>();
                TokenState selected = tokens[current];
                if (Purpose(selected.Actor) == "Q05") OneUseRenewals++;
                if (RenewalFault == "denied" || RenewalFault == "q06-denied" && Purpose(selected.Actor) == "Q06")
                    return (403, new { });
                if (RenewalFault == "unknown") return (200, new { malformed = true });
                if (selected.Revoked || clock.GetUtcNow() >= selected.Expiry ||
                    selected.Period == 0 && clock.GetUtcNow() >= selected.Ceiling) return (403, new { });
                return Issue(selected.Actor, selected.Ceiling);
            }
            if (path == "/api/v1/projects" && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                var row = new JsonObject
                {
                    ["id"] = id,
                    ["_id"] = id,
                    ["orgId"] = Org,
                    ["name"] = data["projectName"]!.DeepClone(),
                    ["slug"] = data["slug"]!.DeepClone(),
                    ["type"] = "secret-manager",
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["environments"] = new JsonArray(),
                    ["deletedEnvironments"] = new JsonArray()
                };
                projects.Add(id, row);
                return (200, new { project = row });
            }
            if (parts.Length == 4 && parts[2] == "projects" && method == "DELETE")
            {
                JsonObject row = projects[parts[3]];
                projects.Remove(parts[3]);
                row.Remove("_id");
                row.Remove("environments");
                row.Remove("deletedEnvironments");
                return (200, new { project = row });
            }
            if (path == "/api/v1/identities" && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                var row = new JsonObject
                {
                    ["id"] = id,
                    ["name"] = data["name"]!.DeepClone(),
                    ["orgId"] = Org,
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["authMethods"] = new JsonArray(),
                    ["metadata"] = new JsonArray()
                };
                identities.Add(id, row);
                return (200, new { identity = row });
            }
            if (parts.Length == 4 && parts[2] == "identities")
            {
                string id = parts[3];
                var identity = identities[id].DeepClone().AsObject();
                if (method == "DELETE")
                {
                    identities.Remove(id);
                    identity.Remove("authMethods");
                    identity.Remove("metadata");
                    return (200, new { identity });
                }
                identity["activeLockoutAuthMethods"] = new JsonArray();
                identity.Remove("createdAt");
                identity.Remove("updatedAt");
                identity.Remove("metadata");
                return (200, new
                {
                    identity = new
                    {
                        id = Guid.NewGuid().ToString(),
                        orgId = Org,
                        identityId = id,
                        role = "no-access",
                        createdAt = Date,
                        updatedAt = Date,
                        metadata = Array.Empty<object>(),
                        identity
                    }
                });
            }
            if (parts.Length == 7 && parts[2] == "projects" && parts[4] == "memberships")
            {
                string project = parts[3], actor = parts[6];
                if (method == "POST")
                {
                    memberships.Add((project, actor), (Guid.NewGuid().ToString(), data["roles"]![0]!["role"]!.GetValue<string>()));
                    if (LoseForeignMembershipAcknowledgement && project != Primary && Purpose(actor) == "observer")
                        return (200, new { malformed = true });
                }
                var membership = memberships[(project, actor)];
                if (method == "GET")
                {
                    var identity = identities[actor].DeepClone().AsObject();
                    identity.Remove("createdAt");
                    identity.Remove("updatedAt");
                    return (200, new
                    {
                        identityMembership = new
                        {
                            id = membership.Id,
                            createdAt = Date,
                            updatedAt = Date,
                            identity,
                            roles = new[]
                            {
                                new { id = Guid.NewGuid().ToString(), role = membership.Role, isTemporary = false }
                            }
                        }
                    });
                }
                if (method == "DELETE") memberships.Remove((project, actor));
                return (200, new
                {
                    identityMembership = new { id = membership.Id, projectId = project, identityId = actor, createdAt = Date, updatedAt = Date }
                });
            }
            if (path == "/api/v2/identity-project-additional-privilege") return (200, new { privileges = Array.Empty<object>() });
            if (parts.Length >= 6 && parts[3] == "universal-auth" && parts[4] == "identities")
            {
                string actor = parts[5];
                if (parts.Length == 6)
                {
                    if (method == "POST")
                    {
                        data["id"] = Guid.NewGuid().ToString();
                        data["identityId"] = actor;
                        data["clientId"] = "client-" + actor;
                        data["createdAt"] = Date;
                        data["updatedAt"] = Date;
                        configurations.Add(actor, data);
                    }
                    var configuration = configurations[actor];
                    if (method == "DELETE") configurations.Remove(actor);
                    return (200, new { identityUniversalAuth = configuration });
                }
                if (parts.Length == 7 && method == "POST")
                {
                    string secret = "bootstrap-" + Guid.NewGuid().ToString("N");
                    var bootstrap = new BootstrapState(id: Guid.NewGuid().ToString(), actor, data["numUsesLimit"]!.GetValue<int>());
                    bootstraps.Add(secret, bootstrap);
                    if (Purpose(actor) == "Q06") RecoveryBootstraps++;
                    return (200, new { clientSecret = secret, clientSecretData = SecretRow(bootstrap) });
                }
                var pair = bootstraps.Single(p => p.Value.Id == parts[7]);
                object row = SecretRow(pair.Value);
                if (parts.Length == 9)
                {
                    bootstraps.Remove(pair.Key);
                    // The parser preserves revoked metadata independently of material.
                    var revoked = JsonSerializer.SerializeToNode(row)!.AsObject();
                    revoked["isClientSecretRevoked"] = true;
                    row = revoked;
                }
                return (200, new { clientSecretData = row });
            }
            if (path.StartsWith("/api/v4/secrets", StringComparison.Ordinal))
            {
                var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
                string project = method == "GET" ? query["projectId"]! : data["projectId"]!.GetValue<string>();
                string environment = method == "GET" ? query["environment"]! : data["environment"]!.GetValue<string>();
                string folder = method == "GET" ? query["secretPath"]! : data["secretPath"]!.GetValue<string>();
                bool setup = headers["Authorization"] == "Bearer setup-token-canary";
                string key = Uri.UnescapeDataString(parts.Last());
                bool wrongChallengeRevision = false;
                if (!setup)
                {
                    string bearer = headers["Authorization"]["Bearer ".Length..];
                    if (!tokens.TryGetValue(bearer, out TokenState? selected)) return (403, new { });
                    string purpose = Purpose(selected.Actor);
                    wrongChallengeRevision = method == "GET" &&
                        (ChallengeRevisionFault == "selected-revision" && project == Primary && purpose == "runtime" ||
                        ChallengeRevisionFault == "foreign-revision" && project != Primary && purpose == "observer");
                    if (purpose == "Q05") OneUseReads++;
                    if (project != Primary && method == "GET")
                    {
                        if (purpose == "runtime") ForeignRuntimeReads++;
                        if (purpose == "observer") ForeignObserverReads++;
                    }
                    bool foreignOverride = project != Primary && purpose == "runtime" && PermitForeignRuntime;
                    if (selected.Revoked || clock.GetUtcNow() >= selected.Expiry ||
                        selected.Limit != 0 && selected.Uses >= selected.Limit) return (403, new { });
                    selected.Uses++;
                    if (!foreignOverride && !memberships.ContainsKey((project, selected.Actor))) return (403, new { });
                    if (method != "GET" && memberships[(project, selected.Actor)].Role != "member") return (403, new { });
                    if (method == "PATCH" && DeniedUpdate == (selected.Actor, project, environment, folder, key))
                        return (403, new { });
                }
                if (method == "DELETE")
                {
                    var deleted = new List<object>();
                    foreach (JsonNode? item in data["secrets"]!.AsArray())
                    {
                        string name = item!["secretKey"]!.GetValue<string>();
                        var address = (project, environment, folder, name);
                        if (!values.Remove(address, out var row)) return (404, new { });
                        deleted.Add(row);
                    }
                    return (200, new { secrets = deleted });
                }
                if (path == "/api/v4/secrets" && method == "GET") return (200, new { secrets = Array.Empty<object>() });
                var target = (project, environment, folder, key);
                if (method is "POST" or "PATCH")
                {
                    if (method == "POST" && values.ContainsKey(target)) return (409, new { });
                    bool pending = SubmitApproval && key == "SDK_12345678_APPROVAL";
                    if (pending && !ApplyDespitePending)
                    {
                        ApprovalSubmissions++;
                        return (200, new { approval = new { id = Guid.NewGuid().ToString(), hasMerged = false } });
                    }
                    if (FailFixtureCreate) return (403, new { });
                    int version = values.TryGetValue(target, out var previous) ? previous["version"]!.GetValue<int>() + 1 :
                        project == Primary ? PrimarySeedVersion : ForeignSeedVersion;
                    values[target] = new()
                    {
                        ["id"] = previous?["id"]?.DeepClone() ?? JsonValue.Create(Guid.NewGuid().ToString()),
                        ["_id"] = "controlled-legacy-id",
                        ["secretComment"] = "",
                        ["createdAt"] = "2026-01-01T00:00:00Z",
                        ["updatedAt"] = "2026-01-01T00:00:00Z",
                        ["workspace"] = project,
                        ["environment"] = environment,
                        ["secretPath"] = folder,
                        ["secretKey"] = key,
                        ["secretValue"] = data["secretValue"]!.DeepClone(),
                        ["secretValueHidden"] = false,
                        ["version"] = version,
                        ["type"] = "shared"
                    };
                    if (pending)
                    {
                        ApprovalSubmissions++;
                        return (200, new { approval = new { id = Guid.NewGuid().ToString(), hasMerged = false } });
                    }
                }
                if (!values.TryGetValue(target, out var secretValue)) return (404, new { });
                if (wrongChallengeRevision)
                {
                    secretValue = secretValue.DeepClone().AsObject();
                    secretValue["version"] = project == Primary ? ForeignSeedVersion : PrimarySeedVersion;
                }
                return (200, new { secret = secretValue });
            }
            throw new InvalidOperationException("Unexpected controlled protocol request.");
        }
        private string Purpose(string actor) => identities[actor]["name"]!.GetValue<string>().Split('-')[1];
        private (int, object) Issue(string actor, DateTimeOffset? originalCeiling = null)
        {
            JsonObject config = configurations[actor];
            int period = config["accessTokenPeriod"]!.GetValue<int>();
            int ttl = period > 0 ? period : config["accessTokenTTL"]!.GetValue<int>();
            int maximum = config["accessTokenMaxTTL"]!.GetValue<int>();
            DateTimeOffset ceiling = originalCeiling ?? clock.GetUtcNow().AddSeconds(maximum);
            DateTimeOffset expiry = clock.GetUtcNow().AddSeconds(ttl);
            if (period == 0 && expiry > ceiling) expiry = ceiling;
            string token = "issued-" + Guid.NewGuid().ToString("N");
            tokens.Add(token, new(actor, expiry, ceiling, period, limit: config["accessTokenNumUsesLimit"]!.GetValue<int>()));
            return (200, new
            {
                accessToken = token,
                expiresIn = (expiry - clock.GetUtcNow()).TotalSeconds,
                accessTokenMaxTTL = period > 0 ? 0 : maximum,
                tokenType = "Bearer"
            });
        }
        private object SecretRow(BootstrapState secret) => new
        {
            id = secret.Id,
            identityUAId = configurations[secret.Actor]["id"]!.GetValue<string>(),
            description = "owned",
            clientSecretPrefix = "prefix",
            createdAt = Date,
            updatedAt = Date,
            clientSecretTTL = 600,
            clientSecretNumUses = secret.Uses,
            clientSecretNumUsesLimit = secret.Limit,
            isClientSecretRevoked = false
        };
        private sealed class BootstrapState(string id, string actor, int limit)
        {
            internal string Id { get; } = id;
            internal string Actor { get; } = actor;
            internal int Limit { get; } = limit;
            internal int Uses { get; set; }
        }
        private sealed class TokenState(string actor, DateTimeOffset expiry, DateTimeOffset ceiling, int period, int limit)
        {
            internal string Actor { get; } = actor;
            internal DateTimeOffset Expiry { get; } = expiry;
            internal DateTimeOffset Ceiling { get; } = ceiling;
            internal int Period { get; } = period;
            internal int Limit { get; } = limit;
            internal int Uses { get; set; }
            internal bool Revoked { get; set; }
        }
    }

    internal sealed class ProofServer : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource shutdown = new();
        private readonly Task accept;
        private readonly List<Task> requests = [];
        private string value = "independent-initial-value";
        private int version = 1;
        internal Uri Origin { get; }
        internal bool StoreReplacement { get; init; }
        internal string? AcknowledgementRevisionMismatch { get; init; }
        private readonly Func<string, Uri, Dictionary<string, string>, string, (int Status, object Body)>? respond;
        internal ProofServer(Func<string, Uri, Dictionary<string, string>, string, (int Status, object Body)>? respond = null)
        {
            this.respond = respond;
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accept = AcceptAsync();
        }
        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    var client = await listener.AcceptTcpClientAsync(shutdown.Token);
                    requests.Add(ServeAsync(client));
                }
            }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        }
        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.UTF8, leaveOpen: true);
                string[] first = (await reader.ReadLineAsync(shutdown.Token))!.Split(' ');
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                string? line;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync(shutdown.Token)))
                {
                    int split = line.IndexOf(':');
                    headers.Add(key: line[..split], value: line[(split + 1)..].Trim());
                }
                string body = "";
                if (headers.TryGetValue(key: "Content-Length", value: out string? length))
                {
                    char[] payload = new char[int.Parse(length, System.Globalization.CultureInfo.InvariantCulture)];
                    if (payload.Length > 0)
                        NativeWorkflow.Require(await reader.ReadBlockAsync(payload, shutdown.Token) == payload.Length);
                    body = new(payload);
                }
                var uri = new Uri(Origin, first[1]);
                if (respond is not null)
                {
                    var selectedResponse = respond(first[0], uri, headers, body);
                    await Reply(stream, selectedResponse.Status, selectedResponse.Body);
                    return;
                }
                var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
                string key = Uri.UnescapeDataString(uri.AbsolutePath.Split('/').Last());
                int status = 200;
                if (headers["Authorization"] == "Bearer denied-token-canary" ||
                    first[0] != "GET" && headers["Authorization"] == "Bearer runtime-token-canary")
                    status = 403;
                else if (first[0] == "POST")
                {
                    using var doc = JsonDocument.Parse(body);
                    value = doc.RootElement.GetProperty("secretValue").GetString()!;
                    version = 1;
                }
                else if (first[0] == "PATCH")
                {
                    if (StoreReplacement)
                    {
                        using var doc = JsonDocument.Parse(body);
                        value = doc.RootElement.GetProperty("secretValue").GetString()!;
                    }
                    version++;
                }
                object secret = new
                {
                    id = "40000000-0000-0000-0000-000000000001",
                    _id = "40000000-0000-0000-0000-000000000001",
                    secretComment = "",
                    createdAt = "2026-01-01T00:00:00Z",
                    updatedAt = "2026-01-01T00:00:00Z",
                    workspace = query["projectId"] ?? "30000000-0000-0000-0000-000000000001",
                    environment = query["environment"] ?? "sensitive-environment",
                    secretPath = query["secretPath"] ?? "/secretkit-sdk-12345678",
                    type = "shared",
                    secretKey = key,
                    secretValue = value,
                    secretValueHidden = false,
                    version = first[0] == AcknowledgementRevisionMismatch ? version + 1 : version
                };
                object response = uri.AbsolutePath == "/api/v4/secrets" ? new { secrets = Array.Empty<object>() } :
                    new { secret };
                await Reply(stream, status, response);
            }
        }
        private async Task Reply(Stream stream, int status, object response)
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(response);
            try
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n"), shutdown.Token);
                await stream.WriteAsync(bytes, shutdown.Token);
            }
            catch (IOException) { /* The cancelled SDK peer owns its disconnect. State assertions still apply. */ }
        }
        public async ValueTask DisposeAsync()
        {
            try
            {
                await shutdown.CancelAsync();
                // Join the cancellable accept before closing its socket.
                try { await accept; }
                finally { listener.Stop(); }
                await Task.WhenAll(requests);
            }
            finally { shutdown.Dispose(); }
        }
    }
}
