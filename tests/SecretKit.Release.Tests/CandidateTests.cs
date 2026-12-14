using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Release.Tests;

public sealed class CandidateTests
{
    [Test]
    [Arguments(ReleaseProfile.Preview)]
    [Arguments(ReleaseProfile.Complete)]
    public async Task NativeHandoffBindsEveryInstalledFileToTheJobAndCandidate(string policy)
    {
        using var fixture = new ProducerFixture(policy);
        var inputs = Candidate.ReadInputs(fixture.Bundle.Root);
        string binary = Directory.CreateDirectory(Path.Combine(fixture.Observations, "bin")).FullName;
        string config = Path.Combine(binary, "consumer.runtimeconfig.json");
        File.WriteAllText(path: config, contents: "{}");
        string Digest() => TestFixtures.NativeConsumerLauncher.ConsumerDigest(binary, inputs, job: "11");
        string expected = Digest();
        await Assert.That(TestFixtures.NativeConsumerLauncher.ConsumerDigest(binary, inputs, job: "12")).IsNotEqualTo(expected);
        await Assert.That(TestFixtures.NativeConsumerLauncher.ConsumerDigest(binary, inputs with { RunAttempt = 2 }, job: "11"))
            .IsNotEqualTo(expected);
        File.WriteAllText(path: config, contents: "[]");
        await Assert.That(Digest()).IsNotEqualTo(expected);
        File.WriteAllText(path: config, contents: "{}");
        await Assert.That(Digest()).IsEqualTo(expected);
        File.WriteAllText(path: Path.Combine(binary, "extra.dll"), contents: "changed");
        await Assert.That(Digest()).IsNotEqualTo(expected);
    }

    [Test]
    [Arguments("infisical-free-preview")]
    [Arguments("complete-live")]
    public async Task ProposalRequiresAnExactPolicyAndProviderSet(string policy)
    {
        using var fixture = new ProducerFixture();
        ReleaseScope scope = Manifest.Parse<ReleaseScope>(File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, "scope.json")));
        bool preview = policy == "infisical-free-preview";
        JsonObject proposal = JsonSerializer.SerializeToNode(new
        {
            schemaVersion = 2,
            policy,
            version = TestBundle.Version,
            publisher = "publisher",
            owner = "owner",
            providerScopes = preview ? scope.ProviderScopes[..1] : scope.ProviderScopes
        }, Manifest.JsonOptions)!.AsObject();
        string directory = Directory.CreateDirectory(Path.Combine(fixture.Observations, "docs/internal/releases")).FullName;
        CandidateProposal Read(JsonObject value)
        {
            File.WriteAllText(path: Path.Combine(directory, "candidate.json"), contents: value.ToJsonString());
            return Candidate.ReadProposal(fixture.Observations);
        }

        await Assert.That(Read(proposal).ProviderScopes.Length).IsEqualTo(preview ? 1 : 2);
        foreach (string change in new[] { "missing", "unknown", "old-schema", "swapped", "case", "version", "publisher" })
        {
            JsonObject invalid = proposal.DeepClone().AsObject();
            switch (change)
            {
                case "missing": invalid.Remove("policy"); break;
                case "unknown": invalid["policy"] = "local"; break;
                case "old-schema": invalid["schemaVersion"] = 1; break;
                case "swapped": invalid["policy"] = preview ? "complete-live" : "infisical-free-preview"; break;
                case "case": invalid["policy"] = policy.ToUpperInvariant(); break;
                case "version": invalid["version"] = TestBundle.Version + "\n"; break;
                case "publisher": invalid["publisher"] = "publisher\n"; break;
            }
            await Assert.That(() => Read(invalid)).Throws<ReleaseException>();
        }
        proposal["version"] = "1.0.0";
        if (preview) await Assert.That(() => Read(proposal)).Throws<ReleaseException>();
        else await Assert.That(Read(proposal).Version).IsEqualTo("1.0.0");
    }

    [Test]
    [Arguments(ReleaseProfile.Complete, 9)]
    [Arguments(ReleaseProfile.Preview, 5)]
    public async Task SerializedInputsAssembleContentWithoutPostUploadAuthority(string policy, int count)
    {
        using var fixture = new ProducerFixture(policy);
        fixture.Bundle.WriteRun(status: "in_progress", null);
        File.Delete(Path.Combine(fixture.Bundle.OracleRoot, "artifact-metadata.json"));
        Candidate.Assemble(inputsDirectory: fixture.Bundle.Root, independentDirectory: fixture.Bundle.OracleRoot, fixture.PreparationDirectory,
            fixture.Output, fixture.Now);
        Manifest.CheckCandidate(fixture.Output, new IndependentEvidence(fixture.Bundle.OracleRoot));
        ReleaseManifest manifest = Manifest.Parse<ReleaseManifest>(
            File.ReadAllBytes(Path.Combine(fixture.Output, "manifest.json")));
        await Assert.That(manifest.Packages).IsEquivalentTo(fixture.Bundle.Data.Packages);
        await Assert.That(manifest.Policy).IsEqualTo(policy);
        await Assert.That(Directory.GetFiles(path: fixture.Output, searchPattern: "*.nupkg").Length).IsEqualTo(count);
        await Assert.That(File.Exists(Path.Combine(fixture.Output, "artifact-metadata.json"))).IsFalse();
        await Assert.That(File.Exists(Path.Combine(fixture.Output, "evidence-index.json"))).IsFalse();
        await Assert.That(File.Exists(Path.Combine(fixture.Output, "candidate-inputs.json"))).IsFalse();
        Approval approval = fixture.Bundle.Approval with
        {
            ManifestSha256 = Manifest.Hash(File.ReadAllBytes(Path.Combine(fixture.Output, "manifest.json")))
        };
        await Assert.That(() => Manifest.Verify(fixture.Output, approval,
            new IndependentEvidence(fixture.Bundle.OracleRoot))).Throws<ReleaseException>();
    }

    [Test]
    public async Task PreviewReportsRequireTheReviewedObservationForEachCase()
    {
        using var fixture = new ProducerFixture(ReleaseProfile.Preview);
        fixture.WriteNativeObservations();
        MachineReport Measure() => Candidate.Measure(directory: fixture.Bundle.Root, kind: "native-operations",
            platform: "linux-x64-net10.0", 900, fixture.Observations);
        MachineReport report = Measure();
        await Assert.That(report.NativeCases.Length).IsEqualTo(152);
        await Assert.That(report.Prerequisites.Length).IsEqualTo(8);
        var index = Array.FindIndex(report.NativeCases, c => c.ObservationKind == "real-provider");
        report.NativeCases[index] = report.NativeCases[index] with { ObservationKind = "controlled-fault" };
        fixture.WriteObservation("Infisical.json", report);
        await Assert.That(Measure).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("old-attempt")]
    [Arguments("old-source")]
    [Arguments("missing-origin")]
    [Arguments("failed-job")]
    [Arguments("wrong-job")]
    [Arguments("expired-report")]
    [Arguments("short-retention")]
    [Arguments("missing-preparation")]
    [Arguments("unconfirmed-prerequisite")]
    [Arguments("self-review")]
    [Arguments("changed-attestation")]
    public async Task AssemblyRejectsUntrustedOrIncompleteEvidence(string fault)
    {
        using var fixture = new ProducerFixture();
        ReportOrigin origin = fixture.Bundle.Index.Reports[0];
        switch (fault)
        {
            case "old-attempt":
                fixture.Bundle.Index = fixture.Bundle.Index with { RunAttempt = 2 };
                fixture.Bundle.SaveIndex();
                break;
            case "old-source":
                fixture.Bundle.Index = fixture.Bundle.Index with { SourceCommit = new string('b', 40) };
                fixture.Bundle.SaveIndex();
                break;
            case "missing-origin":
                fixture.Bundle.Index = fixture.Bundle.Index with { Reports = fixture.Bundle.Index.Reports[1..] };
                fixture.Bundle.SaveIndex();
                break;
            case "failed-job": fixture.EditOracle($"{origin.JobId}-job.json", n => n["conclusion"] = "failure"); break;
            case "wrong-job": fixture.EditOracle($"{origin.JobId}-job.json", n => n["name"] = "offline"); break;
            case "expired-report": fixture.EditOracle($"{origin.ArtifactId}-artifact.json", n => n["expired"] = true); break;
            case "short-retention":
                fixture.EditOracle($"{origin.ArtifactId}-artifact.json", n => n["expires_at"] = fixture.Now.AddDays(89));
                break;
            case "missing-preparation": File.Delete(Path.Combine(fixture.PreparationDirectory, "preparation.json")); break;
            case "unconfirmed-prerequisite":
                fixture.SavePreparation(fixture.Preparation with
                {
                    Prerequisites = fixture.Preparation.Prerequisites.Select(p => p with { Confirmed = false }).ToArray()
                });
                break;
            case "self-review": fixture.SavePreparation(fixture.Preparation with { Reviewer = fixture.Preparation.Issuer }); break;
            case "changed-attestation":
                fixture.SavePreparation(fixture.Preparation with
                {
                    Attestations = fixture.Preparation.Attestations.Select(a => a with { EvidenceLocator = "other" }).ToArray()
                });
                break;
        }
        await Assert.That(() => Candidate.Assemble(inputsDirectory: fixture.Bundle.Root, independentDirectory: fixture.Bundle.OracleRoot,
            fixture.PreparationDirectory, fixture.Output, fixture.Now)).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("provenance")]
    [Arguments("notices")]
    public async Task ArchiveReportsMeasureOriginalBytesAndSource(string kind)
    {
        using var fixture = new ProducerFixture();
        MachineReport report = Candidate.Measure(directory: fixture.Bundle.Root, kind, platform: "none", 900, fixture.Observations);
        int discovered = kind == "provenance" ? fixture.Bundle.Data.Packages.Length + 1 : 1;
        await Assert.That(report.Discovered).IsEqualTo(discovered);
        await Assert.That(report.Checks.All(c => c.Passed && c.ReasonCode == "observed")).IsTrue();
        await Assert.That(report.NativeCases.Length).IsEqualTo(0);
        await Assert.That(report.Installation).IsNull();
        File.AppendAllText(path: Path.Combine(fixture.Bundle.Root, fixture.Bundle.Data.Packages[0].File), contents: "changed");
        await Assert.That(() => Candidate.Measure(directory: fixture.Bundle.Root, kind, platform: "none", 900,
            fixture.Observations)).Throws<ReleaseException>();
    }

    [Test]
    public async Task PreviewInstallationPreservesEveryVerifiedApplication()
    {
        using var fixture = new ProducerFixture(ReleaseProfile.Preview);
        var observed = new PlatformObservation(1, Purpose: "installed-platform-observation", TestBundle.Version,
            SourceCommit: TestBundle.Commit, OperatingSystem: "linux", Architecture: "x64", Framework: "net10.0",
            RuntimeVersion: "10.0.0", SdkVersion: "10.0.404", ProcessExitCode: 0, ProjectReferences: 0,
            IsolatedCache: true, "candidate-only", fixture.Bundle.Data.Packages, StartedAt: TestBundle.RunStart,
            CompletedAt: TestBundle.RunStart.AddMinutes(1))
        {
            Applications = ["SecretKit.InfisicalConsumer", "Worker", "AspNetCore"]
        };
        MachineReport Measure() => Candidate.Measure(directory: fixture.Bundle.Root, kind: "compatibility-install",
            platform: "linux-x64-net10.0", 900, fixture.Observations);
        fixture.WriteObservation("installation.json", observed);
        await Assert.That(Measure().Installation!.Applications).IsEquivalentTo(observed.Applications);
        fixture.WriteObservation("installation.json", observed with { Applications = observed.Applications[..^1] });
        await Assert.That(Measure).Throws<ReleaseException>();
    }

    [Test]
    public async Task InstalledReportUsesTheMeasuredProcessAndOriginalHashes()
    {
        using var fixture = new ProducerFixture();
        var observed = new PlatformObservation(1, Purpose: "installed-platform-observation", TestBundle.Version,
            SourceCommit: TestBundle.Commit, OperatingSystem: "linux", Architecture: "x64", Framework: "net10.0", RuntimeVersion: "10.0.0", SdkVersion: "10.0.404",
            ProcessExitCode: 0, ProjectReferences: 0, IsolatedCache: true, "candidate-only", fixture.Bundle.Data.Packages, StartedAt: TestBundle.RunStart,
            CompletedAt: TestBundle.RunStart.AddMinutes(1));
        fixture.WriteObservation("installation.json", observed);
        MachineReport report = Candidate.Measure(directory: fixture.Bundle.Root, kind: "compatibility-install",
            platform: "linux-x64-net10.0", 900, fixture.Observations);
        await Assert.That(report.StartedAt).IsEqualTo(observed.StartedAt);
        await Assert.That(report.Installation!.PackageSource).IsEqualTo("candidate-only");
        await Assert.That(() => Candidate.Measure(directory: fixture.Bundle.Root, kind: "compatibility-install",
            platform: "windows-x64-net10.0", 900, fixture.Observations)).Throws<ReleaseException>();
        fixture.WriteObservation("installation.json", observed with { ProcessExitCode = 1 });
        await Assert.That(() => Candidate.Measure(directory: fixture.Bundle.Root, kind: "compatibility-install",
            platform: "linux-x64-net10.0", 900, fixture.Observations)).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("none")]
    [Arguments("missing")]
    [Arguments("test-count-only")]
    [Arguments("failed-effect")]
    [Arguments("missing-check")]
    [Arguments("failed-check")]
    [Arguments("wrong-job")]
    [Arguments("wrong-attempt")]
    [Arguments("wrong-scope")]
    [Arguments("offline")]
    [Arguments("missing-installation")]
    [Arguments("source-reference")]
    [Arguments("shared-cache")]
    [Arguments("substitute-source")]
    [Arguments("different-installation")]
    [Arguments("original-bytes")]
    [Arguments("swapped-identities")]
    [Arguments("missing-identity")]
    [Arguments("missing-prerequisite")]
    [Arguments("preview-case")]
    public async Task NativeReportsRequireActualCompleteCaseFacts(string fault)
    {
        using var fixture = new ProducerFixture();
        fixture.WriteNativeObservations();
        string path = Path.Combine(fixture.Observations, "Infisical.json");
        MachineReport raw = Manifest.Parse<MachineReport>(File.ReadAllBytes(path));
        switch (fault)
        {
            case "missing": File.Delete(path); break;
            case "test-count-only": fixture.WriteObservation("Infisical.json", raw with { NativeCases = [] }); break;
            case "failed-effect":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    NativeCases = raw.NativeCases.Select(c => c with { EffectObserved = false }).ToArray()
                });
                break;
            case "missing-check":
                fixture.WriteObservation("Infisical.json", raw with { Checks = raw.Checks[..^1] });
                break;
            case "failed-check":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    Checks = [raw.Checks[0] with { Passed = false }, .. raw.Checks[1..]]
                });
                break;
            case "wrong-job": fixture.WriteObservation("Infisical.json", raw with { JobId = 901 }); break;
            case "wrong-attempt": fixture.WriteObservation("Infisical.json", raw with { RunAttempt = 2 }); break;
            case "wrong-scope": fixture.WriteObservation("Infisical.json", raw with { ScopeSha256 = new string('f', 64) }); break;
            case "offline": fixture.WriteObservation("Infisical.json", raw with { Purpose = "offline-verification" }); break;
            case "missing-installation": fixture.WriteObservation("Infisical.json", raw with { Installation = null }); break;
            case "source-reference":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    Installation = raw.Installation! with { ProjectReferences = 1 }
                });
                break;
            case "shared-cache":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    Installation = raw.Installation! with { IsolatedCache = false }
                });
                break;
            case "substitute-source":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    Installation = raw.Installation! with { PackageSource = "public-feed" }
                });
                break;
            case "different-installation":
                string otherPath = Path.Combine(fixture.Observations, "AzureKeyVault.json");
                MachineReport other = Manifest.Parse<MachineReport>(File.ReadAllBytes(otherPath));
                fixture.WriteObservation("AzureKeyVault.json", other with
                {
                    Installation = other.Installation! with { OperatingSystem = "windows" }
                });
                break;
            case "original-bytes":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    Packages = [raw.Packages[0] with { Sha256 = new string('f', 64) }, .. raw.Packages[1..]]
                });
                break;
            case "swapped-identities":
                fixture.WriteObservation("Infisical.json", raw with
                {
                    ProviderScopes = [raw.ProviderScopes[0] with
                    {
                        SetupIdentity = raw.ProviderScopes[0].DeniedIdentity,
                        DeniedIdentity = raw.ProviderScopes[0].SetupIdentity
                    }, .. raw.ProviderScopes[1..]]
                });
                break;
            case "missing-identity":
                JsonNode node = JsonNode.Parse(File.ReadAllBytes(path))!;
                node["providerScopes"]![0]!.AsObject().Remove("administrativeIdentity");
                fixture.WriteObservation("Infisical.json", node);
                break;
            case "missing-prerequisite":
                fixture.WriteObservation("Infisical.json", raw with { Prerequisites = raw.Prerequisites[..^1] });
                break;
            case "preview-case":
                raw.NativeCases[0] = raw.NativeCases[0] with { ObservationKind = "real-provider" };
                fixture.WriteObservation("Infisical.json", raw);
                break;
        }
        if (fault == "none")
        {
            MachineReport report = Candidate.Measure(directory: fixture.Bundle.Root, kind: "native-operations",
                platform: "linux-x64-net10.0", 900, fixture.Observations);
            await Assert.That(report.Discovered).IsEqualTo(report.NativeCases.Length);
            await Assert.That(report.NativeCases.Select(c => c.Provider).Distinct().Count()).IsEqualTo(2);
            await Assert.That(report.Installation).IsEqualTo(raw.Installation);
        }
        else
        {
            Action measure = () => Candidate.Measure(directory: fixture.Bundle.Root, kind: "native-operations",
                platform: "linux-x64-net10.0", 900, fixture.Observations);
            string? expectedReason = fault switch
            {
                "missing-check" => "candidate-check-coverage",
                "failed-check" => "candidate-check-failed",
                _ => null
            };
            if (expectedReason is not null)
                await Assert.That(measure).Throws<ReleaseException>().WithMessage(expectedReason);
            else
                await Assert.That(measure).Throws<ReleaseException>();
        }
    }

    [Test]
    [Arguments("runtimeIdentity")]
    [Arguments("observerIdentity")]
    [Arguments("setupIdentity")]
    [Arguments("deniedIdentity")]
    [Arguments("administrativeIdentity")]
    public async Task ProposalRequiresEveryDistinctExplicitRole(string role)
    {
        using var fixture = new ProducerFixture();
        string proposalDirectory = Path.Combine(fixture.Observations, "docs/internal/releases");
        Directory.CreateDirectory(proposalDirectory);
        ReleaseScope scope = Manifest.Parse<ReleaseScope>(
            File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, "scope.json")));
        JsonNode proposal = JsonSerializer.SerializeToNode(
            new CandidateProposal(2, TestBundle.Version, Publisher: "publisher", Owner: "owner", scope.ProviderScopes, ReleaseProfile.Complete),
            Manifest.JsonOptions)!;
        string path = Path.Combine(proposalDirectory, "candidate.json");
        void Save() => File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(proposal, Manifest.JsonOptions));
        Save();
        await Assert.That(Candidate.ReadProposal(fixture.Observations).ProviderScopes).IsEquivalentTo(scope.ProviderScopes);
        JsonObject selected = proposal["providerScopes"]![0]!.AsObject();
        string original = selected[role]!.GetValue<string>();
        selected.Remove(role);
        Save();
        await Assert.That(() => Candidate.ReadProposal(fixture.Observations)).Throws<ReleaseException>();
        selected[role] = role == "runtimeIdentity" ? scope.ProviderScopes[0].ObserverIdentity : scope.ProviderScopes[0].RuntimeIdentity;
        Save();
        await Assert.That(() => Candidate.ReadProposal(fixture.Observations)).Throws<ReleaseException>();
        selected[role] = "unsafe/identity";
        Save();
        await Assert.That(() => Candidate.ReadProposal(fixture.Observations)).Throws<ReleaseException>();
        selected[role] = original;
    }

    [Test]
    [Arguments("pull_request")]
    [Arguments("workflow_dispatch")]
    public async Task ManualOrPullRequestContextCannotProduce(string eventName) =>
        await Assert.That(() => Candidate.ValidateProducerContext(repository: Manifest.RepositoryName, eventName,
            reference: "refs/heads/main", protectedRef: "true", workflowRef: $"{Manifest.RepositoryName}/.github/workflows/verify.yml@refs/heads/main"))
            .Throws<ReleaseException>();

    [Test]
    public async Task PreviewProjectsOnlyTheFiveOriginalsFromOneCompleteBuild()
    {
        using var fixture = new ProducerFixture();
        using var selected = new TestBundle(ReleaseProfile.Preview);
        string source = fixture.Observations;
        string proposal = Path.Combine(source, "docs/internal/releases");
        string admission = Directory.CreateDirectory(Path.Combine(proposal, "admission")).FullName;
        var scope = Manifest.Parse<ReleaseScope>(Manifest.ReadDigest(selected.Root, selected.Data.Scope));
        Candidate.Write(directory: proposal, file: "candidate.json", new CandidateProposal(2, TestBundle.Version,
            Publisher: "publisher", Owner: "owner", scope.ProviderScopes, ReleaseProfile.Preview));
        foreach (var assembly in new[]
        {
            typeof(Infisical.InfisicalConnection).Assembly,
            typeof(Infisical.Management.ManagementClient).Assembly
        })
        {
            string owner = assembly.GetName().Name!;
            string destination = Directory.CreateDirectory(Path.Combine(source, "src", owner, "bin", "Release", "net10.0")).FullName;
            File.Copy(sourceFileName: assembly.Location, destFileName: Path.Combine(destination, owner + ".dll"));
        }
        File.Copy(sourceFileName: Path.Combine(selected.Root, ReleaseProfile.OverlayFile),
            destFileName: Path.Combine(admission, ReleaseProfile.OverlayFile));
        var inventory = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(Path.Combine(selected.Root, "infisical.json")));
        byte[] controlled = "// fixture"u8.ToArray();
        foreach (FileDigest input in inventory.Sources)
        {
            string path = Path.Combine(source, input.File);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, controlled);
        }
        Candidate.Write(directory: admission, file: "infisical.json", inventory with
        {
            Sources = inventory.Sources.Select(f => f with { Sha256 = Manifest.Hash(controlled) }).ToArray()
        });
        File.Copy(sourceFileName: Path.Combine(fixture.Bundle.Root, "THIRD-PARTY-NOTICES.md"),
            destFileName: Path.Combine(source, "THIRD-PARTY-NOTICES.md"));
        Candidate.Prepare(source, packages: fixture.Bundle.Root, fixture.Output, TestBundle.Commit, 12, 1);
        CandidateInputs inputs = Candidate.ReadInputs(fixture.Output);
        ReleaseScope Validate() => Candidate.ValidateInputs(source, directory: fixture.Output, inputs);
        await Assert.That(Validate().NativeOperations.Length).IsEqualTo(33);
        await Assert.That(inputs.Manifest.Packages).IsEquivalentTo(fixture.Bundle.Data.Packages
            .Where(p => selected.Data.Packages.Any(wanted => wanted.Id == p.Id)).ToArray());
        string extra = fixture.Bundle.Data.Packages.Single(p => p.Id == "SecretKit.AzureKeyVault").File;
        File.Copy(sourceFileName: Path.Combine(fixture.Bundle.Root, extra), destFileName: Path.Combine(fixture.Output, extra));
        await Assert.That(Validate).Throws<ReleaseException>().WithMessage("candidate-original-family");
    }

    [Test]
    public async Task SourceProposalWithRetainedGapCannotPrepare()
    {
        using var fixture = new ProducerFixture();
        string proposalDirectory = Path.Combine(fixture.Observations, "docs/internal/releases");
        Directory.CreateDirectory(Path.Combine(proposalDirectory, "admission"));
        ReleaseScope scope = Manifest.Parse<ReleaseScope>(File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, "scope.json")));
        File.WriteAllBytes(Path.Combine(proposalDirectory, "candidate.json"),
            JsonSerializer.SerializeToUtf8Bytes(new CandidateProposal(2, TestBundle.Version, Publisher: "publisher", Owner: "owner",
                scope.ProviderScopes, ReleaseProfile.Complete), Manifest.JsonOptions));
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(
            File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, "infisical.json")));
        File.Copy(sourceFileName: Path.Combine(fixture.Bundle.Root, "azure-key-vault.json"),
            destFileName: Path.Combine(proposalDirectory, "admission/azure-key-vault.json"));
        File.WriteAllBytes(Path.Combine(proposalDirectory, "admission/infisical.json"),
            JsonSerializer.SerializeToUtf8Bytes(inventory with
            {
                Operations = inventory.Operations.Select(o => o with { Contract = "contract-gap" }).ToArray()
            }, Manifest.JsonOptions));
        await Assert.That(() => Candidate.Prepare(source: fixture.Observations, packages: fixture.Bundle.Root, fixture.Output,
            TestBundle.Commit, 12, 1)).Throws<ReleaseException>().WithMessage("inventory-incomplete");
        await Assert.That(Directory.Exists(fixture.Output)).IsFalse();
    }

    [Test]
    [Arguments("src/SecretKit.Infisical/Client.cs")]
    [Arguments("global.json")]
    [Arguments("src/SecretKit.Infisical.Management/SecretKit.Infisical.Management.csproj")]
    [Arguments("docs/internal/providers/infisical-management-descriptors.json")]
    [Arguments("eng/openapi/GenerateManagementDescriptors.cs")]
    [Arguments("eng/openapi/ManagementDescriptorTemplate.cs")]
    [Arguments("eng/openapi/ManagementDescriptors.targets")]
    [Arguments("eng/openapi/infisical-management-grants.tsv")]
    public async Task PreparationCopiesOneOriginalFamilyAndChecksSourceInventoryHashes(string changedInput)
    {
        using var fixture = new ProducerFixture();
        string proposalDirectory = Path.Combine(fixture.Observations, "docs/internal/releases");
        Directory.CreateDirectory(Path.Combine(proposalDirectory, "admission"));
        ReleaseScope scope = Manifest.Parse<ReleaseScope>(File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, "scope.json")));
        File.WriteAllBytes(Path.Combine(proposalDirectory, "candidate.json"),
            JsonSerializer.SerializeToUtf8Bytes(new CandidateProposal(2, TestBundle.Version, Publisher: "publisher", Owner: "owner",
                scope.ProviderScopes, ReleaseProfile.Complete), Manifest.JsonOptions));
        foreach (string file in new[] { "infisical.json", "azure-key-vault.json" })
        {
            AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(
                File.ReadAllBytes(Path.Combine(fixture.Bundle.Root, file)));
            byte[] sourceBytes = System.Text.Encoding.UTF8.GetBytes("// Controlled test source; no remote evidence.");
            foreach (FileDigest source in inventory.Sources)
            {
                string path = Path.Combine(fixture.Observations, source.File);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllBytes(path, sourceBytes);
            }
            File.WriteAllBytes(Path.Combine(proposalDirectory, "admission", file),
                JsonSerializer.SerializeToUtf8Bytes(inventory with
                {
                    Sources = inventory.Sources.Select(source => new FileDigest(source.File, Sha256: Manifest.Hash(sourceBytes))).ToArray()
                }, Manifest.JsonOptions));
        }
        File.Copy(sourceFileName: Path.Combine(fixture.Bundle.Root, "THIRD-PARTY-NOTICES.md"),
            destFileName: Path.Combine(fixture.Observations, "THIRD-PARTY-NOTICES.md"));
        File.WriteAllText(path: Path.Combine(fixture.Bundle.Root, "outside-originals.snupkg"), contents: "not copied");
        Candidate.Prepare(source: fixture.Observations, packages: fixture.Bundle.Root, fixture.Output, TestBundle.Commit, 12, 1);
        CandidateInputs inputs = Candidate.ReadInputs(fixture.Output);
        await Assert.That(inputs.Manifest.Packages).IsEquivalentTo(fixture.Bundle.Data.Packages);
        await Assert.That(inputs.Manifest.Gates.Length).IsEqualTo(0);
        await Assert.That(Directory.GetFiles(path: fixture.Output, searchPattern: "*.snupkg").Length).IsEqualTo(0);
        await Assert.That(File.Exists(Path.Combine(fixture.Output, "manifest.json"))).IsFalse();
        Directory.Delete(fixture.Output, recursive: true);
        string changed = Path.Combine(fixture.Observations, changedInput);
        await Assert.That(File.Exists(changed)).IsTrue();
        File.AppendAllText(path: changed, contents: "changed");
        var failure = await Assert.That(() => Candidate.Prepare(source: fixture.Observations, packages: fixture.Bundle.Root, fixture.Output,
            TestBundle.Commit, 12, 1)).Throws<ReleaseException>();
        await Assert.That(failure!.Message).IsEqualTo("candidate-admission-source");
        await Assert.That(Directory.Exists(fixture.Output)).IsFalse();
    }

    private sealed class ProducerFixture : IDisposable
    {
        public TestBundle Bundle { get; }
        public string PreparationDirectory => Bundle.Root + "-preparation";
        public string Observations => Bundle.Root + "-observations";
        public string Output => Bundle.Root + "-output";
        public DateTimeOffset Now => TestBundle.RunStart.AddMinutes(11);
        public CandidatePreparation Preparation { get; }

        public ProducerFixture(string policy = ReleaseProfile.Complete)
        {
            Bundle = new(policy);
            Directory.CreateDirectory(PreparationDirectory);
            Directory.CreateDirectory(Observations);
            Bundle.Write("candidate-inputs.json", new CandidateInputs(2, "candidate-inputs-not-approved", 1,
                Bundle.Data with { Gates = [] }));
            File.Copy(sourceFileName: Path.Combine(Bundle.OracleRoot, "THIRD-PARTY-NOTICES.md"),
                destFileName: Path.Combine(Bundle.Root, "THIRD-PARTY-NOTICES.md"));
            ReportOrigin origin = Bundle.Index.Reports.First(r => r.Kind == "native-operations");
            MachineReport report = Manifest.Parse<MachineReport>(
                File.ReadAllBytes(Path.Combine(Bundle.OracleRoot, origin.Report.File)));
            Preparation = new(1, TestBundle.Commit, 12, 1, ScopeSha256: Bundle.Data.Scope.Sha256, Issuer: "setup-owner", Reviewer: "reviewer",
                ObservedAt: TestBundle.RunStart.AddMinutes(6), RetainUntil: Now.AddDays(120), report.Prerequisites, Bundle.Index.Attestations);
            SavePreparation(Preparation);
            foreach (ReportOrigin item in Bundle.Index.Reports)
                EditOracle($"{item.ArtifactId}-artifact.json", n => n["expires_at"] = Now.AddDays(120));
        }

        public void SavePreparation(CandidatePreparation preparation) =>
            File.WriteAllBytes(Path.Combine(PreparationDirectory, "preparation.json"),
                JsonSerializer.SerializeToUtf8Bytes(preparation, Manifest.JsonOptions));

        public void WriteObservation<T>(string file, T value) =>
            File.WriteAllBytes(Path.Combine(Observations, file), JsonSerializer.SerializeToUtf8Bytes(value, Manifest.JsonOptions));

        public void EditOracle(string file, Action<JsonNode> edit)
        {
            string path = Path.Combine(Bundle.OracleRoot, file);
            JsonNode node = JsonNode.Parse(File.ReadAllBytes(path))!;
            edit(node);
            File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(node));
        }

        public void WriteNativeObservations()
        {
            ReportOrigin origin = Bundle.Index.Reports.First(r => r.Kind == "native-operations");
            MachineReport raw = Manifest.Parse<MachineReport>(
                File.ReadAllBytes(Path.Combine(Bundle.OracleRoot, origin.Report.File)));
            foreach (string provider in ReleaseProfile.Providers(Bundle.Data.Policy))
            {
                NativeCaseObservation[] cases = raw.NativeCases.Where(c => c.Provider == provider).ToArray();
                WriteObservation(provider + ".json", raw with
                {
                    JobId = 900,
                    NativeCases = cases,
                    Checks = raw.Checks.Where(c => c.Key.StartsWith(provider + "/", StringComparison.Ordinal)).ToArray(),
                    Prerequisites = raw.Prerequisites.Where(p => p.Provider == provider).ToArray(),
                    Discovered = cases.Length
                });
            }
        }

        public void Dispose()
        {
            foreach (string path in new[] { Output, Observations, PreparationDirectory })
                if (Directory.Exists(path))
                    Directory.Delete(path, recursive: true);
            Bundle.Dispose();
        }
    }
}
