using System.Text;
using System.Text.Json;

namespace SecretKit.Release.Tests;

// Fixture ONLY. These controlled oracles are not GitHub metadata, provider
// observations, rights evidence or protected approval. No producer may use this
// class. Independent bytes are captured once and never updated by bundle.Save().
internal sealed class TestBundle : IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "secretkit-release-tests-" + Guid.NewGuid().ToString("N"));
    public string OracleRoot => Root + "-oracle";
    public string JournalPath => Path.Combine(Root, "journal");
    public ReleaseManifest Data { get; set; }
    public Approval Approval { get; private set; }
    public EvidenceIndex Index { get; set; }
    public const string Version = "0.1.0-preview.1";
    public static string Commit => new('a', 40);
    public static DateTimeOffset RunStart => new(year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);

    public TestBundle(string policy = ReleaseProfile.Complete)
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(OracleRoot);
        const string notices = "Controlled fixture notices: not release evidence";
        File.WriteAllText(path: Path.Combine(OracleRoot, "THIRD-PARTY-NOTICES.md"), contents: notices);
        string[] ids = ReleaseProfile.PackageIds(policy).ToArray();
        PackageRecord[] packages = ids.Select(id =>
        {
            string nuspec = $"""
                <package><metadata><id>{id}</id><version>{Version}</version>
                <license type="expression">MIT</license>
                <repository type="git" url="{Manifest.Repository}" commit="{Commit}"/>
                </metadata></package>
                """;
            byte[] bytes = ArchiveTests.ZipWithSbom(id, Version, (id + ".nuspec", nuspec), ("README.md", "test"),
                ("THIRD-PARTY-NOTICES.md", notices));
            string file = $"{id}.{Version}.nupkg";
            File.WriteAllBytes(Path.Combine(Root, file), bytes);
            return new PackageRecord(id, file, Sha256: Manifest.Hash(bytes));
        }).ToArray();
        AdmissionInventory[] inventories = new[] { "Infisical", "AzureKeyVault" }.Select(provider =>
            new AdmissionInventory(1, Kind: "current-admission", provider, Policy: "complete-live",
                [new(File: $"src/SecretKit.{provider}/Client.cs", Sha256: new string('a', 64)),
                 .. (provider == "AzureKeyVault" ? new[]
                 {
                     "eng/ArmContracts/Bindings.txt", "eng/ArmContracts/ArmContractReader.cs",
                     "eng/ArmContracts/Generate.cs", "eng/ArmContracts/LockedPackage.fsx",
                     "eng/ArmContracts/ArmContracts.targets",
                     "src/SecretKit.AzureKeyVault.Management/packages.lock.json"
                 }.Select(file => new FileDigest(file, Sha256: new string('a', 64))) : Admission.InfisicalContractInputs.Select(file => new FileDigest(file, Sha256: new string('a', 64))))],
                [new(Id: "read", Member: $"SecretKit.{provider}.Client.ReadAsync", ["selected-version", "current-version"],
                    Contract: "implemented-subset", Effect: "Independently witnessed selected read outcome.",
                    RequiredCases: ["selected-contract", "denied-authority", "cancellation-boundary", "independent-effect"], Prerequisites: ["owned-environment", "runtime-identity", "observer-identity"])],
                ["Fixture denominator only; never production admission."])).ToArray();
        bool preview = policy == ReleaseProfile.Preview;
        if (preview)
            inventories = [Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(AdmissionFile("infisical.json")))];
        FileDigest[] inventoryFiles = inventories.Select(i =>
        {
            string file = i.Provider == "Infisical" ? "infisical.json" : "azure-key-vault.json";
            WriteOracle(file, i);
            return Write(file, i);
        }).ToArray();
        if (preview)
        {
            byte[] overlay = File.ReadAllBytes(AdmissionFile(ReleaseProfile.OverlayFile));
            File.WriteAllBytes(Path.Combine(Root, ReleaseProfile.OverlayFile), overlay);
            File.WriteAllBytes(Path.Combine(OracleRoot, ReleaseProfile.OverlayFile), overlay);
            inventoryFiles = [.. inventoryFiles, new(File: ReleaseProfile.OverlayFile, Sha256: Manifest.Hash(overlay))];
            inventories = [ReleaseProfile.Select(policy, inventories.Single(), overlay)];
        }
        ProviderScope[] providerScopes =
        [
            new(Label: "test-scope", Provider: "Infisical", Deployment: "deployment-a", ApiVersion: "api-v1", RuntimeIdentity: "runtime-a", ObserverIdentity: "observer-a",
                SetupIdentity: "setup-a", DeniedIdentity: "denied-a", AdministrativeIdentity: "administrative-a"),
            new(Label: "test-vault", Provider: "AzureKeyVault", Deployment: "deployment-b", ApiVersion: "api-v1", RuntimeIdentity: "runtime-b", ObserverIdentity: "observer-b",
                SetupIdentity: "setup-b", DeniedIdentity: "denied-b", AdministrativeIdentity: "administrative-b")
        ];
        if (preview) providerScopes = providerScopes[..1];
        var scope = new ReleaseScope(Version, SourceCommit: Commit, ids,
            providerScopes.SelectMany(s => inventories.Single(i => i.Provider == s.Provider).Operations
                .SelectMany(o => o.Variants.Select(v => new NativeOperation(s.Provider, Operation: o.Id, Variant: v, Scope: s.Label, Depth: "complete")))).ToArray(),
            ["linux-x64-net10.0", "windows-x64-net10.0"], inventoryFiles, policy, providerScopes);
        FileDigest scopeFile = Write("scope.json", scope);
        string noticesHash = Manifest.Hash(Encoding.UTF8.GetBytes(notices));
        var origins = new List<ReportOrigin>();
        var attestations = new List<AuthorityAttestation>();
        GateRecord[] gates = Manifest.GateKinds.Select(kind =>
        {
            string[] checks = kind switch
            {
                "native-operations" or "live-conformance" => scope.NativeOperations.Select(o => o.Key).ToArray(),
                "compatibility-install" => scope.Platforms,
                "namespace-rights" => [.. ids, "SecretKit."],
                "publisher-rights" => ["publisher:test-user", "owner:test-owner"],
                "oidc-registration" => [$"{Manifest.RepositoryName}/publish.yml/nuget-release", "https://www.nuget.org"],
                "protected-environment" => ["nuget-release", "required-reviewers", "prevent-self-review", "main-only"],
                "provenance" => [Commit, .. packages.Select(p => p.Sha256)],
                "notices" => [noticesHash],
                _ => throw new InvalidOperationException()
            };
            var reports = new List<MachineReport>();
            AuthorityAttestation? attestation = null;
            if (kind is "native-operations" or "live-conformance" or "compatibility-install" or "provenance" or "notices")
            {
                foreach (string platform in kind is "provenance" or "notices" ? ["none"] : scope.Platforms)
                {
                    long jobId = 100 + origins.Count;
                    long artifactId = 200 + origins.Count;
                    bool native = kind is "native-operations" or "live-conformance";
                    string environment = native ? "release-evidence" : "none";
                    NativeCaseObservation[] cases = native ? scope.NativeOperations.SelectMany(o =>
                        inventories.Single(i => i.Provider == o.Provider).Operations.Single(item => item.Id == o.Operation)
                            .RequiredCases.Select(c => Observation(o, c, jobId, preview))).ToArray() : [];
                    CheckObservation[] results = (kind == "compatibility-install" ? [platform] : checks)
                        .Select(c => new CheckObservation(c, Passed: true, "observed")).ToArray();
                    PrerequisiteObservation[] prerequisites = native ? providerScopes.SelectMany(s =>
                        inventories.Single(i => i.Provider == s.Provider).Operations.SelectMany(o => o.Prerequisites).Distinct()
                            .Select(p => new PrerequisiteObservation(s.Provider, Scope: s.Label, Prerequisite: p, Confirmed: true))).ToArray() : [];
                    var report = new MachineReport(2, Purpose: "release-observation", kind, Version, SourceCommit: Commit, 12, 1, jobId,
                        platform, environment, ScopeSha256: scopeFile.Sha256, inventoryFiles, packages, providerScopes,
                        StartedAt: RunStart.AddMinutes(1), CompletedAt: RunStart.AddMinutes(2), Discovered: native ? cases.Length : results.Length, Failed: 0, Skipped: 0, ExitCode: 0,
                        results, cases, prerequisites, native || kind == "compatibility-install"
                            ? new(OperatingSystem: platform.Split('-')[0], Architecture: "x64", Framework: "net10.0", ProcessExitCode: 0, ProjectReferences: 0, IsolatedCache: true, "candidate-only")
                            {
                                Applications = preview && !native ? ["SecretKit.InfisicalConsumer", "Worker", "AspNetCore"] : null
                            } : null);
                    FileDigest rawFile = WriteOracle($"{artifactId}-report.json", report);
                    string digest = preview ? Hash($"artifact-{artifactId}") : new('d', 64);
                    origins.Add(new(kind, platform, jobId, artifactId, digest, rawFile, environment, EnvironmentEvidence: "reviewed-job-deployment")
                    {
                        WitnessesSha256 = preview && native ? GateSemantics.WitnessDigest(report) : null
                    });
                    WriteOracle($"{jobId}-job.json", new
                    {
                        id = jobId,
                        run_id = 12,
                        run_attempt = 1,
                        head_sha = Commit,
                        name = $"{kind}-{platform}",
                        labels = preview && native ? new[] { $"secretkit-free-{platform.Split('-')[0]}-x64" } : [],
                        status = "completed",
                        conclusion = "success",
                        started_at = RunStart,
                        completed_at = RunStart.AddMinutes(4)
                    });
                    WriteOracle($"{artifactId}-artifact.json", new
                    {
                        id = artifactId,
                        expired = false,
                        digest = "sha256:" + digest,
                        name = $"secretkit-report-{jobId}",
                        workflow_run = new { id = 12, head_sha = Commit },
                        created_at = RunStart.AddMinutes(3),
                        expires_at = RunStart.AddDays(120)
                    });
                    reports.Add(report);
                }
            }
            else
            {
                attestation = new(kind, Subject: "test-owner", Issuer: "native-owner", Reviewer: "independent-reviewer", RunStart.AddMinutes(5),
                    EvidenceLocator: "controlled-native-evidence", EvidenceSha256: new string('e', 64),
                    checks.Select(c => new CheckObservation(c, Passed: true, "observed")).ToArray());
                attestations.Add(attestation);
            }
            FileDigest record = Write(kind + "-record.json", new SemanticGateRecord(2, reports.ToArray(), attestation));
            FileDigest file = Write(kind + ".json", new GateEvidence(kind, Status: "passed", Version, SourceCommit: Commit, ScopeSha256: scopeFile.Sha256,
                PackageIds: ids, checks, record));
            return new GateRecord(kind, file.File, file.Sha256);
        }).ToArray();
        Data = new(3, Family: "SecretKit", Version, SourceCommit: Commit, Manifest.Repository, 12, Publisher: "test-user", Owner: "test-owner",
            Prefix: "SecretKit.", Environment: "nuget-release", NoticesSha256: noticesHash, scopeFile, packages, gates, policy);
        Index = new(1, Kind: "independent-release-evidence", Repository: Manifest.RepositoryName, SourceCommit: Commit, Version, 12, 1,
            RunStart.AddMinutes(10), inventoryFiles, origins.ToArray(), attestations.ToArray());
        Approval = new(ManifestSha256: "", SourceCommit: Commit, Version, SourceRunId: 12, ArtifactId: 34, ArtifactDigest: new string('b', 64), ScopeSha256: scopeFile.Sha256,
            Publisher: "test-user", Owner: "test-owner", RepositoryCertificateSha256: new string('c', 64), JournalHead: "new", EvidenceSha256: "");
        WriteOracle("artifact-metadata.json", new
        {
            id = 34,
            expired = false,
            digest = "sha256:" + Approval.ArtifactDigest,
            workflow_run = new { id = 12, head_sha = Commit },
            expires_at = RunStart.AddDays(120)
        });
        WriteRun();
        SaveIndex();
        Save();
    }

    private static string AdmissionFile(string name) =>
        Path.Combine(AdmissionTests.RepositoryRoot(), "docs/internal/releases/admission", name);

    private static string Hash(string value) => Manifest.Hash(Encoding.UTF8.GetBytes(value));

    private static NativeCaseObservation Observation(NativeOperation operation, string name, long jobId, bool preview)
    {
        var observation = new NativeCaseObservation(operation.Provider, operation.Operation, operation.Variant,
            operation.Scope, Case: name, Passed: true, EffectObserved: true, "observed");
        return preview ? observation with
        {
            ObservationKind = ReleaseProfile.ObservationKind(operation: operation.Operation, operation.Variant, @case: name),
            FixtureSha256 = Hash($"fixture-{jobId}-{operation.Scope}"),
            WitnessSha256 = Hash($"witness-{jobId}-{operation.Key}-{name}")
        } : observation;
    }

    public void WriteRun(string status = "completed", string? conclusion = "success") =>
        WriteOracle("run-metadata.json", new
        {
            id = 12,
            run_attempt = 1,
            head_sha = Commit,
            head_branch = "main",
            @event = "push",
            status,
            conclusion,
            path = ".github/workflows/verify.yml",
            repository = new { full_name = Manifest.RepositoryName },
            head_repository = new { full_name = Manifest.RepositoryName },
            created_at = RunStart
        });

    public FileDigest Write<T>(string file, T value) => WriteAt(directory: Root, file, value);
    public FileDigest WriteOracle<T>(string file, T value) => WriteAt(directory: OracleRoot, file, value);
    private static FileDigest WriteAt<T>(string directory, string file, T value)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, Manifest.JsonOptions);
        File.WriteAllBytes(Path.Combine(directory, file), bytes);
        return new(file, Sha256: Manifest.Hash(bytes));
    }

    public void SaveIndex() => Approval = Approval with { EvidenceSha256 = WriteOracle("evidence-index.json", Index).Sha256 };
    public void Save() => Approval = Approval with { ManifestSha256 = Write("manifest.json", Data).Sha256 };
    public VerifiedRelease Verify() => Manifest.Verify(Root, Approval, new IndependentEvidence(OracleRoot));

    public void EditRecord(string kind, Func<SemanticGateRecord, SemanticGateRecord> edit)
    {
        GateRecord gate = Data.Gates.Single(g => g.Kind == kind);
        GateEvidence evidence = Manifest.Parse<GateEvidence>(File.ReadAllBytes(Path.Combine(Root, gate.File)));
        SemanticGateRecord record = Manifest.Parse<SemanticGateRecord>(File.ReadAllBytes(Path.Combine(Root, evidence.Record.File)));
        FileDigest recordFile = Write(evidence.Record.File, edit(record));
        FileDigest file = Write(gate.File, evidence with { Record = recordFile });
        Data = Data with { Gates = Data.Gates.Select(g => g.Kind == kind ? g with { Sha256 = file.Sha256 } : g).ToArray() };
        Save();
    }

    public void ReviewScope(ReleaseScope scope)
    {
        FileDigest scopeFile = Write(Data.Scope.File, scope);
        GateRecord[] gates = Data.Gates.Select(g =>
        {
            GateEvidence evidence = Manifest.Parse<GateEvidence>(File.ReadAllBytes(Path.Combine(Root, g.File)));
            FileDigest file = Write(g.File, evidence with { ScopeSha256 = scopeFile.Sha256 });
            return g with { Sha256 = file.Sha256 };
        }).ToArray();
        Data = Data with { Scope = scopeFile, Gates = gates };
        Approval = Approval with { ScopeSha256 = scopeFile.Sha256 };
        Save();
    }

    public void Dispose()
    {
        Directory.Delete(Root, recursive: true);
        Directory.Delete(OracleRoot, recursive: true);
    }
}
