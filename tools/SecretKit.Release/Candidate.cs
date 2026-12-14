using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecretKit.Release;

public sealed record CandidateProposal(int SchemaVersion, string Version, string Publisher,
    string Owner, ProviderScope[] ProviderScopes, string Policy);
public sealed record CandidateInputs(int SchemaVersion, string Purpose, int RunAttempt, ReleaseManifest Manifest);
public sealed record CandidatePreparation(int SchemaVersion, string SourceCommit, long RunId, int RunAttempt,
    string ScopeSha256, string Issuer, string Reviewer, DateTimeOffset ObservedAt, DateTimeOffset RetainUntil,
    PrerequisiteObservation[] Prerequisites, AuthorityAttestation[] Attestations);

// Producer inputs describe work and measured results. None of these methods
// constructs approval, final artifact metadata, a journal or publication authority.
public static partial class Candidate
{
    public static CandidateProposal ReadProposal(string source)
    {
        CandidateProposal proposal = Manifest.Parse<CandidateProposal>(
            Manifest.ReadFile(Path.Combine(source, "docs/internal/releases"), "candidate.json", 1024 * 1024));
        Guard.Require(proposal.SchemaVersion == 2 && Manifest.ValidVersion(proposal.Policy, proposal.Version) &&
            Manifest.SafeIdentity(proposal.Publisher) && Manifest.SafeIdentity(proposal.Owner),
            "candidate-proposal");
        Guard.Require(proposal.ProviderScopes.Length is > 0 and <= 64 &&
            proposal.ProviderScopes.All(s => Manifest.SafeLabel(s.Label) &&
                s.Provider is "Infisical" or "AzureKeyVault" && Manifest.SafeLabel(s.Deployment) &&
                Manifest.SafeLabel(s.ApiVersion) && Manifest.ValidScopeIdentities(s)) &&
            proposal.ProviderScopes.Select(s => s.Label).Distinct().Count() == proposal.ProviderScopes.Length,
            "candidate-provider-scopes");
        Manifest.ExactSet(proposal.ProviderScopes.Select(s => s.Provider).Distinct(),
            ReleaseProfile.Providers(proposal.Policy), "candidate-providers");
        return proposal;
    }

    public static void Prepare(string source, string packages, string output, string commit, long run, int attempt)
    {
        CandidateProposal proposal = ReadProposal(source);
        Guard.Require(CommitPattern().IsMatch(commit) && run > 0 && attempt > 0, "candidate-source");
        string policy = proposal.Policy;
        var files = ReleaseProfile.InventoryFiles(policy).ToDictionary(file => file, file =>
            Manifest.ReadFile(Path.Combine(source, "docs/internal/releases/admission"), file, 4 * 1024 * 1024));
        var inventories = new List<AdmissionInventory>();
        foreach (var (file, bytes) in files.Where(p => p.Key != ReleaseProfile.OverlayFile))
        {
            AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(bytes);
            Guard.Require(inventory.Provider == (file == "infisical.json" ? "Infisical" : "AzureKeyVault"),
                "candidate-contract-provider");
            if (policy == ReleaseProfile.Preview)
            {
                string[] owners = ["SecretKit.Infisical", "SecretKit.Infisical.Management"];
                Admission.Validate(inventory, owners.SelectMany(owner => Admission.PublicRemoteMembers(
                    Path.Combine(source, "src", owner, "bin", "Release", "net10.0", owner + ".dll"))).ToArray());
            }
            inventories.Add(ReleaseProfile.Select(policy, inventory, files.GetValueOrDefault(ReleaseProfile.OverlayFile)));
            foreach (FileDigest input in inventory.Sources)
            {
                string path = Path.Combine(source, input.File);
                Guard.Require(Manifest.Hash(Manifest.ReadFile(Path.GetDirectoryName(path)!,
                    Path.GetFileName(path), 4 * 1024 * 1024)) == input.Sha256, "candidate-admission-source");
            }
        }

        var scope = new ReleaseScope(proposal.Version, commit, ReleaseProfile.PackageIds(policy).ToArray(),
            proposal.ProviderScopes.SelectMany(s => inventories.Single(i => i.Provider == s.Provider)
                .Operations.SelectMany(o => o.Variants.Select(v =>
                    new NativeOperation(s.Provider, o.Id, v, s.Label, "complete")))).ToArray(),
            GateSemantics.Platforms.ToArray(), files.Select(p => new FileDigest(p.Key, Manifest.Hash(p.Value))).ToArray(), policy,
            proposal.ProviderScopes);
        byte[] notices = Manifest.ReadFile(source, "THIRD-PARTY-NOTICES.md", 1024 * 1024);
        Manifest.ExactSet(Archives(packages, includeSymbols: false),
            Manifest.PackageIds.Select(id => $"{id}.{proposal.Version}.nupkg"), "candidate-original-family");
        PackageRecord[] originals = Manifest.PackageIds.Select(id =>
        {
            string file = $"{id}.{proposal.Version}.nupkg";
            return new PackageRecord(id, file, Manifest.Hash(Manifest.ReadFile(packages, file, PackageArchive.MaximumBytes)));
        }).ToArray();
        byte[] scopeBytes = JsonSerializer.SerializeToUtf8Bytes(scope, Manifest.JsonOptions);
        var manifest = new ReleaseManifest(3, "SecretKit", proposal.Version, commit, Manifest.Repository, run,
            proposal.Publisher, proposal.Owner, "SecretKit.", Manifest.PublicationEnvironment, Manifest.Hash(notices),
            new("scope.json", Manifest.Hash(scopeBytes)), originals.Where(p => scope.PackageIds.Contains(p.Id)).ToArray(), [], policy);
        foreach (PackageRecord original in originals) InspectOriginal(packages, manifest, original);
        NewDirectory(output);
        foreach (PackageRecord original in manifest.Packages)
            WriteBytes(output, original.File, Manifest.ReadDigest(packages, new(original.File, original.Sha256)));
        foreach (var (file, bytes) in files) WriteBytes(output, file, bytes);
        WriteBytes(output, "scope.json", scopeBytes);
        WriteBytes(output, "THIRD-PARTY-NOTICES.md", notices);
        Write(output, "candidate-inputs.json", new CandidateInputs(2, "candidate-inputs-not-approved", attempt, manifest));
        ValidateInputs(source, output, ReadInputs(output));
    }

    public static CandidateInputs ReadInputs(string directory)
    {
        CandidateInputs inputs = Manifest.Parse<CandidateInputs>(
            Manifest.ReadFile(directory, "candidate-inputs.json", 4 * 1024 * 1024));
        Guard.Require(inputs.SchemaVersion == 2 && inputs.Purpose == "candidate-inputs-not-approved" &&
            inputs.RunAttempt > 0 && inputs.Manifest.SchemaVersion == 3 && inputs.Manifest.Gates.Length == 0,
            "candidate-inputs");
        Manifest.ExactSet(inputs.Manifest.Packages.Select(p => p.Id),
            ReleaseProfile.PackageIds(inputs.Manifest.Policy), "candidate-original-family");
        return inputs;
    }

    public static ReleaseScope ValidateInputs(string source, string directory, CandidateInputs inputs)
    {
        CandidateProposal proposal = ReadProposal(source);
        ReleaseManifest manifest = inputs.Manifest;
        ReleaseScope scope = Manifest.ReadScope(directory, manifest);
        Guard.Require(proposal.Policy == scope.Policy && proposal.Version == scope.Version &&
            proposal.Owner == manifest.Owner && proposal.Publisher == manifest.Publisher &&
            proposal.ProviderScopes.SequenceEqual(scope.ProviderScopes) &&
            Manifest.Hash(Manifest.ReadFile(source, "THIRD-PARTY-NOTICES.md", 1024 * 1024)) == manifest.NoticesSha256,
            "candidate-source-policy");
        _ = Manifest.ValidateSelection(Path.Combine(source, "docs/internal/releases/admission"), scope);
        foreach (FileDigest file in scope.Inventories) _ = Manifest.ReadDigest(directory, file);
        InspectOriginals(directory, manifest);
        return scope;
    }

    public static void ValidatePreparation(string inputsDirectory, CandidatePreparation preparation,
        DateTimeOffset now)
    {
        CandidateInputs inputs = ReadInputs(inputsDirectory);
        ReleaseManifest manifest = inputs.Manifest;
        ReleaseScope scope = Manifest.ReadScope(inputsDirectory, manifest);
        Guard.Require(preparation.SchemaVersion == 1 && preparation.SourceCommit == manifest.SourceCommit &&
            preparation.RunId == manifest.SourceRunId && preparation.RunAttempt == inputs.RunAttempt &&
            preparation.ScopeSha256 == manifest.Scope.Sha256 && Manifest.SafeIdentity(preparation.Issuer) &&
            Manifest.SafeIdentity(preparation.Reviewer) && preparation.Reviewer != preparation.Issuer &&
            preparation.Reviewer != manifest.Owner && preparation.Reviewer != manifest.Publisher &&
            preparation.ObservedAt <= now && preparation.RetainUntil >= now.AddDays(90), "candidate-preparation");
        ValidatePrerequisites(Manifest.ValidateSelection(inputsDirectory, scope), scope.ProviderScopes, preparation.Prerequisites);
        Manifest.ExactSet(preparation.Attestations.Select(a => a.Kind),
            Manifest.GateKinds.Except(GateSemantics.AutomatedKinds), "candidate-authority-coverage");
        foreach (AuthorityAttestation attestation in preparation.Attestations)
        {
            Guard.Require(attestation.Subject == manifest.Owner && Manifest.SafeIdentity(attestation.Issuer) &&
                Manifest.SafeIdentity(attestation.Reviewer) && attestation.Reviewer != attestation.Issuer &&
                attestation.Reviewer != manifest.Owner && attestation.Reviewer != manifest.Publisher &&
                attestation.ObservedAt <= preparation.ObservedAt && Manifest.SafeLabel(attestation.EvidenceLocator) &&
                Manifest.IsHash(attestation.EvidenceSha256), "candidate-authority");
            GateSemantics.ValidateChecks(attestation.Checks, Checks(attestation.Kind, manifest, scope),
                "candidate-check-coverage", "candidate-check-failed");
        }
    }

    public static MachineReport Measure(string directory, string kind, string platform, long jobId,
        string observations)
    {
        CandidateInputs inputs = ReadInputs(directory);
        ReleaseManifest manifest = inputs.Manifest;
        ReleaseScope scope = Manifest.ReadScope(directory, manifest);
        AdmissionInventory[] inventories = Manifest.ValidateSelection(directory, scope);
        Guard.Require(GateSemantics.AutomatedKinds.Contains(kind) &&
            GateSemantics.ReportPlatforms(kind).Contains(platform) && jobId > 0, "candidate-report-kind");
        DateTimeOffset started = DateTimeOffset.UtcNow;
        InspectOriginals(directory, manifest);
        CheckObservation[] checks;
        NativeCaseObservation[] cases = [];
        PrerequisiteObservation[] prerequisites = [];
        InstallationObservation? installation = null;
        DateTimeOffset completed;
        if (kind is "native-operations" or "live-conformance")
        {
            var raw = new List<MachineReport>();
            foreach (string provider in ReleaseProfile.Providers(scope.Policy))
            {
                Guard.Require(File.Exists(Path.Combine(observations, provider + ".json")),
                    "native-harness-report-missing");
                MachineReport report = Manifest.Parse<MachineReport>(
                    Manifest.ReadFile(observations, provider + ".json", EvidenceLimits.ReportBytes), EvidenceLimits.ReportBytes);
                ValidateBinding(report, inputs, scope, kind, platform, jobId);
                Guard.Require(report.NativeCases.All(c => c.Provider == provider) &&
                    report.Prerequisites.All(p => p.Provider == provider), "native-harness-provider");
                Guard.Require(raw.Count == 0 || report.Installation == raw[0].Installation,
                    "native-harness-installation");
                GateSemantics.ValidateChecks(report.Checks,
                    scope.NativeOperations.Where(o => o.Provider == provider).Select(o => o.Key),
                    "candidate-check-coverage", "candidate-check-failed");
                ValidatePrerequisites(inventories, scope.ProviderScopes.Where(s => s.Provider == provider),
                    report.Prerequisites);
                Manifest.ExactSet(report.NativeCases.Select(GateSemantics.CaseKey),
                    scope.NativeOperations.Where(o => o.Provider == provider).SelectMany(o =>
                        inventories.Single(i => i.Provider == provider).Operations.Single(i => i.Id == o.Operation)
                            .RequiredCases.Select(c => GateSemantics.CaseKey(provider, o.Operation, o.Variant, o.Scope, c))),
                    "candidate-native-coverage");
                Guard.Require(report.NativeCases.All(c => c.Passed && c.EffectObserved && c.ReasonCode == "observed"),
                    "candidate-native-effect");
                GateSemantics.ValidateCasePolicy(report, scope, inventories);
                raw.Add(report);
            }
            // Only measured facts are combined. Positive TRX test counts cannot
            // supply missing case effects, prerequisite observations or checks.
            checks = raw.SelectMany(r => r.Checks).ToArray();
            cases = raw.SelectMany(r => r.NativeCases).ToArray();
            prerequisites = raw.SelectMany(r => r.Prerequisites).ToArray();
            started = raw.Min(r => r.StartedAt);
            completed = raw.Max(r => r.CompletedAt);
            installation = raw[0].Installation;
        }
        else if (kind == "compatibility-install")
        {
            PlatformObservation observed = Manifest.Parse<PlatformObservation>(
                Manifest.ReadFile(observations, "installation.json", 4 * 1024 * 1024));
            installation = PlatformEvidence.Validate(observed, scope);
            PlatformEvidence.MatchOriginals(observed, manifest.Packages);
            Guard.Require($"{observed.OperatingSystem}-{observed.Architecture}-{observed.Framework}" == platform,
                "candidate-installed-platform");
            started = observed.StartedAt;
            completed = observed.CompletedAt;
            checks = [new(platform, true, "observed")];
        }
        else
        {
            // Archive metadata, source commit, original hashes and embedded
            // notices were actually checked above, not inferred from a test exit.
            checks = Checks(kind, manifest, scope).Select(c => new CheckObservation(c, true, "observed")).ToArray();
            completed = DateTimeOffset.UtcNow;
        }
        var result = new MachineReport(2, "release-observation", kind, manifest.Version, manifest.SourceCommit,
            manifest.SourceRunId, inputs.RunAttempt, jobId, platform, GateSemantics.ReportEnvironment(kind),
            manifest.Scope.Sha256, scope.Inventories, manifest.Packages, scope.ProviderScopes, started, completed,
            kind is "native-operations" or "live-conformance" ? cases.Length : checks.Length, 0, 0, 0,
            checks, cases, prerequisites, installation);
        ValidateBinding(result, inputs, scope, kind, platform, jobId);
        return result;
    }

    public static void Assemble(string inputsDirectory, string independentDirectory, string preparationDirectory,
        string output, DateTimeOffset now)
    {
        CandidateInputs inputs = ReadInputs(inputsDirectory);
        var independent = new IndependentEvidence(independentDirectory);
        CandidatePreparation preparation = Manifest.Parse<CandidatePreparation>(
            Manifest.ReadFile(preparationDirectory, "preparation.json", 4 * 1024 * 1024));
        ValidatePreparation(inputsDirectory, preparation, now);
        Guard.Require(independent.Index.RunAttempt == inputs.RunAttempt && independent.Index.ReviewedAt <= now &&
            preparation.ObservedAt <= independent.Index.ReviewedAt, "candidate-review");
        Manifest.ExactSet(independent.Index.Attestations.Select(a => JsonSerializer.Serialize(a, Manifest.JsonOptions)),
            preparation.Attestations.Select(a => JsonSerializer.Serialize(a, Manifest.JsonOptions)), "candidate-reviewed-authority");
        ReleaseManifest manifest = inputs.Manifest;
        ReleaseScope scope = Manifest.ReadScope(inputsDirectory, manifest);
        independent.Validate(manifest, scope, candidate: true);
        foreach (ReportOrigin origin in independent.Index.Reports)
        {
            JsonElement metadata = Manifest.Parse<JsonElement>(Manifest.ReadFile(independentDirectory,
                $"{origin.ArtifactId}-artifact.json", 1024 * 1024));
            Guard.Require(metadata.GetProperty("expires_at").GetDateTimeOffset() >= now.AddDays(90),
                "candidate-report-retention");
        }
        NewDirectory(output);
        foreach (PackageRecord package in manifest.Packages)
            WriteBytes(output, package.File, Manifest.ReadDigest(inputsDirectory, new(package.File, package.Sha256)));
        foreach (FileDigest file in scope.Inventories.Append(manifest.Scope))
            WriteBytes(output, file.File, Manifest.ReadDigest(inputsDirectory, file));
        WriteBytes(output, "THIRD-PARTY-NOTICES.md", Manifest.ReadFile(inputsDirectory, "THIRD-PARTY-NOTICES.md", 1024 * 1024));
        Write(output, "preparation.json", preparation);
        var gates = new List<GateRecord>();
        foreach (string kind in Manifest.GateKinds)
        {
            MachineReport[] reports = independent.Index.Reports.Where(r => r.Kind == kind)
                .Select(r => Manifest.Parse<MachineReport>(Manifest.ReadDigest(independentDirectory, r.Report),
                    EvidenceLimits.ReportBytes)).ToArray();
            AuthorityAttestation? attestation = independent.Index.Attestations.SingleOrDefault(a => a.Kind == kind);
            FileDigest record = Write(output, kind + "-record.json", new SemanticGateRecord(2, reports, attestation));
            FileDigest gate = Write(output, kind + ".json", new GateEvidence(kind, "passed", manifest.Version,
                manifest.SourceCommit, manifest.Scope.Sha256, scope.PackageIds,
                Checks(kind, manifest, scope), record));
            gates.Add(new(kind, gate.File, gate.Sha256));
        }
        Write(output, "manifest.json", manifest with { Gates = gates.ToArray() });
        // This is the sole final content authority; all raw reports are checked
        // against independently fetched job/artifact metadata and source inputs.
        Manifest.CheckCandidate(output, independent);
    }

    public static void ValidateProducerContext(string repository, string eventName, string reference,
        string protectedRef, string workflowRef)
    {
        Guard.Require(repository == Manifest.RepositoryName && eventName == "push" &&
            reference == "refs/heads/main" && protectedRef == "true" &&
            workflowRef == $"{Manifest.RepositoryName}/.github/workflows/verify.yml@refs/heads/main",
            "candidate-protected-source");
    }

    public static FileDigest Write<T>(string directory, string file, T value) =>
        WriteBytes(directory, file, JsonSerializer.SerializeToUtf8Bytes(value, Manifest.JsonOptions));

    private static FileDigest WriteBytes(string directory, string file, byte[] bytes)
    {
        using var stream = new FileStream(Path.Combine(directory, file), FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(bytes);
        return new(file, Manifest.Hash(bytes));
    }

    private static void NewDirectory(string directory)
    {
        Guard.Require(!Directory.Exists(directory) && !File.Exists(directory), "candidate-output-exists");
        Directory.CreateDirectory(directory);
    }

    private static void ValidateBinding(MachineReport report, CandidateInputs inputs, ReleaseScope scope,
        string kind, string platform, long jobId)
    {
        ReleaseManifest manifest = inputs.Manifest;
        Guard.Require(report.SchemaVersion == 2 && report.Purpose == "release-observation" &&
            report.Kind == kind && report.Platform == platform && report.JobId == jobId &&
            report.SourceCommit == manifest.SourceCommit && report.Version == manifest.Version &&
            report.RunId == manifest.SourceRunId && report.RunAttempt == inputs.RunAttempt &&
            report.ScopeSha256 == manifest.Scope.Sha256 && report.Environment == GateSemantics.ReportEnvironment(kind) &&
            report.StartedAt.Offset == TimeSpan.Zero && report.CompletedAt.Offset == TimeSpan.Zero &&
            report.StartedAt <= report.CompletedAt && report.Discovered > 0 && report.Failed == 0 &&
            report.Skipped == 0 && report.ExitCode == 0 &&
            report.Discovered == (kind is "native-operations" or "live-conformance"
                ? report.NativeCases.Length : report.Checks.Length), "candidate-measured-report");
        GateSemantics.SameFiles(report.Inventories, scope.Inventories, "candidate-report-inventories");
        Manifest.ExactSet(report.Packages.Select(p => $"{p.Id}/{p.File}/{p.Sha256}"),
            manifest.Packages.Select(p => $"{p.Id}/{p.File}/{p.Sha256}"), "candidate-report-originals");
        Manifest.ExactSet(report.ProviderScopes.Select(s => JsonSerializer.Serialize(s, Manifest.JsonOptions)),
            scope.ProviderScopes.Select(s => JsonSerializer.Serialize(s, Manifest.JsonOptions)), "candidate-report-scopes");
        GateSemantics.ValidateInstallation(report, scope);
    }

    private static void ValidatePrerequisites(AdmissionInventory[] inventories,
        IEnumerable<ProviderScope> scopes, PrerequisiteObservation[] observed)
    {
        Manifest.ExactSet(observed.Select(p => $"{p.Provider}/{p.Scope}/{p.Prerequisite}"),
            scopes.SelectMany(s => inventories.Single(i => i.Provider == s.Provider)
                .Operations.SelectMany(o => o.Prerequisites).Distinct()
                .Select(p => $"{s.Provider}/{s.Label}/{p}")), "candidate-prerequisite-coverage");
        Guard.Require(observed.All(p => p.Confirmed), "candidate-prerequisite-unconfirmed");
    }

    private static string[] Checks(string kind, ReleaseManifest manifest, ReleaseScope scope) => kind switch
    {
        "native-operations" or "live-conformance" => scope.NativeOperations.Select(o => o.Key).ToArray(),
        "compatibility-install" => scope.Platforms,
        "provenance" => [manifest.SourceCommit, .. manifest.Packages.Select(p => p.Sha256)],
        "notices" => [manifest.NoticesSha256],
        "namespace-rights" => [.. scope.PackageIds, manifest.Prefix],
        "publisher-rights" => [$"publisher:{manifest.Publisher}", $"owner:{manifest.Owner}"],
        "oidc-registration" => [$"{Manifest.RepositoryName}/publish.yml/{Manifest.PublicationEnvironment}", "https://www.nuget.org"],
        "protected-environment" => [Manifest.PublicationEnvironment, "required-reviewers", "prevent-self-review", "main-only"],
        _ => throw new ReleaseException("candidate-gate-kind")
    };

    private static IEnumerable<string> Archives(string directory, bool includeSymbols) =>
        Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
            .Where(file => file.EndsWith(".nupkg", StringComparison.OrdinalIgnoreCase) ||
                includeSymbols && file.EndsWith(".snupkg", StringComparison.OrdinalIgnoreCase))
            .Select(file => Path.GetRelativePath(directory, file));

    private static void InspectOriginals(string directory, ReleaseManifest manifest)
    {
        Manifest.ExactSet(Archives(directory, includeSymbols: true),
            manifest.Packages.Select(p => p.File), "candidate-original-family");
        foreach (PackageRecord package in manifest.Packages) InspectOriginal(directory, manifest, package);
    }

    private static void InspectOriginal(string directory, ReleaseManifest manifest, PackageRecord package)
    {
        Guard.Require(package.File == $"{package.Id}.{manifest.Version}.nupkg", "candidate-original-name");
        ArchiveContent archive = PackageArchive.Read(Manifest.ReadDigest(directory, new(package.File, package.Sha256)));
        Guard.Require(!archive.HasSignature, "local-package-must-be-unsigned");
        Manifest.VerifyMetadata(archive, package.Id, manifest);
    }

    [GeneratedRegex(@"^[0-9a-f]{40}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CommitPattern();
}
