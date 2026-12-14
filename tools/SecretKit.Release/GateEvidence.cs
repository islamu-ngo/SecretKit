using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.Release;

public static class EvidenceLimits
{
    public const int ReportBytes = 16 * 1024 * 1024;
    public const int RecordBytes = 32 * 1024 * 1024;
}

public sealed record CheckObservation(string Key, bool Passed, string ReasonCode);
public sealed record NativeCaseObservation(string Provider, string Operation, string Variant, string Scope,
    string Case, bool Passed, bool EffectObserved, string ReasonCode)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ObservationKind { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? FixtureSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WitnessSha256 { get; init; }
}
public sealed record PrerequisiteObservation(string Provider, string Scope, string Prerequisite, bool Confirmed);
public sealed record InstallationObservation(string OperatingSystem, string Architecture, string Framework,
    int ProcessExitCode, int ProjectReferences, bool IsolatedCache, string PackageSource)
{
    [JsonRequired] public string[]? Applications { get; init; }
}
public sealed record MachineReport(int SchemaVersion, string Purpose, string Kind, string Version,
    string SourceCommit, long RunId, int RunAttempt, long JobId, string Platform, string Environment,
    string ScopeSha256, FileDigest[] Inventories, PackageRecord[] Packages, ProviderScope[] ProviderScopes,
    DateTimeOffset StartedAt, DateTimeOffset CompletedAt, int Discovered, int Failed, int Skipped,
    int ExitCode, CheckObservation[] Checks, NativeCaseObservation[] NativeCases,
    PrerequisiteObservation[] Prerequisites, InstallationObservation? Installation);
public sealed record AuthorityAttestation(string Kind, string Subject, string Issuer, string Reviewer,
    DateTimeOffset ObservedAt, string EvidenceLocator, string EvidenceSha256, CheckObservation[] Checks);
public sealed record SemanticGateRecord(int SchemaVersion, MachineReport[] Reports, AuthorityAttestation? Attestation);
public sealed record ReportOrigin(string Kind, string Platform, long JobId, long ArtifactId,
    string ArtifactDigest, FileDigest Report, string Environment, string EnvironmentEvidence)
{
    [JsonRequired] public string? WitnessesSha256 { get; init; }
}
public sealed record EvidenceIndex(int SchemaVersion, string Kind, string Repository, string SourceCommit,
    string Version, long RunId, int RunAttempt, DateTimeOffset ReviewedAt, FileDigest[] Inventories,
    ReportOrigin[] Reports, AuthorityAttestation[] Attestations);

// This directory is populated by the trusted collector, outside the bundle.
// Its index is independently reviewed and hashed in protected approval. Neither
// the manifest nor a report may select its own oracle or establish job ownership.
public sealed class IndependentEvidence
{
    public string Directory { get; }
    internal EvidenceIndex Index { get; }
    public string IndexSha256 { get; }

    public IndependentEvidence(string directory)
    {
        Directory = Path.GetFullPath(directory);
        byte[] bytes = Manifest.ReadFile(Directory, "evidence-index.json", 4 * 1024 * 1024);
        Index = Manifest.Parse<EvidenceIndex>(bytes);
        IndexSha256 = Manifest.Hash(bytes);
    }

    internal DateTimeOffset Validate(ReleaseManifest manifest, ReleaseScope scope, bool candidate)
    {
        Guard.Require(Index.SchemaVersion == 1 && Index.Kind == "independent-release-evidence" &&
            Index.Repository == Manifest.RepositoryName && Index.SourceCommit == manifest.SourceCommit &&
            Index.Version == manifest.Version && Index.RunId == manifest.SourceRunId &&
            Index.RunAttempt > 0, "independent-evidence-binding");
        GateSemantics.SameFiles(Index.Inventories, scope.Inventories, "independent-inventories");
        Guard.Require(Manifest.Hash(Manifest.ReadFile(Directory, "THIRD-PARTY-NOTICES.md", 1024 * 1024)) ==
            manifest.NoticesSha256, "independent-source-notices");
        JsonElement run = Manifest.Parse<JsonElement>(Manifest.ReadFile(Directory, "run-metadata.json", 1024 * 1024));
        Guard.Require(run.GetProperty("id").GetInt64() == Index.RunId &&
            run.GetProperty("run_attempt").GetInt32() == Index.RunAttempt &&
            run.GetProperty("head_sha").GetString() == Index.SourceCommit &&
            run.GetProperty("head_branch").GetString() == "main" &&
            run.GetProperty("event").GetString() == "push" &&
            run.GetProperty("path").GetString() == ".github/workflows/verify.yml" &&
            run.GetProperty("repository").GetProperty("full_name").GetString() == Manifest.RepositoryName &&
            run.GetProperty("head_repository").GetProperty("full_name").GetString() == Manifest.RepositoryName,
            "report-run-provenance");
        string? status = run.GetProperty("status").GetString();
        Guard.Require(status == "completed" && run.GetProperty("conclusion").GetString() == "success" ||
            candidate && status == "in_progress", "report-run-status");
        DateTimeOffset created = run.GetProperty("created_at").GetDateTimeOffset();
        Guard.Require(Index.ReviewedAt >= created, "evidence-review-time");
        Manifest.ExactSet(Index.Reports.Select(r => r.Kind + "/" + r.Platform),
            GateSemantics.AutomatedKinds.SelectMany(k => GateSemantics.ReportPlatforms(k).Select(p => k + "/" + p)),
            "independent-report-coverage");
        Guard.Require(Index.Reports.All(r => r.JobId > 0 && r.ArtifactId > 0 &&
            Manifest.IsHash(r.ArtifactDigest) && Manifest.IsHash(r.Report.Sha256) &&
            r.Report.File == $"{r.ArtifactId}-report.json" &&
            r.Environment == GateSemantics.ReportEnvironment(r.Kind) &&
            Manifest.SafeLabel(r.EnvironmentEvidence)) &&
            Index.Reports.Select(r => r.ArtifactId).Distinct().Count() == Index.Reports.Length &&
            Index.Reports.Select(r => r.Report.File).Distinct().Count() == Index.Reports.Length,
            "independent-report-origin");
        if (scope.Policy == ReleaseProfile.Preview)
            ValidateWitnesses(scope);
        else
            Guard.Require(Index.Reports.All(r => r.WitnessesSha256 is null), "unexpected-preview-witnesses");
        Manifest.ExactSet(Index.Attestations.Select(a => a.Kind),
            Manifest.GateKinds.Except(GateSemantics.AutomatedKinds), "independent-attestation-coverage");
        foreach (AuthorityAttestation attestation in Index.Attestations)
        {
            Guard.Require(attestation.Subject == manifest.Owner && Manifest.SafeIdentity(attestation.Issuer) &&
                Manifest.SafeIdentity(attestation.Reviewer) && attestation.Reviewer != attestation.Issuer &&
                attestation.Reviewer != manifest.Publisher && attestation.Reviewer != manifest.Owner &&
                attestation.ObservedAt >= created &&
                attestation.ObservedAt <= Index.ReviewedAt && Manifest.SafeLabel(attestation.EvidenceLocator) &&
                Manifest.IsHash(attestation.EvidenceSha256), "authority-attestation");
        }
        return created;
    }

    private void ValidateWitnesses(ReleaseScope scope)
    {
        Guard.Require(Index.Reports.Select(r => r.JobId).Distinct().Count() == Index.Reports.Length &&
            Index.Reports.Select(r => r.ArtifactDigest).Distinct().Count() == Index.Reports.Length,
            "preview-origin-reuse");
        var fixtures = new HashSet<string>(StringComparer.Ordinal);
        var witnesses = new HashSet<string>(StringComparer.Ordinal);
        foreach (ReportOrigin origin in Index.Reports)
        {
            if (origin.Kind is not ("live-conformance" or "native-operations"))
            {
                Guard.Require(origin.WitnessesSha256 is null, "unexpected-preview-witnesses");
                continue;
            }
            MachineReport report = Manifest.Parse<MachineReport>(Manifest.ReadDigest(Directory, origin.Report),
                EvidenceLimits.ReportBytes);
            Guard.Require(origin.WitnessesSha256 == GateSemantics.WitnessDigest(report), "preview-witness-binding");
            GateSemantics.ValidatePreviewCases(report, scope, fixtures, witnesses);
        }
    }

    internal MachineReport ReadReport(ReportOrigin origin, MachineReport assertion, DateTimeOffset runCreatedAt)
    {
        byte[] bytes = Manifest.ReadDigest(Directory, origin.Report);
        // Exact serialization of parsed facts, not a synthetic marker, detects
        // a correctly rehashed bundled assertion substituted for the raw result.
        MachineReport raw = Manifest.Parse<MachineReport>(bytes, EvidenceLimits.ReportBytes);
        Guard.Require(JsonSerializer.Serialize(raw, Manifest.JsonOptions) ==
            JsonSerializer.Serialize(assertion, Manifest.JsonOptions), "independent-report-substitution");
        JsonElement job = Manifest.Parse<JsonElement>(Manifest.ReadFile(Directory,
            $"{origin.JobId}-job.json", 1024 * 1024));
        JsonElement artifact = Manifest.Parse<JsonElement>(Manifest.ReadFile(Directory,
            $"{origin.ArtifactId}-artifact.json", 1024 * 1024));
        Guard.Require(job.GetProperty("id").GetInt64() == origin.JobId &&
            job.GetProperty("run_id").GetInt64() == Index.RunId &&
            job.GetProperty("run_attempt").GetInt32() == Index.RunAttempt &&
            job.GetProperty("head_sha").GetString() == Index.SourceCommit &&
            job.GetProperty("name").GetString() == $"{origin.Kind}-{origin.Platform}" &&
            job.GetProperty("status").GetString() == "completed" &&
            job.GetProperty("conclusion").GetString() == "success", "report-job-origin");
        if (origin.WitnessesSha256 is not null)
            Guard.Require(job.TryGetProperty("labels", out JsonElement labels) && labels.ValueKind == JsonValueKind.Array &&
                labels.GetArrayLength() == 1 && labels[0].ValueKind == JsonValueKind.String &&
                labels[0].GetString() == $"secretkit-free-{origin.Platform.Split('-')[0]}-x64", "preview-runner");
        Guard.Require(artifact.GetProperty("id").GetInt64() == origin.ArtifactId &&
            !artifact.GetProperty("expired").GetBoolean() &&
            artifact.GetProperty("digest").GetString() == "sha256:" + origin.ArtifactDigest &&
            artifact.GetProperty("name").GetString() == $"secretkit-report-{origin.JobId}" &&
            artifact.GetProperty("workflow_run").GetProperty("id").GetInt64() == Index.RunId &&
            artifact.GetProperty("workflow_run").GetProperty("head_sha").GetString() == Index.SourceCommit,
            "report-artifact-origin");
        DateTimeOffset start = job.GetProperty("started_at").GetDateTimeOffset();
        DateTimeOffset finish = job.GetProperty("completed_at").GetDateTimeOffset();
        DateTimeOffset uploaded = artifact.GetProperty("created_at").GetDateTimeOffset();
        Guard.Require(runCreatedAt <= start && start <= raw.StartedAt && raw.StartedAt <= raw.CompletedAt &&
            raw.CompletedAt <= uploaded && uploaded <= finish && finish <= Index.ReviewedAt,
            "report-observation-time");
        return raw;
    }
}

public static class GateSemantics
{
    public static IReadOnlyList<string> Platforms { get; } =
        Array.AsReadOnly(new[] { "linux-x64-net10.0", "windows-x64-net10.0" });
    public static IReadOnlyList<string> AutomatedKinds { get; } = Array.AsReadOnly(new[]
    {
        "native-operations", "live-conformance", "compatibility-install", "provenance", "notices"
    });

    public static IEnumerable<string> ReportPlatforms(string kind) =>
        kind is "native-operations" or "live-conformance" or "compatibility-install" ? Platforms : ["none"];
    public static string ReportEnvironment(string kind) =>
        kind is "native-operations" or "live-conformance" ? "release-evidence" : "none";

    internal static void SameFiles(IEnumerable<FileDigest> actual, IEnumerable<FileDigest> expected, string code) =>
        Manifest.ExactSet(actual.Select(f => $"{f.File}/{f.Sha256}"), expected.Select(f => $"{f.File}/{f.Sha256}"), code);

    internal static void ValidateInstallation(MachineReport report, ReleaseScope scope)
    {
        if (report.Kind is "native-operations" or "live-conformance" or "compatibility-install")
        {
            InstallationObservation? installed = report.Installation;
            Guard.Require(installed is not null && installed.ProcessExitCode == 0 &&
                installed.ProjectReferences == 0 && installed.IsolatedCache &&
                installed.PackageSource == "candidate-only" && installed.Architecture == "x64" &&
                installed.Framework == "net10.0" && Platforms.Contains(report.Platform) &&
                $"{installed.OperatingSystem}-x64-net10.0" == report.Platform, "installed-process");
            if (scope.Policy == ReleaseProfile.Preview && report.Kind == "compatibility-install")
                Manifest.ExactSet(installed!.Applications ?? [], PlatformEvidence.PreviewApplications, "installed-applications");
            else
                Guard.Require(installed!.Applications is null, "unexpected-installed-applications");
        }
        else
            Guard.Require(report.Installation is null, "unexpected-installation");
    }

    internal static void Validate(SemanticGateRecord record, GateEvidence evidence, ReleaseManifest manifest,
        ReleaseScope scope, IReadOnlyList<AdmissionInventory> inventories, IndependentEvidence independent,
        DateTimeOffset runCreatedAt)
    {
        Guard.Require(record.SchemaVersion == 2, "gate-record-schema");
        if (!AutomatedKinds.Contains(evidence.Kind))
        {
            Guard.Require(record.Reports.Length == 0 && record.Attestation is not null, "attestation-kind");
            AuthorityAttestation attestation = record.Attestation!;
            AuthorityAttestation approved = independent.Index.Attestations.Single(a => a.Kind == evidence.Kind);
            Guard.Require(JsonSerializer.Serialize(attestation, Manifest.JsonOptions) ==
                JsonSerializer.Serialize(approved, Manifest.JsonOptions), "independent-attestation-substitution");
            ValidateChecks(attestation.Checks, evidence.Checks, "observed-checks", "observed-check-result");
            return;
        }

        Guard.Require(record.Attestation is null, "automated-kind");
        Manifest.ExactSet(record.Reports.Select(r => r.Platform), ReportPlatforms(evidence.Kind), "report-platforms");
        foreach (MachineReport assertion in record.Reports)
        {
            ReportOrigin origin = independent.Index.Reports.Single(r =>
                r.Kind == evidence.Kind && r.Platform == assertion.Platform);
            MachineReport report = independent.ReadReport(origin, assertion, runCreatedAt);
            Guard.Require(report.SchemaVersion == 2 && report.Purpose == "release-observation" &&
                report.Kind == evidence.Kind && report.Version == manifest.Version &&
                report.SourceCommit == manifest.SourceCommit && report.RunId == manifest.SourceRunId &&
                report.RunAttempt == independent.Index.RunAttempt && report.JobId == origin.JobId &&
                report.Environment == origin.Environment && report.ScopeSha256 == manifest.Scope.Sha256,
                "report-binding");
            SameFiles(report.Inventories, scope.Inventories, "report-inventories");
            Manifest.ExactSet(report.Packages.Select(p => $"{p.Id}/{p.File}/{p.Sha256}"),
                manifest.Packages.Select(p => $"{p.Id}/{p.File}/{p.Sha256}"), "report-package-bytes");
            Manifest.ExactSet(report.ProviderScopes.Select(s => JsonSerializer.Serialize(s, Manifest.JsonOptions)),
                scope.ProviderScopes.Select(s => JsonSerializer.Serialize(s, Manifest.JsonOptions)), "report-provider-scope");
            Guard.Require(report.ExitCode == 0 && report.Failed == 0 && report.Skipped == 0 &&
                report.Discovered > 0 && report.Checks.Length <= 65536 && report.NativeCases.Length <= 65536 &&
                report.Prerequisites.Length <= 65536 &&
                report.Discovered == (evidence.Kind is "native-operations" or "live-conformance"
                    ? report.NativeCases.Length : report.Checks.Length), "report-discovery");
            ValidateChecks(report.Checks, evidence.Kind == "compatibility-install" ? [report.Platform] : evidence.Checks,
                "observed-checks", "observed-check-result");
            ValidateInstallation(report, scope);
            if (evidence.Kind is not ("native-operations" or "live-conformance"))
            {
                Guard.Require(report.NativeCases.Length == 0 && report.Prerequisites.Length == 0, "unexpected-native-cases");
                continue;
            }

            Manifest.ExactSet(report.Prerequisites.Select(p => $"{p.Provider}/{p.Scope}/{p.Prerequisite}"),
                scope.ProviderScopes.SelectMany(s => inventories.Single(i => i.Provider == s.Provider)
                    .Operations.SelectMany(o => o.Prerequisites).Distinct()
                    .Select(p => $"{s.Provider}/{s.Label}/{p}")), "native-prerequisites");
            Guard.Require(report.Prerequisites.All(p => p.Confirmed), "native-prerequisite-unconfirmed");
            // The denominator comes from reviewed current admission, not passes.
            var expected = scope.NativeOperations.SelectMany(o =>
                inventories.Single(i => i.Provider == o.Provider).Operations.Single(i => i.Id == o.Operation)
                    .RequiredCases.Select(c => CaseKey(o.Provider, o.Operation, o.Variant, o.Scope, c)));
            Manifest.ExactSet(report.NativeCases.Select(CaseKey),
                expected, "native-case-coverage");
            Guard.Require(report.NativeCases.All(c => c.Passed && c.EffectObserved && c.ReasonCode == "observed"),
                "native-case-effect");
            ValidateCasePolicy(report, scope, inventories);
        }
    }

    internal static void ValidateCasePolicy(MachineReport report, ReleaseScope scope,
        IReadOnlyList<AdmissionInventory> inventories)
    {
        if (scope.Policy == ReleaseProfile.Preview)
        {
            var operations = inventories.Single().Operations;
            var ordered = scope.ProviderScopes.SelectMany(s => operations.SelectMany(o => o.Variants.SelectMany(v =>
                o.RequiredCases.Select(c => CaseKey(s.Provider, operation: o.Id, variant: v, scope: s.Label, @case: c)))));
            Guard.Require(report.NativeCases.Select(CaseKey).SequenceEqual(ordered), "preview-case-order");
            ValidatePreviewCases(report, scope);
        }
        else
            Guard.Require(report.NativeCases.All(c => c.ObservationKind is null && c.FixtureSha256 is null &&
                c.WitnessSha256 is null), "unexpected-preview-case");
    }

    // The protected index commits to the independent observer's ordered receipts for this job.
    public static string WitnessDigest(MachineReport report) =>
        Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(new
        {
            report.SourceCommit,
            report.Version,
            report.ScopeSha256,
            report.RunId,
            report.RunAttempt,
            report.JobId,
            report.Kind,
            report.Platform,
            Cases = report.NativeCases.Select(c => new
            {
                Key = CaseKey(c),
                c.ObservationKind,
                c.FixtureSha256,
                c.WitnessSha256
            })
        }, Manifest.JsonOptions));

    internal static void ValidatePreviewCases(MachineReport report, ReleaseScope scope,
        HashSet<string>? fixtures = null, HashSet<string>? witnesses = null)
    {
        fixtures ??= new(StringComparer.Ordinal);
        witnesses ??= new(StringComparer.Ordinal);
        Guard.Require(scope.Policy == ReleaseProfile.Preview && report.NativeCases.Length > 0 &&
            report.NativeCases.All(c => c.Provider == "Infisical" &&
                c.ObservationKind == ReleaseProfile.ObservationKind(c.Operation, c.Variant, c.Case) &&
                c.FixtureSha256 is not null && Manifest.IsHash(c.FixtureSha256) &&
                c.WitnessSha256 is not null && Manifest.IsHash(c.WitnessSha256) && witnesses.Add(c.WitnessSha256)),
            "preview-case-observation");
        foreach (var group in report.NativeCases.GroupBy(c => c.Scope))
        {
            string fixture = group.First().FixtureSha256!;
            Guard.Require(fixtures.Add(fixture) && group.All(c => c.FixtureSha256 == fixture),
                "preview-fixture-binding");
        }
    }

    internal static string CaseKey(NativeCaseObservation observation) =>
        CaseKey(observation.Provider, observation.Operation, observation.Variant, observation.Scope, observation.Case);

    internal static string CaseKey(string provider, string operation, string variant, string scope, string @case) =>
        $"{provider}/{operation}/{Uri.EscapeDataString(variant)}/{scope}/{@case}";

    internal static void ValidateChecks(CheckObservation[] checks, IEnumerable<string> expected,
        string coverageError, string resultError)
    {
        Manifest.ExactSet(checks.Select(c => c.Key), expected, coverageError);
        Guard.Require(checks.All(c => c.Passed && c.ReasonCode == "observed"), resultError);
    }
}
