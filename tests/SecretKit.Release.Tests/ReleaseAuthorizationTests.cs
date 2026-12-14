using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class ReleaseAuthorizationTests
{
    private static readonly DateTimeOffset Now = new(year: 2026, month: 10, day: 12, hour: 12, minute: 0, second: 0, TimeSpan.Zero);
    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private static readonly string Hash = new('a', 64);
    private static readonly string Head = new('b', 64);
    private static Approval Approval() => new(ManifestSha256: Hash, SourceCommit: new string('c', 40), Version: "0.1.0-preview.1",
        SourceRunId: 12, ArtifactId: 34, ArtifactDigest: Hash, ScopeSha256: Hash, Publisher: "publisher", Owner: "owner", RepositoryCertificateSha256: Hash, JournalHead: Head, EvidenceSha256: Hash);
    private static OriginalAdmission Original(TimeSpan age) => new(2, Policy: ReleaseProfile.Complete, ManifestSha256: Hash, EvidenceSha256: Hash, 34, Hash, AdmittedAt: Now - age, ProducerCompletedAt: Now - age);
    private static ActionAuthorization Action(TimeSpan age) => new(2, Policy: ReleaseProfile.Complete, Kind: "protected-mutation-action",
        ManifestSha256: Hash, JournalHead: Head, Now - age, "independent-reviewer", RightsConfirmed: true, EnvironmentConfirmed: true, Revoked: false,
        PackageId: Manifest.PackageIds[0], PackageSha256: Hash, ExecutionAttempt: "12-1", WorkflowCommit: new string('c', 40));

    [Test]
    public async Task OriginalAgeCannotBeResetWhilePreservingTheEvidenceDigest()
    {
        using var bundle = new TestBundle();
        var independent = new IndependentEvidence(bundle.OracleRoot);
        OriginalAdmission original = new(2, Policy: ReleaseProfile.Complete, bundle.Approval.ManifestSha256,
            EvidenceSha256: independent.IndexSha256, bundle.Approval.ArtifactId, bundle.Approval.ArtifactDigest,
            AdmittedAt: independent.Index.ReviewedAt, ProducerCompletedAt: TestBundle.RunStart.AddMinutes(6));
        bundle.WriteOracle("producer-job.json", new
        {
            run_id = 12,
            run_attempt = 1,
            head_sha = TestBundle.Commit,
            name = "candidate",
            status = "completed",
            conclusion = "success",
            completed_at = original.ProducerCompletedAt
        });
        ReleaseAuthorization.BindOriginal(original, independent);
        await Assert.That(() => ReleaseAuthorization.BindOriginal(
            original with { AdmittedAt = original.AdmittedAt.AddTicks(1) }, independent))
            .Throws<ReleaseException>();
        await Assert.That(() => ReleaseAuthorization.BindOriginal(
            original with { ProducerCompletedAt = original.ProducerCompletedAt.AddTicks(1) }, independent))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("candidate-short")]
    [Arguments("report-short")]
    [Arguments("candidate-expired")]
    [Arguments("report-expired")]
    public async Task ActualRetentionMustCoverOriginalCompletionNotReviewDate(string fault)
    {
        using var bundle = new TestBundle();
        var independent = new IndependentEvidence(bundle.OracleRoot);
        OriginalAdmission original = new(2, Policy: ReleaseProfile.Complete, bundle.Approval.ManifestSha256,
            EvidenceSha256: independent.IndexSha256, bundle.Approval.ArtifactId, bundle.Approval.ArtifactDigest,
            AdmittedAt: independent.Index.ReviewedAt, ProducerCompletedAt: TestBundle.RunStart.AddMinutes(6));
        DateTimeOffset horizon = original.ProducerCompletedAt.AddDays(90);
        bundle.WriteOracle("artifact-metadata.json", new
        {
            expired = fault == "candidate-expired",
            expires_at = fault == "candidate-short" ? horizon.AddTicks(-1) : horizon
        });
        foreach (ReportOrigin report in independent.Index.Reports)
        {
            bundle.WriteOracle($"{report.ArtifactId}-artifact.json", new
            {
                expired = fault == "report-expired",
                expires_at = fault == "report-short" ? horizon.AddTicks(-1) : horizon
            });
        }
        Action check = () => ReleaseAuthorization.ValidateRetention(original, independent);
        if (fault == "valid")
            check();
        else
            await Assert.That(check).Throws<ReleaseException>();
    }

    [Test]
    public void IntactOlderOriginalPermitsObservationButNotImplicitMutation()
    {
        OriginalAdmission original = Original(TimeSpan.FromDays(30));
        ReleaseAuthorization.Validate(AuthorizationPurpose.ReadOnlyRecovery, original,
            Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock());
        ReleaseAuthorization.Validate(AuthorizationPurpose.MutationAction, original,
            Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, Action(TimeSpan.FromHours(1)), new Clock());
    }

    [Test]
    [Arguments(AuthorizationPurpose.InitialAdmission, 24.0)]
    [Arguments(AuthorizationPurpose.ReadOnlyRecovery, 2160.0)]
    public async Task JustOverExpiryIsRejected(AuthorizationPurpose purpose, double hours)
    {
        await Assert.That(() => ReleaseAuthorization.Validate(purpose, Original(TimeSpan.FromHours(hours).Add(TimeSpan.FromTicks(1))),
            Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock())).Throws<ReleaseException>();
    }

    [Test]
    public void EqualityAtEachBoundaryRemainsValid()
    {
        ReleaseAuthorization.Validate(AuthorizationPurpose.InitialAdmission,
            Original(TimeSpan.FromHours(24)),
            Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock());
        ReleaseAuthorization.Validate(AuthorizationPurpose.ReadOnlyRecovery,
            Original(TimeSpan.FromDays(90)),
            Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock());
        ReleaseAuthorization.Validate(AuthorizationPurpose.MutationAction,
            Original(TimeSpan.FromDays(30)), Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true,
            Action(TimeSpan.FromHours(24)), new Clock());
    }

    [Test]
    public async Task LaterAdmissionCannotExtendTheOriginalRecoveryWindow()
    {
        OriginalAdmission original = Original(TimeSpan.FromDays(90).Add(TimeSpan.FromTicks(1)));
        original = original with { AdmittedAt = original.ProducerCompletedAt.AddHours(23) };
        await Assert.That(() => ReleaseAuthorization.Validate(AuthorizationPurpose.ReadOnlyRecovery,
            original, Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock())).Throws<ReleaseException>();
    }

    [Test]
    public async Task AdmissionAfterProductionWindowNeverCreatesRecoveryEligibility()
    {
        OriginalAdmission original = Original(TimeSpan.FromDays(30)) with
        {
            AdmittedAt = Now.AddDays(-29).AddTicks(1)
        };
        await Assert.That(() => ReleaseAuthorization.Validate(AuthorizationPurpose.ReadOnlyRecovery,
            original, Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock()))
            .Throws<ReleaseException>().WithMessage("original-admission-binding");
    }

    [Test]
    public async Task AdmissionBeforeProducerCompletionCannotAuthorizeRelease()
    {
        OriginalAdmission original = Original(TimeSpan.FromHours(1));
        original = original with { AdmittedAt = original.ProducerCompletedAt.AddTicks(-1) };

        await Assert.That(() => ReleaseAuthorization.Validate(AuthorizationPurpose.InitialAdmission,
            original, Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, null, new Clock()))
            .Throws<ReleaseException>().WithMessage("original-admission-binding");
    }

    [Test]
    [Arguments(ReleaseProfile.Complete)]
    [Arguments(ReleaseProfile.Preview)]
    public async Task TransactionBindsPolicyManifestAndExactPackage(string policy)
    {
        using var bundle = new TestBundle(policy);
        VerifiedRelease release = bundle.Verify();
        using var journal = new Journal(bundle.JournalPath, release);
        journal.Save(journal.Head.Packages);
        var action = Action(TimeSpan.Zero) with
        {
            Policy = policy,
            ManifestSha256 = release.ManifestSha256,
            JournalHead = journal.HeadSha256,
            PackageSha256 = release.Originals["SecretKit.Core"].Sha256,
            WorkflowCommit = TestBundle.Commit
        };
        void Check(ActionAuthorization proposed) =>
            ReleaseAuthorization.ValidateTransaction(proposed, journal, release, packageId: proposed.PackageId,
                attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: false);
        Check(action);
        string other = policy == ReleaseProfile.Preview ? ReleaseProfile.Complete : ReleaseProfile.Preview;
        await Assert.That(() => Check(action with { Policy = other })).Throws<ReleaseException>();
        await Assert.That(() => Check(action with { ManifestSha256 = Hash })).Throws<ReleaseException>();
        await Assert.That(() => Check(action with { PackageSha256 = Hash })).Throws<ReleaseException>();
        await Assert.That(() => Check(action with { PackageId = "SecretKit.AzureKeyVault" })).Throws<ReleaseException>();
    }

    [Test]
    public async Task OneApprovalPermitsOnlyTheExactPreparedSuccessor()
    {
        using var bundle = new TestBundle();
        VerifiedRelease release = bundle.Verify();
        using var journal = new Journal(Path.Combine(bundle.Root, "journal"), release);
        journal.Save(journal.Head.Packages);
        string package = Manifest.PackageIds[0];
        ActionAuthorization action = Action(TimeSpan.Zero) with
        {
            ManifestSha256 = release.ManifestSha256,
            JournalHead = journal.HeadSha256,
            PackageSha256 = release.Manifest.Packages.Single(p => p.Id == package).Sha256,
            WorkflowCommit = TestBundle.Commit
        };
        ReleaseAuthorization.ValidateTransaction(action, journal, release, packageId: package, attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: false);
        var publication = new Publication(release, journal, new NoFeed());
        await Assert.That(publication.Prepare(id: package, attempt: "12-1")).IsTrue();
        ReleaseAuthorization.ValidateTransaction(action, journal, release, packageId: package, attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: true);
        await Assert.That(() => ReleaseAuthorization.ValidateTransaction(action, journal, release,
            packageId: package, attempt: "12-2", workflowCommit: TestBundle.Commit, dispatch: true)).Throws<ReleaseException>();
        await Assert.That(() => ReleaseAuthorization.ValidateTransaction(action, journal, release,
            packageId: Manifest.PackageIds[1], attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: true)).Throws<ReleaseException>();
        journal.Save(journal.Head.Packages);
        await Assert.That(() => ReleaseAuthorization.ValidateTransaction(action, journal, release,
            packageId: package, attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: true))
            .Throws<ReleaseException>().WithMessage("action-successor-head");
        await Assert.That(journal.Head.Packages.Single(p => p.Id == package).State).IsEqualTo("unknown");
    }

    [Test]
    public async Task MutationCannotStartAtAnUnapprovedJournalHead()
    {
        using var bundle = new TestBundle();
        VerifiedRelease release = bundle.Verify();
        using var journal = new Journal(bundle.JournalPath, release);
        journal.Save(journal.Head.Packages);
        string package = Manifest.PackageIds[0];
        ActionAuthorization action = Action(TimeSpan.Zero) with
        {
            ManifestSha256 = release.ManifestSha256,
            JournalHead = journal.HeadSha256,
            PackageSha256 = release.Manifest.Packages.Single(p => p.Id == package).Sha256,
            WorkflowCommit = TestBundle.Commit
        };
        action = action with { JournalHead = action.JournalHead == Head ? Hash : Head };

        await Assert.That(() => ReleaseAuthorization.ValidateTransaction(action, journal, release,
            packageId: package, attempt: "12-1", workflowCommit: TestBundle.Commit, dispatch: false))
            .Throws<ReleaseException>().WithMessage("action-starting-head");
    }

    [Test]
    [Arguments("previous-hash")]
    [Arguments("sequence")]
    public async Task PersistedPreparedCheckpointMustLinkToItsImmediatePredecessor(string fault)
    {
        using var bundle = new TestBundle();
        VerifiedRelease release = bundle.Verify();
        string package = Manifest.PackageIds[0];
        using (var journal = new Journal(bundle.JournalPath, release))
        {
            journal.Save(journal.Head.Packages);
            PackageState pending = journal.Head.Packages.Single(p => p.Id == package);
            journal.Set(pending with { State = "unknown", Attempt = "12-1" });
            Checkpoint prepared = journal.Head;
            Checkpoint broken = fault switch
            {
                "previous-hash" => prepared with { PreviousSha256 = prepared.PreviousSha256 == Head ? Hash : Head },
                "sequence" => prepared with { Sequence = prepared.Sequence + 1 },
                _ => throw new InvalidOperationException()
            };
            // Keep the filename intact so the checkpoint record, not the filename, is checked.
            File.WriteAllBytes(Path.Combine(bundle.JournalPath, $"{prepared.Sequence:D6}.json"),
                JsonSerializer.SerializeToUtf8Bytes(broken, Manifest.JsonOptions));
        }

        await Assert.That(() =>
        {
            using var journal = new Journal(bundle.JournalPath, release);
        }).Throws<ReleaseException>().WithMessage("journal-chain");
    }

    private sealed class NoFeed : IPackageFeed
    {
        public Task<byte[]?> DownloadAsync(string id, string version, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("No feed operation is authorized.");
        public Task VerifySignatureAsync(byte[] package, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("No feed operation is authorized.");
        public Task<bool> PushAsync(string id, byte[] package, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("No feed operation is authorized.");
    }

    [Test]
    [Arguments("valid")]
    [Arguments("expired")]
    [Arguments("digest")]
    [Arguments("run")]
    [Arguments("attempt")]
    [Arguments("source")]
    [Arguments("id")]
    [Arguments("retention")]
    [Arguments("retention-boundary")]
    public async Task PersistedCheckpointMustBelongToTheExactUninterruptedExecution(string fault)
    {
        using var bundle = new TestBundle();
        bundle.WriteOracle("checkpoint.json", new
        {
            id = fault == "id" ? 35 : 34,
            expired = fault == "expired",
            expires_at = fault == "retention" ? Now.AddDays(90).AddTicks(-1) :
                fault == "retention-boundary" ? Now.AddDays(90) : Now.AddDays(120),
            digest = "sha256:" + (fault == "digest" ? Head : Hash),
            name = fault == "attempt" ? "publication-checkpoint-12-2-before" : "publication-checkpoint-12-1-before",
            workflow_run = new
            {
                id = fault == "run" ? 13 : 12,
                head_sha = fault == "source" ? new string('d', 40) : TestBundle.Commit
            }
        });
        Action check = () => Program.ValidateCheckpointMetadata(
            Path.Combine(bundle.OracleRoot, "checkpoint.json"), 34, Hash, 12, executionAttempt: "1", workflowCommit: TestBundle.Commit, Original(TimeSpan.Zero));
        if (fault is "valid" or "retention-boundary")
            check();
        else
            await Assert.That(check).Throws<ReleaseException>();
    }

    [Test]
    [Arguments(0, false)]
    [Arguments(0, true)]
    [Arguments(89, false)]
    [Arguments(89, true)]
    public async Task CheckpointRetentionUsesOriginalCompletionWithoutRenewingRecovery(int ageDays, bool shorter)
    {
        using var bundle = new TestBundle();
        OriginalAdmission original = Original(TimeSpan.FromDays(ageDays));
        bundle.WriteOracle("checkpoint.json", new
        {
            id = 34,
            expired = false,
            expires_at = original.ProducerCompletedAt.AddDays(90).AddTicks(shorter ? -1 : 0),
            digest = "sha256:" + Hash,
            name = "publication-checkpoint-12-1-before",
            workflow_run = new { id = 12, head_sha = TestBundle.Commit }
        });

        Action check = () => Program.ValidateCheckpointMetadata(
            Path.Combine(bundle.OracleRoot, "checkpoint.json"), 34, Hash, 12, executionAttempt: "1", workflowCommit: TestBundle.Commit, original);

        if (shorter)
            await Assert.That(check).Throws<ReleaseException>().WithMessage("checkpoint-retention-window");
        else
            check();
    }

    [Test]
    [Arguments("missing")]
    [Arguments("malformed")]
    [Arguments("wrong-type")]
    public async Task CheckpointWithoutValidRetentionEvidenceFailsClosed(string fault)
    {
        using var bundle = new TestBundle();
        var metadata = new JsonObject
        {
            ["id"] = 34,
            ["expired"] = false,
            ["digest"] = "sha256:" + Hash,
            ["name"] = "publication-checkpoint-12-1-before",
            ["workflow_run"] = new JsonObject { ["id"] = 12, ["head_sha"] = TestBundle.Commit }
        };
        if (fault == "malformed") metadata["expires_at"] = "not-a-timestamp";
        if (fault == "wrong-type") metadata["expires_at"] = 12;
        bundle.WriteOracle("checkpoint.json", metadata);

        await Assert.That(() => Program.ValidateCheckpointMetadata(
            Path.Combine(bundle.OracleRoot, "checkpoint.json"), 34, Hash, 12, executionAttempt: "1", workflowCommit: TestBundle.Commit, Original(TimeSpan.Zero)))
            .Throws<ReleaseException>().WithMessage("checkpoint-retention-window");
    }

    [Test]
    [Arguments("absent")]
    [Arguments("expired")]
    [Arguments("future")]
    [Arguments("revoked")]
    [Arguments("rights")]
    [Arguments("environment")]
    [Arguments("manifest")]
    [Arguments("head")]
    [Arguments("self-review")]
    [Arguments("owner-review")]
    [Arguments("policy")]
    [Arguments("old-schema")]
    public async Task OlderOriginalNeverRenewsMissingOrInvalidActionAuthority(string fault)
    {
        ActionAuthorization? action = Action(TimeSpan.FromHours(1));
        action = fault switch
        {
            "absent" => null,
            "expired" => action with { ApprovedAt = Now.AddHours(-24).AddTicks(-1) },
            "future" => action with { ApprovedAt = Now.AddTicks(1) },
            "revoked" => action with { Revoked = true },
            "rights" => action with { RightsConfirmed = false },
            "environment" => action with { EnvironmentConfirmed = false },
            "manifest" => action with { ManifestSha256 = new string('d', 64) },
            "head" => action with { JournalHead = new string('d', 64) },
            "self-review" => action with { Reviewer = "publisher" },
            "owner-review" => action with { Reviewer = "owner" },
            "policy" => action with { Policy = ReleaseProfile.Preview },
            "old-schema" => action with { SchemaVersion = 1 },
            _ => throw new InvalidOperationException()
        };
        string reason = fault == "absent" ? "mutation-authorization-required" : "mutation-authorization-invalid";
        await Assert.That(() => ReleaseAuthorization.Validate(AuthorizationPurpose.MutationAction,
            Original(TimeSpan.FromDays(30)), Approval(), manifestSha256: Hash, journalHead: Head, artifactAvailable: true, action, new Clock()))
            .Throws<ReleaseException>().WithMessage(reason);
    }

    [Test]
    [Arguments("future-original")]
    [Arguments("unavailable")]
    [Arguments("different-original")]
    [Arguments("different-evidence")]
    [Arguments("recovery-with-action")]
    [Arguments("policy")]
    [Arguments("old-schema")]
    public async Task RecoveryCannotResetOrSubstituteOriginalHistory(string fault)
    {
        OriginalAdmission original = Original(TimeSpan.FromDays(30));
        original = fault switch
        {
            "future-original" => original with { AdmittedAt = Now.AddTicks(1) },
            "different-original" => original with { ManifestSha256 = new string('d', 64) },
            "different-evidence" => original with { EvidenceSha256 = new string('d', 64) },
            "policy" => original with { Policy = "other" },
            "old-schema" => original with { SchemaVersion = 1 },
            _ => original
        };
        await Assert.That(() => ReleaseAuthorization.Validate(AuthorizationPurpose.ReadOnlyRecovery,
            original, Approval(), manifestSha256: Hash, journalHead: Head, fault != "unavailable",
            fault == "recovery-with-action" ? Action(TimeSpan.Zero) : null, new Clock()))
            .Throws<ReleaseException>().WithMessage(fault == "recovery-with-action"
                ? "recovery-mutation-authority" : "original-admission-binding");
    }
}
