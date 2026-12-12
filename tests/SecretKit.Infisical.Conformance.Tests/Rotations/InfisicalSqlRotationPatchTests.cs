using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalSqlRotationPatchTests
{
    public static IEnumerable<(string Profile, string Variant, string Boundary)> Cases()
    {
        foreach (string profile in new[] { "Postgres", "MySql", "MsSql" })
        {
            var binding = InfisicalDatabaseFamilies.Bindings[$"i.management.{profile}SecretRotationOperations.Update"];
            foreach (string variant in binding.Variants)
                foreach (string boundary in new[] { "selected-contract", "independent-effect", "denied-authority",
                    "cancellation-boundary", "lost-response-no-replay" })
                    yield return (profile, variant, boundary);
        }
    }

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task PopulatedSiblingContrastsUseUnchangedRequiredMembersAndIndependentCompletion(
        string profile, string variant, string boundary)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture();
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile, variant, boundary));
        await Assert.That(result.Passed).IsTrue().Because($"{profile}/{variant}/{boundary}: {result.ReasonCode}");
        await Assert.That(fixture.SetupParameters.Single().ContainsKey("passwordRequirements")).IsTrue();
        await Assert.That(fixture.SetupParameters.Single().ContainsKey("rotationStatement")).IsTrue();
        await Assert.That(fixture.SetupParameters.Single()["passwordRequirements"]!["allowedSymbols"]!.GetValue<string>()).IsEqualTo("!@");
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Projects.Count).IsEqualTo(0);
        await Assert.That(fixture.ProjectDeletionAttempts).IsEqualTo(1);
        await Assert.That(fixture.BorrowedIntact).IsTrue();
        var source = fixture.Sources.Single();
        await Assert.That(source.SeedReceipt).IsEqualTo(DispatchEvidence.Applied);
        if (variant == "patch.empty" && boundary == "independent-effect")
        {
            await Assert.That(source.SeedCommits.Single()).IsEqualTo(fixture.SeedReplyId);
            await Assert.That(source.ReadAttempts).IsGreaterThan(0);
            await Assert.That(fixture.RotationGetAttempts).IsGreaterThan(0);
            await Assert.That(source.ControlAttempts).IsEqualTo(1);
            await Assert.That(fixture.RotationPatchAttempts).IsEqualTo(SqlRotationPatchTrial.RejectionControls.Length + 1);
        }
        await Assert.That(source.CompletedCallbacks).IsEqualTo(1);
        await Assert.That(source.CallerReceipt).IsEqualTo(boundary switch
        {
            "lost-response-no-replay" => DispatchEvidence.PossiblyDispatched,
            "cancellation-boundary" => DispatchEvidence.NotDispatched,
            "denied-authority" => DispatchEvidence.Rejected,
            _ => DispatchEvidence.Applied
        });
        await Assert.That(source.Registrations).IsEqualTo(0);
        await Assert.That(source.RecoveryRoots.Distinct().Count()).IsEqualTo(1);
        if (variant == "patch.empty" && boundary is "selected-contract" or "independent-effect" or "lost-response-no-replay")
            await Assert.That(fixture.Patches.Single().Count).IsEqualTo(0);
    }

    [Test]
    [Arguments("Postgres", "SqlRotationParameters.passwordRequirements.omitted")]
    [Arguments("MySql", "SqlRotationParameters.rotationStatement.omitted")]
    [Arguments("MsSql", "SqlRotationPasswordRequirements.allowedSymbols.omitted")]
    public async Task RecursiveMergeCannotCertifyReplacementOfPopulatedSiblings(string profile, string variant)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture("deep-merge");
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile, variant));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.BorrowedIntact).IsTrue();
    }

    [Test]
    [Arguments("nonce")]
    [Arguments("case")]
    [Arguments("root")]
    [Arguments("version")]
    [Arguments("deployment")]
    [Arguments("source")]
    [Arguments("clock")]
    [Arguments("epoch")]
    [Arguments("ignored-patch")]
    [Arguments("echo-only")]
    public async Task SubstitutedSourceAndUnchangedStorageCannotQualify(string mode)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture(mode);
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile: "Postgres",
            variant: "SqlSecretRotationUpdate.name.value"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Sources.Single().Registrations).IsEqualTo(0);
        await Assert.That(fixture.Sources.Single().RecoveryRoots.Distinct().Count()).IsEqualTo(1);
    }

    [Test]
    [Arguments("Postgres", "seed-reply-id")]
    [Arguments("MySql", "seed-reply-id")]
    [Arguments("MsSql", "seed-reply-id")]
    [Arguments("Postgres", "seed-binding")]
    [Arguments("Postgres", "seed-duplicate")]
    [Arguments("Postgres", "seed-no-commit")]
    [Arguments("Postgres", "seed-pending")]
    [Arguments("Postgres", "seed-lock")]
    [Arguments("Postgres", "seed-late")]
    public async Task UnmatchedSeedCannotSelectAnObservationOrPatch(string profile, string mode)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture(mode);
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile, variant: "patch.empty"));
        var source = fixture.Sources.Single();
        string committed = source.SeedCommits.Single();
        await Assert.That(source.SeedStarts).IsEqualTo(1);
        await Assert.That(source.SeedReceipt).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(Guid.TryParseExact(input: fixture.SeedReplyId, format: "D", out _)).IsTrue();
        await Assert.That(committed == fixture.SeedReplyId).IsEqualTo(mode != "seed-reply-id");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(source.ReadAttempts).IsEqualTo(0);
        await Assert.That(fixture.RotationGetAttempts).IsEqualTo(0);
        await Assert.That(source.ControlAttempts).IsEqualTo(0);
        await Assert.That(fixture.RotationPatchAttempts).IsEqualTo(0);
        await Assert.That(source.CompletedCallbacks).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(source.Registrations).IsEqualTo(0);
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    [Test]
    [Arguments("arm-loss")]
    [Arguments("bootstrap-loss")]
    public async Task LostBootstrapRepliesRecoverOnlyTheOriginalRoot(string mode)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture(mode);
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile: "MySql", variant: "patch.empty"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Patches.Count).IsEqualTo(0);
        var source = fixture.Sources.Single();
        await Assert.That(source.SeedCommits.Count).IsEqualTo(mode == "bootstrap-loss" ? 1 : 0);
        await Assert.That(source.SeedReceipt).IsNull();
        await Assert.That(source.ReadAttempts).IsEqualTo(0);
        await Assert.That(fixture.Sources.Single().Registrations).IsEqualTo(0);
        await Assert.That(fixture.Sources.Single().RecoveryRoots.Distinct().Count()).IsEqualTo(1);
        await Assert.That(fixture.BorrowedIntact).IsTrue();
    }

    [Test]
    [Arguments("Postgres", "unsettled")]
    [Arguments("MySql", "unsettled")]
    [Arguments("MsSql", "unsettled")]
    [Arguments("Postgres", "borrowed-damage")]
    [Arguments("MySql", "borrowed-damage")]
    [Arguments("MsSql", "borrowed-damage")]
    public async Task UnsettledWorkOrBorrowedDamageCannotBeForceCleaned(string profile, string mode)
    {
        await using var fixture = new InfisicalSqlRotationPatchFixture(mode);
        var result = await fixture.RunAsync(InfisicalSqlRotationPatchFixture.Definition(profile, variant: "patch.empty",
            boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.Patches.Count).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.ProjectDeletionAttempts).IsEqualTo(0);
        await Assert.That(fixture.Projects.Count).IsEqualTo(1);
    }
}
