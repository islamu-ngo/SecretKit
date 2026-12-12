using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalWorkloadTransitionEffectTests
{
    public static IEnumerable<(string Operation, string Variant, string Boundary)> Cases() =>
        InfisicalWorkloadTransitionCalibrationTests.Cases();
    internal const string UpdateKubernetes = WorkloadTransitionContract.Prefix + "UpdateKubernetesAuth";
    internal const string UpdateOidc = WorkloadTransitionContract.Prefix + "UpdateOidcAuth";

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task OptionalOperatorProvesActualMutationLoginAndFreshAccess(string operation, string variant, string boundary)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        var result = await RunAsync(provider, operation, variant, boundary);
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(provider.Source.Opens).IsEqualTo(1);
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        await Assert.That(provider.Source.Releases).IsEqualTo(1);
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.BorrowedPreserved).IsTrue();
        await Assert.That(provider.Copies.All(b => b.All(v => v == 0))).IsTrue();
        await Assert.That(provider.Originals).IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
    }

    [Test]
    [Arguments("ignored-mutation")]
    [Arguments("partial")]
    [Arguments("template-copy-unchanged")]
    [Arguments("wrong-reviewer")]
    [Arguments("fallback-reviewer")]
    [Arguments("wrong-issued-principal")]
    [Arguments("issuer-join")]
    [Arguments("source-echo")]
    [Arguments("review-revision")]
    [Arguments("review-duplicate")]
    [Arguments("access-principal")]
    [Arguments("runtime-fallback")]
    [Arguments("duplicate-request")]
    [Arguments("wrong-epoch")]
    [Arguments("wrong-deployment")]
    [Arguments("journal-schema")]
    [Arguments("commit-cause")]
    [Arguments("commit-predecessor")]
    [Arguments("intent-hash")]
    [Arguments("unterminated")]
    [Arguments("replay")]
    [Arguments("unheld-window")]
    [Arguments("unenrolled")]
    [Arguments("lost-reserve")]
    [Arguments("lost-open")]
    [Arguments("partial-open")]
    [Arguments("lost-arm")]
    [Arguments("cleanup-residual")]
    [Arguments("cleanup-incomplete-inventory")]
    [Arguments("cleanup-token-inventory")]
    [Arguments("borrowed-mutated")]
    public async Task IndependentFaultCannotBecomeAQualifiedEffect(string fault)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture(fault);
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        bool quarantined = fault is "cleanup-residual" or "cleanup-incomplete-inventory" or
            "cleanup-token-inventory" or "borrowed-mutated" or "unterminated" or "replay" or "source-echo";
        await Assert.That(provider.Source.Registrations).IsEqualTo(quarantined ? 1 : 0);
        if (!quarantined) await Assert.That(provider.Remaining).IsEqualTo(0);
        if (fault != "borrowed-mutated") await Assert.That(provider.BorrowedPreserved).IsTrue();
        if (fault is "cleanup-residual" or "cleanup-incomplete-inventory" or "cleanup-token-inventory")
            await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        if (fault == "source-echo")
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        if (quarantined)
            await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    [Arguments("ignored-mutation")]
    [Arguments("template-copy-unchanged")]
    [Arguments("issuer-join")]
    public async Task OidcTemplateEffectsAlsoRejectIndependentFaults(string fault)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture(fault);
        var result = await RunAsync(provider, operation: UpdateOidc, variant: "templateId.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(provider.Remaining).IsEqualTo(0);
    }

    [Test]
    [Arguments("lost-nonapplied", true, 0)]
    [Arguments("partial", false, 1)]
    [Arguments("", true, 1)]
    public async Task LostOriginalUsesCausalCommitJournalNotSdkEcho(string fault, bool passed, int commits)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture(fault);
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "lost-response-no-replay");
        await Assert.That(result.Passed).IsEqualTo(passed);
        await Assert.That(provider.Source.Fences.Single().Commits.Length).IsEqualTo(commits);
        await Assert.That(provider.Source.Fences.Single().Requests.Length).IsEqualTo(1);
        await Assert.That(provider.Originals).IsEqualTo(1);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.BorrowedPreserved).IsTrue();
    }

    [Test]
    [Arguments("cleanup-incomplete-inventory")]
    [Arguments("cleanup-token-inventory")]
    [Arguments("unterminated")]
    [Arguments("replay")]
    [Arguments("borrowed-mutated")]
    public async Task IneligibleWorkloadRecoveryCannotAuthorizeResourceRemovalOrDropRegistration(string fault)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture(fault);
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsGreaterThan(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("ignored-mutation", "effect-mismatch")]
    [Arguments("lost-open", "observer-unavailable")]
    public async Task RejectedWorkloadRecoveryRetainsPrimaryDiagnosisAndOwnedResources(string fault, string expectedReason)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture(fault) { SecondaryFault = "recover-incomplete" };
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsGreaterThan(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("undeclared")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("matching")]
    public async Task NativeWorkloadTransitionChecksScopeBeforeCapabilityBearingReserve(string declaration)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        var nativeInput = InfisicalWorkloadTransitionCalibrationTests.Input(
            revision: NativeEnvironment.AdmittedManagementRelease, deployment: "owned-local");
        NativeProviderScope[] scopes = declaration switch
        {
            "matching" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = NativeEnvironment.AdmittedManagementRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "stale" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = "v0.166.3",
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "other-deployment" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "other-deployment",
                ApiVersion = NativeEnvironment.AdmittedManagementRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "other-scope" => [new()
            {
                Label = "other-scope",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = NativeEnvironment.AdmittedManagementRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            _ => []
        };
        using var env = provider.Environment(
            InfisicalWorkloadTransitionCalibrationTests.Families(nativeInput),
            declaredScopes: scopes);
        var d = InfisicalWorkloadTransitionCalibrationTests.Definition(operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [d],
            workloadTransitionTransport: provider.Source.Transport);
        var result = (await NativeCaseRunner.RunAsync(registry, [d], CancellationToken.None)).Single();
        if (declaration == "matching")
        {
            await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
            await Assert.That(provider.Source.Opens).IsEqualTo(1);
            await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
            await Assert.That(provider.Source.Releases).IsEqualTo(1);
            await Assert.That(provider.Remaining).IsEqualTo(0);
            await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        }
        else
        {
            await Assert.That(result.Passed).IsFalse();
            await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
            await Assert.That(provider.Source.Opens).IsEqualTo(0);
            await Assert.That(provider.Source.Recoveries).IsEqualTo(0);
            await Assert.That(provider.Source.Registrations).IsEqualTo(0);
            await Assert.That(provider.Remaining).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("late-original")]
    [Arguments("borrowed-damage")]
    public async Task ChangedWorkloadStateAfterRecoveryInvalidatesReleaseAtRemoval(string drift)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        provider.Source.OnRecovered = _ =>
        {
            if (drift == "late-original") provider.RecordLateOriginal();
            else provider.RecordBorrowedDamage();
        };
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        await Assert.That(provider.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(provider.Source.Releases).IsEqualTo(0);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsGreaterThan(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("originals")]
    [Arguments("commits")]
    [Arguments("registration")]
    [Arguments("sequence")]
    [Arguments("enrolled")]
    public async Task WorkloadRecoveryCannotRewriteSettledFactsOrContradictReceipt(string fault)
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        var result = await RunAsync(provider, operation: UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect",
            new TamperedRecoverySource(provider.Source.CreateClient(), fault));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        await Assert.That(provider.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsGreaterThan(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    internal static async Task<NativeCaseResult> RunAsync(InfisicalWorkloadTransitionFixture provider,
        string operation, string variant, string boundary, IWorkloadTransitionSource? source = null)
    {
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var d = InfisicalWorkloadTransitionCalibrationTests.Definition(operation, variant, boundary);
        var registry = new NativeCaseRegistry();
        registry.Add(new(d, async (probe, token) =>
        {
            await using var context = new IdentityAuthContext(env, "C08-IM-WorkloadIdentityAuthentication", d, probe);
            await WorkloadTransitionEffects.ExecuteAsync(context, source ?? provider.Source.CreateClient(), token);
        }));
        return (await NativeCaseRunner.RunAsync(registry, [d], CancellationToken.None)).Single();
    }

    private sealed class TamperedRecoverySource(IWorkloadTransitionSource inner, string fault) : IWorkloadTransitionSource
    {
        public string Identity => inner.Identity;
        public WorkloadTransitionSourceKind Kind => inner.Kind;
        public ValueTask<WorkloadTransitionReservation> ReserveAsync(WorkloadTransitionRoot root, SecretMaterial capability, CancellationToken token) =>
            inner.ReserveAsync(root, capability, token);
        public ValueTask<WorkloadTransitionIssuance> OpenAsync(WorkloadTransitionRoot root, CancellationToken token) =>
            inner.OpenAsync(root, token);
        public ValueTask<WorkloadTransitionWindow> BeginAsync(WorkloadTransitionRoot root, string phase, CancellationToken token) =>
            inner.BeginAsync(root, phase, token);
        public ValueTask<WorkloadTransitionObservation> ObserveAsync(WorkloadTransitionRoot root, string phase, CancellationToken token) =>
            inner.ObserveAsync(root, phase, token);
        public ValueTask<WorkloadTransitionArm> ArmAsync(WorkloadTransitionRoot root, CancellationToken token) =>
            inner.ArmAsync(root, token);
        public ValueTask<WorkloadTransitionFence> SettleAsync(WorkloadTransitionRoot root, CancellationToken token) =>
            inner.SettleAsync(root, token);
        public async ValueTask<WorkloadTransitionRecovery> RecoverAsync(WorkloadTransitionRoot root, CancellationToken token)
        {
            var r = await inner.RecoverAsync(root, token);
            return fault switch
            {
                "originals" => r with { Originals = 0, Commits = 0 },
                "commits" => r with { Commits = 0 },
                "registration" => r with { Stamp = r.Stamp with { Registration = "foreign" } },
                "sequence" => r with { Stamp = r.Stamp with { Sequence = 0 } },
                "enrolled" => r with { Enrolled = r.Enrolled.Where(x => x.Kind != "identity").ToArray() },
                _ => r
            };
        }
        public ValueTask<WorkloadTransitionCleanup> ReleaseAsync(WorkloadTransitionRoot root, WorkloadTransitionRelease release, CancellationToken token) =>
            inner.ReleaseAsync(root, release, token);
    }
}
