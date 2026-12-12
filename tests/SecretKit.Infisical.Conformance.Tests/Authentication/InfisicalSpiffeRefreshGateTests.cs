using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Positive requirement against the original registration and generic dispatcher.
public sealed class InfisicalSpiffeRefreshGateTests
{
    public static IEnumerable<string> Cases() => InfisicalSpiffeRefreshCalibrationTests.Boundaries;

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task OriginalRegistrationMustReachSelectedSpiffeRefreshSource(string boundary)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        const string operation = "i.management.ExternalIdentityAuthenticationOperations.RefreshSpiffeBundle";
        var binding = InfisicalIdentityAuthenticationFamilies.Bindings[operation];
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "input.organizationId-identityId",
            Scope = "local",
            Case = boundary
        },
            binding.Member);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row],
            spiffeRefresh: fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        Console.WriteLine($"SPIFFE original registration {boundary}: {result.ReasonCode}, opens={fixture.Source.Opens}, requests={fixture.Requests.Count}");
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.OwnedManagementResources).IsEqualTo(0);
    }

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task OriginalGenericDispatchMustReachSelectedSpiffeRefreshSource(string boundary)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        const string operation = "i.management.ManagementClient.ExecuteAsync";
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "factory." + InfisicalSpiffeRefreshEffects.Operation,
            Scope = "local",
            Case = boundary
        },
            InfisicalGovernanceFamilies.Bindings[operation].Member);
        var registry = new NativeCaseRegistry();
        InfisicalGovernanceFamilies.Register(registry, env, [row],
            new GovernanceObservers { SpiffeRefresh = fixture.Source.Client() });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        Console.WriteLine($"SPIFFE original generic dispatch {boundary}: {result.ReasonCode}, opens={fixture.Source.Opens}, requests={fixture.Requests.Count}");
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.OwnedManagementResources).IsEqualTo(0);
    }

    [Test]
    [Arguments("ack-only", false)]
    [Arguments("wrong-cache", false)]
    [Arguments("ack-only", true)]
    [Arguments("wrong-cache", true)]
    public async Task OriginalHandlersRejectNoOpAndWrongIssuerCache(string mode, bool generic)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture(mode);
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        string operation = generic ? "i.management.ManagementClient.ExecuteAsync" : InfisicalSpiffeRefreshEffects.Operation;
        string variant = generic ? "factory." + InfisicalSpiffeRefreshEffects.Operation : "input.organizationId-identityId";
        string member = generic ? InfisicalGovernanceFamilies.Bindings[operation].Member :
            InfisicalIdentityAuthenticationFamilies.Bindings[operation].Member;
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = variant,
            Scope = "local",
            Case = "independent-effect"
        }, member);
        var registry = new NativeCaseRegistry();
        if (generic)
            InfisicalGovernanceFamilies.Register(registry, env, [row],
                new GovernanceObservers { SpiffeRefresh = fixture.Source.Client() });
        else
            InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row], spiffeRefresh: fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(1);
        await Assert.That(fixture.Requests.Count).IsEqualTo(1);
        await Assert.That(fixture.OwnedManagementResources).IsEqualTo(0);
    }

    [Test]
    [Arguments("ack-only", false)]
    [Arguments("wrong-cache", false)]
    [Arguments("ack-only", true)]
    [Arguments("wrong-cache", true)]
    public async Task RejectedSpiffeRecoveryRetainsPrimaryDiagnosisAndOwnedResources(string mode, bool generic)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture(mode) { SecondaryFault = "recover-foreign" };
        fixture.RecordForeignIngress();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        string operation = generic ? "i.management.ManagementClient.ExecuteAsync" : InfisicalSpiffeRefreshEffects.Operation;
        string variant = generic ? "factory." + InfisicalSpiffeRefreshEffects.Operation : "input.organizationId-identityId";
        string member = generic ? InfisicalGovernanceFamilies.Bindings[operation].Member :
            InfisicalIdentityAuthenticationFamilies.Bindings[operation].Member;
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = variant,
            Scope = "local",
            Case = "independent-effect"
        }, member);
        var registry = new NativeCaseRegistry();
        if (generic)
            InfisicalGovernanceFamilies.Register(registry, env, [row],
                new GovernanceObservers { SpiffeRefresh = fixture.Source.Client() });
        else
            InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row], spiffeRefresh: fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedAbsent).IsFalse();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    public async Task ForeignSpiffeIngressCannotAuthorizeCacheRemovalOrDropRegistration()
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        fixture.RecordForeignIngress();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        const string operation = InfisicalSpiffeRefreshEffects.Operation;
        var binding = InfisicalIdentityAuthenticationFamilies.Bindings[operation];
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "input.organizationId-identityId",
            Scope = "local",
            Case = "independent-effect"
        }, binding.Member);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row],
            spiffeRefresh: fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedAbsent).IsFalse();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("undeclared")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("matching")]
    public async Task NativeSpiffeRefreshChecksScopeBeforeCapabilityBearingOpen(string declaration)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        var nativeInput = fixture.Input(
            source: SpiffeRefreshSourceKind.NativeProvider,
            deployment: "owned-local",
            revision: NativeEnvironment.AdmittedManagementRelease);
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
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture, nativeInput, scopes);
        const string operation = InfisicalSpiffeRefreshEffects.Operation;
        var binding = InfisicalIdentityAuthenticationFamilies.Bindings[operation];
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "input.organizationId-identityId",
            Scope = "local",
            Case = "independent-effect"
        }, binding.Member);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row],
            spiffeRefreshTransport: fixture.Source);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        if (declaration == "matching")
        {
            await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
            await Assert.That(fixture.Source.Opens).IsEqualTo(1);
            await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
            await Assert.That(fixture.Source.Releases).IsEqualTo(1);
            await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
            await Assert.That(fixture.OwnedManagementResources).IsEqualTo(0);
        }
        else
        {
            await Assert.That(result.Passed).IsFalse();
            await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
            await Assert.That(fixture.Source.Opens).IsEqualTo(0);
            await Assert.That(fixture.Source.Recoveries).IsEqualTo(0);
            await Assert.That(fixture.OwnedManagementResources).IsEqualTo(0);
            await Assert.That(fixture.Requests.Count).IsEqualTo(0);
            await Assert.That(fixture.Bundles.Count).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("foreign-ingress")]
    [Arguments("pending-work")]
    public async Task ChangedSpiffeStateAfterRecoveryInvalidatesReleaseAtRemoval(string drift)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        fixture.Source.OnRecovered = _ =>
        {
            if (drift == "foreign-ingress") fixture.RecordForeignIngress();
            else fixture.RecordPendingWork();
        };
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        const string operation = InfisicalSpiffeRefreshEffects.Operation;
        var binding = InfisicalIdentityAuthenticationFamilies.Bindings[operation];
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "input.organizationId-identityId",
            Scope = "local",
            Case = "independent-effect"
        }, binding.Member);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row],
            spiffeRefresh: fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedAbsent).IsFalse();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("requests")]
    [Arguments("fetches")]
    [Arguments("commits")]
    [Arguments("window")]
    [Arguments("registration")]
    public async Task SpiffeRecoveryCannotRewriteSettledFactsOrContradictReceipt(string fault)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        const string operation = InfisicalSpiffeRefreshEffects.Operation;
        var binding = InfisicalIdentityAuthenticationFamilies.Bindings[operation];
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = "input.organizationId-identityId",
            Scope = "local",
            Case = "independent-effect"
        }, binding.Member);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, env, [row],
            spiffeRefresh: new TamperedRecoverySource(fixture.Source.Client(), fault));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedAbsent).IsFalse();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
    }

    private sealed class TamperedRecoverySource(IInfisicalSpiffeRefreshSource inner, string fault)
        : IInfisicalSpiffeRefreshSource
    {
        public ValueTask<SpiffeRefreshBinding> OpenAsync(SpiffeRefreshRoot root, SecretMaterial capability, CancellationToken token) =>
            inner.OpenAsync(root, capability, token);
        public ValueTask<SpiffeRefreshArm> ArmAsync(SpiffeRefreshBinding binding, CancellationToken token) =>
            inner.ArmAsync(binding, token);
        public ValueTask<SpiffeRefreshSettlement> SettleAsync(SpiffeRefreshArm arm, SpiffeRefreshReceipt receipt, CancellationToken token) =>
            inner.SettleAsync(arm, receipt, token);
        public ValueTask<SpiffeRefreshProofFacts> ProofAsync(SpiffeRefreshBinding binding, SpiffeRefreshArm? arm,
            string phase, string proof, SecretMaterial jwt, CancellationToken token) =>
            inner.ProofAsync(binding, arm, phase, proof, jwt, token);
        public async ValueTask<SpiffeRefreshRecovery> RecoverAsync(SpiffeRefreshRoot root, CancellationToken token)
        {
            var r = await inner.RecoverAsync(root, token);
            return fault switch
            {
                "requests" => r with { Requests = 0 },
                "fetches" => r with { Fetches = 0 },
                "commits" => r with { CacheCommits = 0 },
                "window" => r with { Window = "foreign-window" },
                "registration" => r with { Registration = "foreign-registration" },
                _ => r
            };
        }
        public ValueTask<SpiffeRefreshCleanup> ReleaseAsync(SpiffeRefreshRoot root, SpiffeRefreshRelease release, CancellationToken token) =>
            inner.ReleaseAsync(root, release, token);
    }
}
