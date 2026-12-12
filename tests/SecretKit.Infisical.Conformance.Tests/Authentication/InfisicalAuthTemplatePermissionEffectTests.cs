using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalAuthTemplatePermissionEffectTests
{
    internal const string Execute = "i.management.ManagementClient.ExecuteAsync";
    public static IEnumerable<(string Operation, int Action, string Boundary, bool Generic)> Cases() =>
        from op in AuthTemplatePermissionContract.Operations
        from action in Enum.GetValues<AuthTemplatePermissionAction>()
        from boundary in AuthTemplatePermissionContract.Boundaries
        from generic in new[] { false, true }
        select (op, (int)action, boundary, generic);
    [Test]
    public async Task OrganizationOnlyDenominatorRetainsAllTwelvePairs()
    {
        await Assert.That(Cases().Count()).IsEqualTo(120);
        await Assert.That(Cases().Count(c => c.Action != (int)AuthTemplatePermissionAction.Unlink)).IsEqualTo(100);
        foreach (var row in Cases())
        {
            var d = Definition(row.Operation, (AuthTemplatePermissionAction)row.Action, row.Boundary);
            await Assert.That(InfisicalPermissionFamilies.Valid(d) && AuthTemplatePermissionContract.Owns(d)).IsTrue();
            await Assert.That(InfisicalGovernanceFamilies.Bindings[Execute].Variants.Contains("factory." + row.Operation)).IsTrue();
        }
    }
    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task TypedRoleAndTemplateEffectsPreserveOriginalBoundaries(string operation, int action, string boundary, bool generic)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture();
        var result = await RunAsync(fixture, operation, (AuthTemplatePermissionAction)action, boundary, generic);
        bool supported = action != (int)AuthTemplatePermissionAction.Unlink;
        await Assert.That(result.Passed).IsEqualTo(supported).Because(result.ReasonCode);
        await Assert.That(fixture.Opens).IsEqualTo(supported ? 1 : 0);
        await Assert.That(fixture.Originals).IsEqualTo(supported && boundary != "cancellation-boundary" ? 1 : 0);
        await Assert.That(result.Variant).IsEqualTo(generic ? "factory." + operation : AuthTemplatePermissionContract.Variant((AuthTemplatePermissionAction)action));
        await Clean(fixture);
    }
    public static IEnumerable<(string Operation, int Action, string Fault)> Faults() =>
        from op in AuthTemplatePermissionContract.Operations
        from action in AuthTemplatePermissionContract.Supported
        from fault in new[] { "ignored-policy", "wrong-subject", "wrong-actor", "wrong-organization", "wrong-configuration",
            "actor-leak", "organization-leak", "kind-leak", "credential-leak", "wrong-credential", "assignment-echo",
            "missing-journal", "lost-open", "partial-open", "collision", "cleanup", "borrowed-change" }
        select (op, (int)action, fault);
    [Test]
    [MethodDataSource(nameof(Faults))]
    public async Task ActualAuthorityAndRecoveryAdversariesFailClosed(string operation, int action, string fault)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture(fault);
        var result = await RunAsync(fixture, operation, (AuthTemplatePermissionAction)action, "independent-effect");
        await Assert.That(result.Passed).IsFalse().Because(fault);
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        if (fault is "cleanup" or "borrowed-change")
        {
            await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Registrations).IsEqualTo(1);
            await Assert.That(fixture.Remaining).IsGreaterThan(0);
            if (fault == "borrowed-change")
                await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        }
        else if (IsUncausalJournalFault(fault))
        {
            await Quarantined(fixture, result);
            await Assert.That(fixture.BorrowedPreserved).IsTrue();
        }
        else await Clean(fixture);
    }
    public static IEnumerable<(int Action, string Fault)> StateFaults() =>
        from action in new[] { AuthTemplatePermissionAction.Create, AuthTemplatePermissionAction.Edit, AuthTemplatePermissionAction.Delete }
        from fault in new[] { "authorized-uncommitted", "unauthorized-commit", "peer-change", "wrong-state" }
        select ((int)action, fault);
    [Test]
    [MethodDataSource(nameof(StateFaults))]
    public async Task PersistedStateNotMutationResponseDeterminesSuccess(int action, string fault)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture(fault);
        var result = await RunAsync(fixture, AuthTemplatePermissionContract.Operations[0], (AuthTemplatePermissionAction)action, "independent-effect");
        await Quarantined(fixture, result);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
    }
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task EmptyAvailableOrSearchSuccessCannotReplaceOwnedSelectedRow(bool attach)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture("empty-collection");
        var result = await RunAsync(fixture, AuthTemplatePermissionContract.Operations[0],
            attach ? AuthTemplatePermissionAction.Attach : AuthTemplatePermissionAction.List, "independent-effect");
        await Quarantined(fixture, result);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
    }
    [Test]
    [Arguments("borrowed-change")]
    [Arguments("recover-nonterminal")]
    public async Task IneligibleAuthTemplateRecoveryCannotAuthorizeResourceRemovalOrDropRegistration(string fault)
    {
        await using var fixture = fault == "recover-nonterminal"
            ? new InfisicalAuthTemplatePermissionFixture() { SecondaryFault = "recover-nonterminal" }
            : new InfisicalAuthTemplatePermissionFixture(fault);
        var result = await RunAsync(fixture, AuthTemplatePermissionContract.Operations[0],
            AuthTemplatePermissionAction.Edit, "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Remaining).IsGreaterThan(0);
        await Assert.That(fixture.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("ignored-policy", "effect-mismatch")]
    [Arguments("lost-open", "observer-unavailable")]
    public async Task RejectedAuthTemplateRecoveryRetainsPrimaryDiagnosisAndOwnedResources(string fault, string expectedReason)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture(fault)
        { SecondaryFault = "recover-nonterminal" };
        var result = await RunAsync(fixture, AuthTemplatePermissionContract.Operations[0],
            AuthTemplatePermissionAction.Edit, "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Remaining).IsGreaterThan(0);
        await Assert.That(fixture.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("undeclared")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("matching")]
    public async Task NativeAuthTemplatePermissionChecksScopeBeforeCapabilityBearingReserve(string caseName)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture();
        var profile = fixture.Profile with { Deployment = "owned-local", Revision = NativeEnvironment.AdmittedManagementRelease };
        NativeProviderScope[] scopes = caseName switch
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
        using var env = fixture.Environment(AuthTemplatePermissionContract.Operations[0],
            AuthTemplatePermissionAction.Edit, profile: profile, declaredScopes: scopes);
        var definition = Definition(AuthTemplatePermissionContract.Operations[0],
            AuthTemplatePermissionAction.Edit, "independent-effect");
        var registry = new NativeCaseRegistry();
        InfisicalPermissionFamilies.Register(registry, env, [definition], authTemplatePermissionTransport: fixture.Source);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var result = (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
        if (caseName == "matching")
        {
            await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
            await Assert.That(fixture.Opens).IsEqualTo(1);
            await Assert.That(fixture.Recoveries).IsEqualTo(1);
            await Assert.That(fixture.Releases).IsEqualTo(1);
            await Clean(fixture);
            return;
        }
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(fixture.Opens).IsEqualTo(0);
        await Assert.That(fixture.Recoveries).IsEqualTo(0);
        await Assert.That(fixture.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Generated).IsEqualTo(0);
    }

    [Test]
    [Arguments("borrowed-damage")]
    [Arguments("pending-work")]
    public async Task ChangedAuthTemplateStateAfterRecoveryInvalidatesReleaseAtRemoval(string mutation)
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture();
        fixture.OnRecovered = _ =>
        {
            if (mutation == "borrowed-damage") fixture.RecordBorrowedDamage();
            else fixture.RecordPendingWork();
        };
        var result = await RunAsync(fixture, AuthTemplatePermissionContract.Operations[0],
            AuthTemplatePermissionAction.Edit, "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Releases).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Remaining).IsGreaterThan(0);
        await Assert.That(fixture.Registrations).IsEqualTo(1);
    }

    [Test]
    public async Task AuthTemplateRecoveryCannotContradictLiveOriginalReceipt()
    {
        await using var fixture = new InfisicalAuthTemplatePermissionFixture();
        string operation = AuthTemplatePermissionContract.Operations[0];
        using var env = fixture.Environment(operation, AuthTemplatePermissionAction.Edit);
        var root = fixture.Root(operation, AuthTemplatePermissionAction.Edit, "independent-effect");
        var source = fixture.Source.CreateClient();
        using var verifier = new AuthTemplatePermissionVerifier(root);
        using var capability = SecretMaterial.FromText("auth-template-capability");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var plan = new AuthTemplatePermissionPlan(root);
        AuthTemplatePermissionIssued? issued = null;
        try
        {
            verifier.Check(await source.StepAsync(root, AuthTemplatePermissionStep.Reserve, capability, deadline.Token),
                AuthTemplatePermissionStep.Reserve);
            var opened = await source.StepAsync(root, AuthTemplatePermissionStep.Open, null, deadline.Token);
            issued = new([], opened.Actors);
            verifier.Check(opened, AuthTemplatePermissionStep.Open);
            issued = issued with { Bindings = verifier.Bindings };
            verifier.Check(await source.StepAsync(root, AuthTemplatePermissionStep.Before, null, deadline.Token),
                AuthTemplatePermissionStep.Before);
            verifier.Check(await source.StepAsync(root, AuthTemplatePermissionStep.ObserveBefore, null, deadline.Token),
                AuthTemplatePermissionStep.ObserveBefore);
            verifier.Check(await source.StepAsync(root, AuthTemplatePermissionStep.Arm, null, deadline.Token),
                AuthTemplatePermissionStep.Arm);
            var original = await AuthTemplatePermissionEffects.DispatchAsync(env, root, plan, issued, deadline.Token);
            await Assert.That(original.Native.Evidence).IsEqualTo(DispatchEvidence.Applied);
            verifier.Check(await source.StepAsync(root, AuthTemplatePermissionStep.Settle, null, deadline.Token),
                AuthTemplatePermissionStep.Settle);
            var recovered = await source.StepAsync(root, AuthTemplatePermissionStep.Recover, null, deadline.Token);
            foreach (var contradictory in new[] { DispatchEvidence.NotDispatched, DispatchEvidence.Rejected })
            {
                using var checkVerifier = new AuthTemplatePermissionVerifier(root);
                NativeCaseFailureException? failure = null;
                try { _ = AuthTemplatePermissionRelease.Admit(checkVerifier, recovered, contradictory); }
                catch (NativeCaseFailureException error) { failure = error; }
                await Assert.That(failure?.Message).IsEqualTo("cleanup-incomplete");
            }
            var release = AuthTemplatePermissionRelease.Admit(verifier, recovered, original.Native.Evidence, original);
            var released = await source.ReleaseAsync(root, release, deadline.Token);
            verifier.Check(released, AuthTemplatePermissionStep.Release);
        }
        finally { issued?.Erase(); }
        await Clean(fixture);
    }

    internal static bool IsUncausalJournalFault(string fault) =>
        fault is "wrong-configuration" or "actor-leak" or "organization-leak" or "kind-leak" or
            "credential-leak" or "wrong-credential" or "assignment-echo" or
            "authorized-uncommitted" or "unauthorized-commit" or "peer-change" or "wrong-state" or "empty-collection";

    internal static async Task Quarantined(InfisicalAuthTemplatePermissionFixture fixture, NativeCaseResult result)
    {
        await fixture.DrainAsync();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsNotEqualTo("cleanup-incomplete");
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Releases).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Remaining).IsGreaterThan(0);
        await Assert.That(fixture.Registrations).IsEqualTo(1);
    }

    internal static NativeCaseDefinition Definition(string operation, AuthTemplatePermissionAction action, string boundary) =>
        new(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = AuthTemplatePermissionContract.Variant(action),
            Scope = "local",
            Case = boundary
        },
            InfisicalPermissionFamilies.Bindings[operation].Member);
    internal static async Task<NativeCaseResult> RunAsync(InfisicalAuthTemplatePermissionFixture fixture, string operation,
        AuthTemplatePermissionAction action, string boundary, bool generic = false, bool configured = true)
    {
        using var env = fixture.Environment(operation, action, configured);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var selected = Definition(operation, action, boundary);
        var definition = generic ? new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = Execute,
            Variant = "factory." + operation,
            Scope = "local",
            Case = boundary
        },
            InfisicalGovernanceFamilies.Bindings[Execute].Member) : selected;
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, async (probe, token) =>
        {
            probe.Contract(AuthTemplatePermissionContract.Owns(selected), NativeFailure.ContractMismatch);
            var context = new ProjectFamilyContext(env, "RoleChanges", selected, probe);
            try { await AuthTemplatePermissionEffects.ExecuteAsync(context, fixture.Source.CreateClient(), token); }
            finally { await context.CleanupAsync(); }
        }));
        return (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
    }
    internal static async Task Clean(InfisicalAuthTemplatePermissionFixture fixture)
    {
        await fixture.DrainAsync();
        await Assert.That(fixture.Remaining).IsEqualTo(0);
        await Assert.That(fixture.Registrations).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
        await Assert.That(fixture.Copies.All(b => b.All(v => v == 0))).IsTrue();
    }
}
