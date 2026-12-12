using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalSqlInputEffectTests
{
    internal static readonly JsonSerializerOptions Options = new(InfisicalLifecycleFamilies.Options)
    {
        IgnoreReadOnlyProperties = false
    };

    public static IEnumerable<(NativeSqlEngine Engine, string Method, string Variant, string Boundary)> ProtectedCases()
    {
        string[] variants =
        [
            "sql.ca.value", "sql.sslEnabled.true", "sql.sslEnabled.false",
            "gatewayId.value", "gatewayId.null", "gatewayPoolId.value", "gatewayPoolId.null",
            "metadata.value", "metadata.empty", "options.value", "usernameTemplate.null",
            "NativeSqlDefinitionProfile.renewalStatement.omitted", "NativeSqlDefinitionProfile.renewalStatement.value",
            "NativeSqlDefinitionProfile.ca.omitted", "NativeSqlDefinitionProfile.ca.value",
            "NativeSqlDefinitionProfile.sslEnabled.omitted", "NativeSqlDefinitionProfile.sslEnabled.false",
            "NativeSqlDefinitionProfile.sslEnabled.true", "NativeSqlDefinitionProfile.gatewayId.omitted",
            "NativeSqlDefinitionProfile.gatewayId.value", "NativeSqlDefinitionProfile.gatewayPoolId.omitted",
            "NativeSqlDefinitionProfile.gatewayPoolId.value", "NativeSqlDefinitionProfile.passwordRequirements.omitted",
            "NativeSqlDefinitionProfile.passwordRequirements.value",
            "NativeSqlDefinitionProfile.clearGatewayId.false", "NativeSqlDefinitionProfile.clearGatewayId.true",
            "NativeSqlDefinitionProfile.clearGatewayPoolId.false", "NativeSqlDefinitionProfile.clearGatewayPoolId.true"
        ];
        foreach (var engine in Enum.GetValues<NativeSqlEngine>())
            foreach (string method in new[] { "CreateDefinitionAsync", "UpdateDefinitionAsync" })
                foreach (string variant in variants)
                    foreach (string boundary in new[] { "selected-contract", "independent-effect",
                        "denied-authority", "cancellation-boundary", "lost-response-no-replay" })
                        if (InfisicalLifecycleFamilies.Catalog.Single(a =>
                            a.Operation == "i.runtime.InfisicalDynamicClient." + method).Variants.Contains(variant))
                            yield return (engine, method, variant, boundary);
        foreach (var engine in Enum.GetValues<NativeSqlEngine>())
            foreach (string variant in new[] { "inputs.omitted", "inputs.same-provider",
                "sql.ca.omitted", "sql.sslEnabled.omitted", "gatewayId.omitted", "gatewayPoolId.omitted",
                "sql.renewStatement.omitted", "sql.renewStatement.value", "passwordRequirements.omitted",
                "passwordRequirements.value", "metadata.omitted", "options.omitted" })
                foreach (string boundary in new[] { "selected-contract", "independent-effect",
                    "denied-authority", "cancellation-boundary", "lost-response-no-replay" })
                    if (InfisicalLifecycleFamilies.Catalog.Single(a =>
                        a.Operation == "i.runtime.InfisicalDynamicClient.UpdateDefinitionAsync").Variants.Contains(variant))
                        yield return (engine, "UpdateDefinitionAsync", variant, boundary);
    }

    [Test]
    [MethodDataSource(nameof(ProtectedCases))]
    public async Task ValidIndependentProtectedInputEvidenceMustPass(
        NativeSqlEngine engine, string method, string variant, string boundary)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(engine);
        // The backend is calibrated separately through real SDK issuance, wrong
        // credentials, authorization canaries and removal before the family runs.
        await CalibrateAsync(fixture);
        var result = await RunAsync(fixture, method, variant, boundary);
        await Assert.That(fixture.ResidualCount).IsEqualTo(0).Because(result.ReasonCode);
        await Assert.That(fixture.BorrowedRootIntact).IsTrue();
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
    }

    [Test]
    [Arguments(NativeSqlEngine.Postgres)]
    [Arguments(NativeSqlEngine.Mysql)]
    [Arguments(NativeSqlEngine.Oracle)]
    [Arguments(NativeSqlEngine.SqlServer)]
    [Arguments(NativeSqlEngine.SapAse)]
    [Arguments(NativeSqlEngine.Vertica)]
    public async Task CalibrationMeasuresCommittedInputsAndActualIssuedCredentials(NativeSqlEngine engine)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(engine);
        await CalibrateAsync(fixture);
    }

    public static IEnumerable<(NativeSqlEngine Engine, string Variant)> OmissionCases()
    {
        foreach (var engine in Enum.GetValues<NativeSqlEngine>())
            foreach (string variant in new[] { "gatewayId.omitted", "gatewayId.null",
                "gatewayPoolId.omitted", "gatewayPoolId.null", "sql.ca.omitted",
                "sql.sslEnabled.omitted", "sql.renewStatement.omitted", "inputs.omitted" })
                yield return (engine, variant);
    }

    [Test]
    [MethodDataSource(nameof(OmissionCases))]
    public async Task NativePatchOmissionRetainsWhileExplicitClearRemoves(NativeSqlEngine engine, string variant)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(engine);
        await CalibrateAsync(fixture, variant);
    }

    public static IEnumerable<(NativeSqlEngine Engine, string Boundary, string Observation, bool Expected)> RetainedProfileCases()
    {
        foreach (var engine in Enum.GetValues<NativeSqlEngine>())
        {
            foreach (string observation in new[] { "exact", "changed", "foreign", "stale" })
                yield return (engine, "independent-effect", observation, observation == "exact");
            foreach (string observation in new[] { "exact", "foreign", "new-revision" })
                yield return (engine, "denied-authority", observation, observation == "exact");
        }
    }

    [Test]
    [MethodDataSource(nameof(RetainedProfileCases))]
    public async Task OmittedSqlInputsRequireTheOriginalCommittedUpdate(
        NativeSqlEngine engine, string boundary, string observation, bool expected)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(engine);
        JsonObject? seed = null;
        int reads = 0;
        fixture.Source.ReadCommitted = id =>
        {
            var stored = fixture.Snapshot(id);
            reads++;
            if (seed is null) seed = stored.DeepClone().AsObject();
            else if (observation == "stale") return seed.DeepClone().AsObject();
            else if (observation == "foreign") stored["committedDefinitionId"] = Guid.NewGuid();
            else if (observation == "new-revision") stored["commitSequence"] = seed["commitSequence"]!.GetValue<long>() + 1;
            else if (observation == "changed") stored["committedInputs"]!["creationStatement"] = "different";
            return stored;
        };
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "inputs.omitted", boundary);
        await Assert.That(reads).IsEqualTo(2);
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(result.Passed).IsEqualTo(expected);
        await Assert.That(result.EffectObserved).IsEqualTo(expected);
        await Assert.That(result.ReasonCode).IsEqualTo(expected ? "observed" : "effect-mismatch");
    }

    [Test]
    [Arguments("matching")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("missing")]
    public async Task NativeSqlDefinitionChecksScopeBeforeSendingProfiles(string mode)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "lost-open-incomplete-close");
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a => a.Operation == "i.runtime.InfisicalDynamicClient.UpdateDefinitionAsync");
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = "sql.ca.value",
            Scope = "offline",
            Case = "independent-effect"
        }, admission.Member);
        var input = fixture.Input();
        input["sqlInputWitness"]!["sourceProfile"] = "sql-profile";
        var scope = new NativeProviderScope
        {
            Label = mode == "other-scope" ? "other" : "offline",
            Provider = "Infisical",
            Deployment = mode == "other-deployment" ? "other" : "controlled-sql",
            ApiVersion = mode == "stale" ? "v0.166.3" : "v0.167.14",
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        var families = new JsonObject
        {
            [InfisicalDynamicClientEffects.Family] = new JsonObject
            {
                ["observer"] = JsonSerializer.SerializeToNode(new InfisicalLifecycleObservers.Settings(
                    new("https://controlled.invalid/private/"), Token: "controlled-source-token", Identity: "sql-source", 15), Options),
                ["scopes"] = new JsonObject
                {
                    [row.Key.Scope] = new JsonObject
                    {
                        [row.Key.Operation] = new JsonObject { [row.Key.Variant] = new JsonObject { [row.Key.Case] = input } }
                    }
                }
            }
        };
        using var env = Environment(fixture, families, mode == "missing" ? [] : [scope]);
        var registry = new NativeCaseRegistry();
        InfisicalDynamicClientEffects.Register(registry, env, [row], definitionObserverTransport: fixture.Source);
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();
        bool matching = mode == "matching";
        await Assert.That((fixture.Source.Opens, fixture.Source.Arms, fixture.Source.Recoveries, fixture.Source.Releases))
            .IsEqualTo(matching ? (1, 0, 1, 0) : (0, 0, 0, 0));
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OpenedRelease).IsEqualTo(matching ? scope.ApiVersion : null);
        await Assert.That(fixture.ProviderMutationRequests).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(matching);
    }

    [Test]
    public async Task RejectedSqlCloseDoesNotMaskLostOpen()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "lost-open-incomplete-close");
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");
        await Assert.That((fixture.Source.Opens, fixture.Source.Arms, fixture.Source.Recoveries, fixture.Source.Releases))
            .IsEqualTo((1, 0, 1, 0));
        await Assert.That(fixture.Source.RecoveredOriginalRoot).IsTrue();
        await Assert.That(fixture.Source.ClosedOriginalRoot).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        await Assert.That(fixture.ProviderMutationRequests).IsEqualTo(0);
        await Assert.That(fixture.Mutations.Count).IsEqualTo(0);
        await Assert.That((fixture.LeaseDeleteRequests, fixture.DefinitionDeleteRequests, fixture.FolderDeleteRequests)).IsEqualTo((0, 0, 0));
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("echo-only", "effect-mismatch")]
    [Arguments("ignored-patch", "effect-mismatch")]
    [Arguments("admin-path-wrong", "effect-mismatch")]
    [Arguments("borrowed-root-damage", "cleanup-incomplete")]
    [Arguments("unsettled", "observer-unavailable")]
    [Arguments("replay", "effect-mismatch")]
    [Arguments("cleanup-orphan", "cleanup-incomplete")]
    public async Task IndependentSourceFaultsCannotBeCertified(string mode, string reason)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value",
            boundary: mode == "unsettled" ? "lost-response-no-replay" : "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        if (mode is "borrowed-root-damage" or "unsettled" or "replay" or "cleanup-orphan")
        {
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        }
        if (mode == "replay")
            await Assert.That((fixture.DefinitionDeleteRequests, fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
    }

    [Test]
    [Arguments("lost-seed", "missing-prerequisite")]
    [Arguments("unsettled", "observer-unavailable")]
    public async Task SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder(string mode, string reason)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");

        var seed = fixture.Mutations.Single();
        await Assert.That(seed.Applied).IsTrue();
        await Assert.That((fixture.DefinitionDeleteRequests, fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
        await Assert.That(fixture.DefinitionCount).IsEqualTo(1);
        await Assert.That(fixture.Snapshot(Guid.Parse(seed.Definition))["settled"]!.GetValue<bool>()).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
    }

    [Test]
    [Arguments("lost-response-no-replay")]
    [Arguments("independent-effect")]
    public async Task SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder(string boundary)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "unsettled-update");

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary);

        var update = fixture.Mutations.Single(m => m.Role == "runtime");
        await Assert.That(update.Applied).IsTrue();
        await Assert.That((fixture.DefinitionDeleteRequests, fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
        await Assert.That(fixture.DefinitionCount).IsEqualTo(1);
        await Assert.That(fixture.LeaseCount).IsEqualTo(1);
        await Assert.That(fixture.Snapshot(Guid.Parse(update.Definition))["settled"]!.GetValue<bool>()).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("CreateDefinitionAsync")]
    [Arguments("UpdateDefinitionAsync")]
    public async Task SqlAppliedButAbsentFenceCannotAuthorizeCleanup(string method)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "contradictory-applied-absent");

        var result = await RunAsync(fixture, method, variant: "sql.ca.value", boundary: "independent-effect");

        var selected = fixture.Mutations.Single(m => m.Role == "runtime");
        await Assert.That(selected.Applied).IsTrue();
        await Assert.That((fixture.LeaseDeleteRequests, fixture.DefinitionDeleteRequests,
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0, 0));
        await Assert.That(fixture.Snapshot(Guid.Parse(selected.Definition))["settled"]!.GetValue<bool>()).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    public async Task SqlCleanupRefusesAnInventoryContainingAnUnownedLease()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "cleanup-unowned-lease");
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");

        var selected = fixture.Mutations.Single(m => m.Role == "runtime");
        await Assert.That(selected.Applied && result.EffectObserved).IsTrue();
        await Assert.That(fixture.UnownedLeaseId.HasValue &&
            fixture.Issuances.All(issued => issued.Id != fixture.UnownedLeaseId)).IsTrue();
        await Assert.That((fixture.LeaseDeleteRequests, fixture.DefinitionDeleteRequests,
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0, 0));
        await Assert.That(fixture.OwnsLease(definition: Guid.Parse(selected.Definition), lease: fixture.UnownedLeaseId!.Value)).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    public async Task SqlCleanupLeavesReplacementDefinitionAndItsLeaseUntouched()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "cleanup-replacement");

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");

        var update = fixture.Mutations.Single(m => m.Role == "runtime");
        await Assert.That(update.Applied && result.EffectObserved).IsTrue();
        await Assert.That(fixture.CleanupReplacementId is { } replacement &&
            replacement.ToString() != update.Definition).IsTrue();
        await Assert.That((fixture.LeaseDeleteRequests, fixture.DefinitionDeleteRequests,
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0, 0));
        await Assert.That(fixture.CleanupReplacementLeaseId is { } lease &&
            fixture.OwnsLease(definition: fixture.CleanupReplacementId!.Value, lease)).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    [Arguments("cleanup-definition-mismatch")]
    [Arguments("cleanup-inventory-mismatch")]
    public async Task SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement(string mode)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");

        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That((fixture.LeaseDeleteRequests, fixture.DefinitionDeleteRequests,
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0, 0));
        await Assert.That((fixture.LeaseCount, fixture.DefinitionCount)).IsEqualTo((2, 1));
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed).IsFalse();
    }

    [Test]
    [Arguments("cleanup-revoke-denied")]
    [Arguments("cleanup-revoke-echo")]
    public async Task SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed(string mode)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");

        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(fixture.LeaseDeleteRequests).IsEqualTo(2);
        await Assert.That((fixture.DefinitionDeleteRequests, fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
        await Assert.That((fixture.LeaseCount, fixture.DefinitionCount)).IsEqualTo((2, 1));
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
    }

    [Test]
    public async Task PersistedPasswordPolicyMustConstrainTheActualIssuedCredential()
    {
        // Given correct stored policy and administrative sessions but an unconstrained issuer.
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, "password-policy-ignored");
        // When the selected update supplies password requirements through the public SDK.
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync",
            variant: "NativeSqlDefinitionProfile.passwordRequirements.value", boundary: "independent-effect");
        // Then storage alone cannot certify the policy's credential effect.
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    [Test]
    public async Task MissingWitnessRetainsUnavailableGate()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres);
        var result = await RunAsync(fixture, method: "CreateDefinitionAsync", variant: "sql.ca.value",
            boundary: "independent-effect", fixture.Input(witness: false));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("unsettled")]
    [Arguments("borrowed-root-damage")]
    [Arguments("cleanup-orphan")]
    [Arguments("cleanup-unowned-lease")]
    public async Task IneligibleSqlRecoveryCannotRemoveRootOrDropRegistration(string mode)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value",
            boundary: mode == "unsettled" ? "lost-response-no-replay" : "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(mode == "unsettled" ? "observer-unavailable" : "cleanup-incomplete");
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    [Arguments("echo-only")]
    [Arguments("ignored-patch")]
    public async Task RejectedSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot(string mode)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres, mode);
        fixture.Source.SecondaryFault = "recover-pending";
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    public async Task FormerDestructiveSqlCloseCannotRemoveOwnedRoot()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres);
        var observer = fixture.Source.CreateObserver();
        var root = new SqlInputRootAttempt(Id: Guid.NewGuid().ToString("D"), CaseIdentity: "direct-close",
            ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, DeploymentId: "controlled-sql", SourceProfile: "controlled-fixture",
            RootNonce: Guid.NewGuid().ToString("N"), NativeSqlEngine.Postgres,
            InfisicalSqlInputEffectFixture.ProjectId, Environment: "env", Folder: "/borrowed/direct-close",
            SqlInputSource.ControlledFixture);
        using var profiles = new SqlInputPrivateProfiles(fixture.Baseline, fixture.Selected,
            operation: "UpdateDefinitionAsync", variant: "sql.ca.value");
        await observer.OpenAsync(root, profiles, CancellationToken.None);

        using var client = new HttpClient(fixture.Source, disposeHandler: false);
        using var response = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/close",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root }, Options);
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Gone);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);

        var recovery = await observer.RecoverAsync(root, CancellationToken.None);
        var release = SqlInputRelease.Admit(root, recovery);
        await observer.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(fixture.Source.OwnedRootPresent).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
    }

    [Test]
    public async Task DirectSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres);
        var observer = fixture.Source.CreateObserver();
        var root = new SqlInputRootAttempt(Id: Guid.NewGuid().ToString("D"), CaseIdentity: "direct-boundaries",
            ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, DeploymentId: "controlled-sql", SourceProfile: "controlled-fixture",
            RootNonce: Guid.NewGuid().ToString("N"), NativeSqlEngine.Postgres,
            InfisicalSqlInputEffectFixture.ProjectId, Environment: "env", Folder: "/borrowed/direct-boundaries",
            SqlInputSource.ControlledFixture);
        using var profiles = new SqlInputPrivateProfiles(fixture.Baseline, fixture.Selected,
            operation: "UpdateDefinitionAsync", variant: "sql.ca.value");
        await observer.OpenAsync(root, profiles, CancellationToken.None);

        using var client = new HttpClient(fixture.Source, disposeHandler: false);
        using var beforeRecover = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = "missing", censusHash = "missing" }, Options);
        await Assert.That(beforeRecover.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        var recovery = await observer.RecoverAsync(root, CancellationToken.None);
        var release = SqlInputRelease.Admit(root, recovery);

        using var forgedHash = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = release.RecoveryId, censusHash = "forged" }, Options);
        await Assert.That(forgedHash.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();

        // Single-use grant was already consumed by the rejected forged attempt.
        using var consumedAfterForged = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = release.RecoveryId, censusHash = release.CensusHash }, Options);
        await Assert.That(consumedAfterForged.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        // Fresh direct recover produces a single-use grant that succeeds once and rejects replay.
        using var freshRecover = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/recover",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root }, Options);
        await Assert.That(freshRecover.StatusCode).IsEqualTo(HttpStatusCode.OK);
        using var envelope = await JsonDocument.ParseAsync(await freshRecover.Content.ReadAsStreamAsync());
        var freshFacts = envelope.RootElement.GetProperty("facts").Deserialize<SqlInputRecovery>(Options)!;
        var freshRelease = SqlInputRelease.Admit(root, freshFacts);

        using var validRelease = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = freshRelease.RecoveryId, censusHash = freshRelease.CensusHash }, Options);
        await Assert.That(validRelease.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Source.OwnedRootPresent).IsFalse();

        using (var replayRelease = await client.PostAsJsonAsync("https://controlled.invalid/private/sql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = freshRelease.RecoveryId, censusHash = freshRelease.CensusHash }, Options))
        {
            await Assert.That(replayRelease.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        }
        beforeRecover.Dispose();
        forgedHash.Dispose();
        consumedAfterForged.Dispose();
        freshRecover.Dispose();
        validRelease.Dispose();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Source.Buffers.All(buffer => buffer.All(value => value == 0))).IsTrue();
    }

    [Test]
    [Arguments("pending-delivery")]
    [Arguments("borrowed-damage")]
    public async Task ChangedSqlStateAfterRecoveryInvalidatesReleaseAtRemoval(string drift)
    {
        await using var fixture = new InfisicalSqlInputEffectFixture(NativeSqlEngine.Postgres);
        fixture.Source.OnRecovered = () =>
        {
            if (drift == "pending-delivery") fixture.Source.RecordPendingDelivery();
            else fixture.Source.RecordBorrowedDamage();
        };
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "sql.ca.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(0);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    private static async Task<NativeCaseResult> RunAsync(InfisicalSqlInputEffectFixture fixture,
        string method, string variant, string boundary, JsonObject? input = null)
    {
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a =>
            a.Operation == "i.runtime.InfisicalDynamicClient." + method);
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "offline",
            Case = boundary
        },
            admission.Member);
        var families = new JsonObject
        {
            [InfisicalDynamicClientEffects.Family] = new JsonObject
            {
                ["scopes"] = new JsonObject
                {
                    ["offline"] = new JsonObject
                    {
                        [admission.Operation] = new JsonObject
                        {
                            [variant] = new JsonObject { [boundary] = input ?? fixture.Input() }
                        }
                    }
                }
            }
        };
        using var environment = Environment(fixture, families);
        var registry = new NativeCaseRegistry();
        InfisicalDynamicClientEffects.Register(registry, environment, [row], fixture,
            fixture.Source.CreateObserver());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
    }

    private static NativeEnvironment Environment(InfisicalSqlInputEffectFixture fixture, JsonObject families,
        NativeProviderScope[]? scopes = null) =>
        NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = fixture.Origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }, Options), declaredScopes: scopes);

    private static async Task CalibrateAsync(InfisicalSqlInputEffectFixture fixture, string patchVariant = "full")
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        using var environment = Environment(fixture, new());
        await using var native = environment.CreateClient(NativeIdentityRole.Setup);
        var nativePolicy = new InfisicalPolicyClient(native);
        string name = "calibration-" + Guid.NewGuid().ToString("N");
        InfisicalSqlInputObserver? sourceObserver = patchVariant == "full" ? fixture.Source.CreateObserver() : null;
        var root = new SqlInputRootAttempt(Id: Guid.NewGuid().ToString(), CaseIdentity: "calibration", ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease,
            DeploymentId: "controlled-sql", SourceProfile: "controlled-fixture", RootNonce: Guid.NewGuid().ToString(), fixture.Engine,
            InfisicalSqlInputEffectFixture.ProjectId, Environment: "env", Folder: "/borrowed/" + name, SqlInputSource.ControlledFixture);
        SqlInputBinding? binding = null;
        SqlInputArm? baselineArm = null;
        if (sourceObserver is not null)
        {
            using var profiles = new SqlInputPrivateProfiles(fixture.Baseline, fixture.Selected,
                operation: "UpdateDefinitionAsync", variant: "full");
            binding = await sourceObserver.OpenAsync(root, profiles, token);
            baselineArm = await sourceObserver.ArmAsync(new(binding, Id: Guid.NewGuid().ToString(), OriginalName: name, null,
                Operation: "CreateDefinitionAsync", Variant: "seed", Case: "selected-contract", SqlInputConfiguration.Baseline), token);
        }
        var folderTarget = new SecretReference(native.Authority,
            new InfisicalFolderAddress(InfisicalSqlInputEffectFixture.ProjectId, environment: "env", InfisicalSqlInputEffectFixture.EnvironmentId,
                parentPath: "/borrowed", name: name));
        var folder = await nativePolicy.CreateFolderAsync(folderTarget,
            new InfisicalNativeAuthority(native.Authority, environment.Tokens(NativeIdentityRole.Setup),
                InfisicalSqlInputEffectFixture.ProjectId),
            native.CreateReceipt(folderTarget), cancellationToken: token);
        await Assert.That(folder.IsSuccess).IsTrue();
        var scope = new InfisicalDynamicScope(projectSlug: "project-slug", environmentSlug: "env", path: "/borrowed/" + name, Guid.Parse(folder.Value.Id));
        await using var clientConnection = new InfisicalConnection(fixture.Origin, environment.Tokens(NativeIdentityRole.Setup), new() { AllowLoopbackDevelopmentHttp = true });
        await using var client = new InfisicalDynamicClient(clientConnection, scope);
        var target = client.Definition(name);
        using var baseline = new NativeSqlDefinitionProfile(fixture.Engine, fixture.Baseline.Host,
            fixture.Baseline.Port, fixture.Baseline.Username, fixture.Baseline.Password, fixture.Baseline.Database,
            fixture.Baseline.CreationStatement, fixture.Baseline.RevocationStatement, fixture.Baseline.RenewalStatement,
            fixture.Baseline.Ca, fixture.Baseline.SslEnabled, fixture.Baseline.GatewayId, fixture.Baseline.GatewayPoolId);
        var createReceipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var created = await client.CreateDefinitionAsync(target, baseline, defaultTtl: new(TimeSpan.FromSeconds(60)),
            maximumTtl: new(TimeSpan.FromSeconds(300)), createReceipt, cancellationToken: token);
        await Assert.That(created.IsSuccess).IsTrue();
        if (sourceObserver is not null)
            await sourceObserver.CompleteAsync(baselineArm!, createReceipt.Evidence, token);
        var retained = new List<(DynamicBackendCoordinate Coordinate, SecretMaterial User, SecretMaterial Password)>();
        try
        {
            await CaptureAsync(created.Value, fixture.Baseline);
            if (sourceObserver is not null)
                await sourceObserver.ObserveAsync(binding!, created.Value.Id, SqlInputConfiguration.Baseline, token);
            using var selected = new NativeSqlDefinitionProfile(fixture.Engine, fixture.Selected.Host,
                fixture.Selected.Port, fixture.Selected.Username, fixture.Selected.Password, fixture.Selected.Database,
                fixture.Selected.CreationStatement, fixture.Selected.RevocationStatement,
                renewalStatement: patchVariant == "sql.renewStatement.omitted" ? null : fixture.Selected.RenewalStatement,
                ca: patchVariant == "sql.ca.omitted" ? null : fixture.Selected.Ca,
                patchVariant == "sql.sslEnabled.omitted" ? null : fixture.Selected.SslEnabled,
                gatewayId: patchVariant.StartsWith("gatewayId.", StringComparison.Ordinal) ? null : fixture.Selected.GatewayId,
                gatewayPoolId: patchVariant.StartsWith("gatewayPoolId.", StringComparison.Ordinal) ? null : fixture.Selected.GatewayPoolId,
                clear: new() { GatewayId = patchVariant == "gatewayId.null", GatewayPoolId = patchVariant == "gatewayPoolId.null" });
            SqlInputArm? selectedArm = sourceObserver is null ? null : await sourceObserver.ArmAsync(
                new(binding!, Id: Guid.NewGuid().ToString(), OriginalName: name, created.Value.Id, Operation: "UpdateDefinitionAsync", Variant: "full",
                    Case: "independent-effect", SqlInputConfiguration.Selected), token);
            var updateReceipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.UpdateDefinition);
            var updated = await client.UpdateDefinitionAsync(created.Value,
                new(inputs: patchVariant == "inputs.omitted" ? null : selected),
                updateReceipt, token);
            await Assert.That(updated.IsSuccess).IsTrue();
            if (sourceObserver is not null)
                await sourceObserver.CompleteAsync(selectedArm!, updateReceipt.Evidence, token);
            var current = patchVariant == "inputs.omitted" ? fixture.Baseline : fixture.Selected;
            await CaptureAsync(updated.Value, current);
            if (sourceObserver is not null)
                await sourceObserver.ObserveAsync(binding!, updated.Value.Id, SqlInputConfiguration.Selected, token);
            using var source = new HttpClient(new SnapshotHandler(fixture));
            var snapshot = await source.GetFromJsonAsync<JsonObject>(
                "https://controlled.invalid/" + created.Value.Id, token);
            var stored = snapshot!["committedInputs"]!;
            await Assert.That(stored["host"]!.GetValue<string>()).IsEqualTo(current.Host);
            await Assert.That(stored["gatewayId"]?.GetValue<string>()).IsEqualTo(
                patchVariant == "gatewayId.null" ? null : patchVariant is "gatewayId.omitted" or "inputs.omitted" ?
                    fixture.Baseline.GatewayId : fixture.Selected.GatewayId);
            await Assert.That(stored["gatewayPoolId"]?.GetValue<string>()).IsEqualTo(
                patchVariant == "gatewayPoolId.null" ? null : patchVariant is "gatewayPoolId.omitted" or "inputs.omitted" ?
                    fixture.Baseline.GatewayPoolId : fixture.Selected.GatewayPoolId);
            await Assert.That(stored["ca"]?.GetValue<string>()).IsEqualTo(
                patchVariant is "sql.ca.omitted" or "inputs.omitted" ? fixture.Baseline.Ca : fixture.Selected.Ca);
            await Assert.That(stored["sslEnabled"]?.GetValue<bool>()).IsEqualTo(
                patchVariant is "sql.sslEnabled.omitted" or "inputs.omitted" ? fixture.Baseline.SslEnabled : fixture.Selected.SslEnabled);
            await Assert.That(stored["renewStatement"]?.GetValue<string>()).IsEqualTo(
                patchVariant is "sql.renewStatement.omitted" or "inputs.omitted" ?
                    fixture.Baseline.RenewalStatement : fixture.Selected.RenewalStatement);
            await Assert.That(fixture.Sessions.Where(s => s.Phase == "issue").Select(s => s.Admin).ToArray())
                .IsEquivalentTo(new[] { fixture.Baseline.Username, current.Username });
            await Assert.That(fixture.Sessions.Where(s => s.Phase == "issue").All(s =>
                s.MssqlEncryption == (fixture.Engine == NativeSqlEngine.SqlServer &&
                    s.Host == fixture.Selected.Host && patchVariant != "sql.sslEnabled.omitted"))).IsTrue();
            await Assert.That(fixture.AdminAccepted(fixture.Baseline, fixture.Baseline.Password)).IsTrue();
            await Assert.That(fixture.AdminAccepted(fixture.Selected, fixture.Selected.Password)).IsTrue();
            await Assert.That(fixture.AdminAccepted(fixture.Baseline, "wrong")).IsFalse();
            await Assert.That(fixture.AdminAccepted(fixture.Selected, "wrong")).IsFalse();
            await Assert.That(fixture.TrustAccepted(fixture.Baseline.Host, fixture.Baseline.Ca!)).IsTrue();
            await Assert.That(fixture.TrustAccepted(fixture.Selected.Host, fixture.Selected.Ca!)).IsTrue();
            await Assert.That(fixture.TrustAccepted(fixture.Baseline.Host, chain: "invalid-trust")).IsFalse();
            await Assert.That(fixture.TrustAccepted(fixture.Selected.Host, chain: "invalid-trust")).IsFalse();
        }
        finally
        {
            var inventory = await client.ListLeasesAsync(created.Value, token);
            await Assert.That(inventory.IsSuccess && inventory.Value.IsComplete).IsTrue();
            await Assert.That(inventory.Value.Items.Select(l => l.Reference.Id).Order().ToArray())
                .IsEquivalentTo(retained.Select(c => c.Coordinate.LeaseId).Order().ToArray());
            foreach (var lease in inventory.Value.Items)
            {
                var removed = await client.RevokeLeaseAsync(lease.Reference,
                    new(lease.Reference, InfisicalDynamicOperation.Revoke), cancellationToken: token);
                await Assert.That(removed.IsSuccess).IsTrue();
            }
            foreach (var captured in retained)
            {
                var absent = await fixture.MeasureAsync(captured.Coordinate, username: captured.User, captured.Password, token);
                await Assert.That(absent.Authentication).IsEqualTo(BackendAuthentication.Rejected);
                await Assert.That(await fixture.QueryAsync(captured.Coordinate, username: captured.User, captured.Password,
                    "select", token)).IsEqualTo(SecretErrorCategory.Denied);
                captured.User.Dispose();
                captured.Password.Dispose();
            }
            var removedDefinition = await client.DeleteDefinitionAsync(created.Value,
                new(target, InfisicalDynamicOperation.DeleteDefinition), cancellationToken: token);
            await Assert.That(removedDefinition.IsSuccess).IsTrue();
            var removedFolder = await nativePolicy.DeleteFolderAsync(folderTarget,
                new InfisicalNativeAuthority(native.Authority, environment.Tokens(NativeIdentityRole.Setup),
                    InfisicalSqlInputEffectFixture.ProjectId),
                native.CreateReceipt(folderTarget), cancellationToken: token);
            await Assert.That(removedFolder.IsSuccess).IsTrue();
            await Assert.That(fixture.ResidualCount).IsEqualTo(0);
            await Assert.That(fixture.BorrowedRootIntact).IsTrue();
            if (sourceObserver is not null)
            {
                var recovery = await sourceObserver.RecoverAsync(root, token);
                var release = SqlInputRelease.Admit(root, recovery);
                await sourceObserver.ReleaseAsync(root, release, token);
                await Assert.That(fixture.Source.Observations).IsEqualTo(2);
                await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
                await Assert.That(fixture.Source.Releases).IsEqualTo(1);
            }
        }

        async Task CaptureAsync(InfisicalDynamicDefinition definition, DynamicSqlInput profile)
        {
            var acquired = await client.AcquireDatabaseAsync(definition,
                new(target, InfisicalDynamicOperation.Acquire), cancellationToken: token);
            await Assert.That(acquired.IsSuccess).IsTrue();
            using var lease = acquired.Value;
            using var credentials = lease.CopyCredentials().Value;
            var coordinate = new DynamicBackendCoordinate(fixture.Engine, profile.Host, profile.Port,
                profile.Database, DefinitionId: definition.Id, LeaseId: lease.Reference.Id);
            var user = credentials.UseUsernameUtf8(SecretMaterial.FromUtf8);
            var password = credentials.UsePasswordUtf8(SecretMaterial.FromUtf8);
            retained.Add((coordinate, user, password));
            await Assert.That(await fixture.QueryAsync(coordinate, username: user, password, "select", token))
                .IsNull();
            await Assert.That(await fixture.QueryAsync(coordinate, username: user, password, "write", token))
                .IsEqualTo(SecretErrorCategory.Denied);
            var measured = await fixture.MeasureAsync(coordinate, username: user, password, token);
            await Assert.That(measured.Authentication).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(measured.AllowedActions).IsEquivalentTo(new[] { "select" });
            await Assert.That(measured.DeniedActions).IsEquivalentTo(new[] { "write" });
            await Assert.That(measured.ExpiresAt).IsEqualTo(lease.Observation.ExpiresAt);
            using var wrong = SecretMaterial.FromText("wrong-issued-password");
            await Assert.That(await fixture.QueryAsync(coordinate, username: user, password: wrong, "select", token))
                .IsEqualTo(SecretErrorCategory.Denied);
            var rejected = await fixture.MeasureAsync(coordinate, username: user, password: wrong, token);
            await Assert.That(rejected.Authentication).IsEqualTo(BackendAuthentication.Rejected);
            var acceptedAgain = await fixture.MeasureAsync(coordinate, username: user, password, token);
            await Assert.That(acceptedAgain.Authentication).IsEqualTo(BackendAuthentication.Accepted);
        }
    }

    private sealed class SnapshotHandler(InfisicalSqlInputEffectFixture fixture) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = JsonContent.Create(fixture.Snapshot(Guid.Parse(request.RequestUri!.Segments.Last())))
            });
        }
    }
}
