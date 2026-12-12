using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalNonSqlInputEffectTests
{
    internal static readonly JsonSerializerOptions Options = new(InfisicalLifecycleFamilies.Options)
    {
        IgnoreReadOnlyProperties = false
    };
    private static readonly string[] Methods =
    [
        "CreateDefinitionAsync", "UpdateDefinitionAsync", "UpdateDefinitionPolicyAsync",
        "InspectDefinitionAsync", "ListDefinitionsAsync", "DeleteDefinitionAsync"
    ];
    private static readonly InfisicalDynamicProvider[] Providers = Enum.GetValues<InfisicalDynamicProvider>()
        .Where(p => p != InfisicalDynamicProvider.SqlDatabase).ToArray();
    private static readonly string[] TailscaleAlternatives =
    [
        "Tailscale.auth_keys.oauth", "Tailscale.federated_keys.api_key", "Tailscale.federated_keys.oauth",
        "Tailscale.oauth_keys.api_key", "Tailscale.oauth_keys.oauth"
    ];

    public static IEnumerable<(InfisicalDynamicProvider Provider, string Method, string Variant,
        string Boundary, string? Alternative)> ProtectedCases()
    {
        foreach (string method in Methods)
        {
            var admission = Admission(method);
            foreach (string variant in admission.Variants)
                foreach (var selection in Selections(variant))
                    foreach (string boundary in admission.Cases)
                        yield return (selection.Provider, method, variant, boundary, selection.Alternative);
        }
    }

    private static IEnumerable<(InfisicalDynamicProvider Provider, string? Alternative)> Selections(string variant)
    {
        if (variant.StartsWith("profile.", StringComparison.Ordinal))
        {
            if (Enum.TryParse<InfisicalDynamicProvider>(variant[8..], out var provider) &&
                provider != InfisicalDynamicProvider.SqlDatabase) yield return (provider, null);
            yield break;
        }
        if (InfisicalDynamicAlternativeProfileInputs.TryProvider(variant, out var alternate))
        { yield return (alternate, variant); yield break; }
        if (InfisicalDynamicNestedProfileOptions.Supports(variant))
        {
            if (variant.StartsWith("NativeGatewayOptions.", StringComparison.Ordinal))
            {
                foreach (var provider in new[] { InfisicalDynamicProvider.Clickhouse, InfisicalDynamicProvider.Vertica,
                    InfisicalDynamicProvider.AzureSqlDatabase, InfisicalDynamicProvider.Milvus,
                    InfisicalDynamicProvider.Kubernetes, InfisicalDynamicProvider.IbmApiConnect })
                    yield return (provider, null);
                yield return (InfisicalDynamicProvider.Kubernetes, "Kubernetes.static-account");
            }
            else if (variant.StartsWith("NativeTailscaleOptions.", StringComparison.Ordinal))
            {
                string[] parts = variant.Split('.');
                foreach (string alternative in TailscaleAlternatives)
                    if (parts[1] switch
                    {
                        "audience" => parts[2] == "omitted" || alternative.StartsWith("Tailscale.federated_keys.", StringComparison.Ordinal),
                        "reusable" or "preauthorized" => parts[2] == "omitted" || alternative == "Tailscale.auth_keys.oauth",
                        _ => true
                    }) yield return (InfisicalDynamicProvider.Tailscale, alternative);
            }
            else yield return (InfisicalDynamicNestedProfileOptionTests.Provider(variant), null);
            yield break;
        }
        if (InfisicalDynamicProfileVariants.TryProvider(variant, out var selected))
        {
            if (selected != InfisicalDynamicProvider.SqlDatabase) yield return (selected, null);
            yield break;
        }
        if (variant.StartsWith("AwsIam.", StringComparison.Ordinal))
        { yield return (InfisicalDynamicProvider.AwsIam, null); yield break; }
        if (variant.StartsWith("gatewayId.", StringComparison.Ordinal) ||
            variant.StartsWith("gatewayPoolId.", StringComparison.Ordinal))
        {
            foreach (var provider in new[] { InfisicalDynamicProvider.Clickhouse, InfisicalDynamicProvider.Vertica,
                InfisicalDynamicProvider.AzureSqlDatabase, InfisicalDynamicProvider.Milvus,
                InfisicalDynamicProvider.Kubernetes, InfisicalDynamicProvider.IbmApiConnect })
                yield return (provider, null);
            yield break;
        }
        if (variant is "passwordRequirements.omitted" or "passwordRequirements.value")
        {
            foreach (var provider in new[] { InfisicalDynamicProvider.Clickhouse, InfisicalDynamicProvider.Vertica,
                InfisicalDynamicProvider.AzureSqlDatabase, InfisicalDynamicProvider.Couchbase })
                yield return (provider, null);
            yield break;
        }
        if (variant is "selector.exact" or "collection.bounded" or "inputs.omitted" or "inputs.same-provider" or
            "defaultTtl.omitted" or "defaultTtl.value" or "maximumTtl.omitted" or "maximumTtl.null" or
            "maximumTtl.value" or "newName.omitted" or "newName.value" or "options.omitted" or "options.value" or
            "usernameTemplate.omitted" or "usernameTemplate.value" or "usernameTemplate.null" or
            "metadata.omitted" or "metadata.empty" or "metadata.value" or
            "forceRecordRemoval.false" or "forceRecordRemoval.true")
            foreach (var provider in Providers) yield return (provider, null);
    }

    public static IEnumerable<(InfisicalDynamicProvider Provider, string Variant, string? Alternative)> CalibrationCases() =>
        ProtectedCases().Where(c => c.Method is "CreateDefinitionAsync" or "UpdateDefinitionAsync")
            .Select(c => (c.Provider, c.Variant, c.Alternative)).Distinct();

    [Test]
    [MethodDataSource(nameof(ProtectedCases))]
    public async Task CalibratedIndependentNonSqlInputEvidenceMustPass(InfisicalDynamicProvider provider,
        string method, string variant, string boundary, string? alternative)
    {
        // Given a private closed selection and an independently provisioned service.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant, alternativeVariant: alternative);
        // When the actual admitted public client operation runs.
        var result = await RunAsync(fixture, method, variant, boundary);
        // Then metadata-only dispatch is insufficient: the intended Red stays asserted.
        await Assert.That(fixture.ResidualCount).IsEqualTo(0).Because(result.ReasonCode);
        await Assert.That(fixture.BorrowedRootIntact).IsTrue();
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(fixture.Source.Observations).IsEqualTo(2);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Source.PrivateCopiesDestroyed).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(CalibrationCases))]
    public async Task CalibrationUsesActualPublicHandlesReceiptsAndCommittedStorage(
        InfisicalDynamicProvider provider, string variant, string? alternative)
    {
        // Given a source independently calibrated against the public SDK surface.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant, alternativeVariant: alternative);
        // When baseline/selected typed factories actually save and update.
        await CalibrateAsync(fixture);
        // Then all definitions, source registrations and upstream artifacts are gone.
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
        await Assert.That(fixture.Source.Observations).IsEqualTo(2);
        await Assert.That(fixture.Source.PrivateCopiesDestroyed).IsTrue();
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "ignored-admin", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "ignored-protected-field", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "ignored-transport", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "retained-wrong-authority", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "uncommitted-save", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "replay", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Totp, "ignored-local", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Ssh, "ignored-local", "effect-mismatch")]
    [Arguments(InfisicalDynamicProvider.Github, "uncommitted-orphan-material", "cleanup-incomplete")]
    [Arguments(InfisicalDynamicProvider.Kubernetes, "uncommitted-orphan-resource", "cleanup-incomplete")]
    public async Task CalibrationRejectsActualFaultsDespiteSuccessfulSdkMetadata(
        InfisicalDynamicProvider provider, string mode, string code)
    {
        // Given an independently controlled faulty native save, before handler integration.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant: "profile." + provider, mode);
        string? observed = null;
        // When real public SDK receipts/metadata are reconciled with the source.
        try { await CalibrateAsync(fixture); }
        catch (NativeCaseFailureException error) { observed = error.Message; }
        // Then even successful metadata cannot certify the concrete fault.
        await Assert.That(observed).IsEqualTo(code);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Validations.Count).IsGreaterThan(0);
        await Assert.That(fixture.DefinitionCount).IsEqualTo(0);
        if (mode.Contains("orphan", StringComparison.Ordinal))
        {
            await Assert.That(fixture.ActiveMaterials + fixture.ActiveResources).IsGreaterThan(0);
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
            await Assert.That(fixture.Source.PrivateCopiesDestroyed).IsFalse();
        }
        else
        {
            await Assert.That(fixture.Source.PrivateCopiesDestroyed).IsTrue();
            await Assert.That(fixture.ResidualCount).IsEqualTo(0);
        }
    }

    [Test]
    public async Task CalibrationCancellationHasZeroRequestsPossibleDispatchAndOneTerminalFence()
    {
        // Given capture armed before the actual public transport cancellation event.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        // When cancellation occurs after receipt Begin but before the native wire.
        await CalibrateAsync(fixture, cancelBoundary: true);
        // Then independent storage remains baseline and all ownership is closed.
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
        await Assert.That(fixture.Source.Observations).IsEqualTo(2);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
    }

    [Test]
    public async Task CalibrationRejectedAdministrativeCredentialHasTruthfulNegativeApplyFence()
    {
        // Given source capture and an owned folder before the public save attempt.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        using var environment = Environment(fixture, new());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        await using var native = environment.CreateClient(NativeIdentityRole.Setup);
        var nativePolicy = new InfisicalPolicyClient(native);
        string name = "rejected-" + Guid.NewGuid().ToString("N");
        var folderTarget = new SecretReference(native.Authority, new InfisicalFolderAddress(
            InfisicalNonSqlInputEffectFixture.ProjectId, environment: "env", InfisicalNonSqlInputEffectFixture.EnvironmentId, parentPath: "/borrowed", name: name));
        var authority = new InfisicalNativeAuthority(native.Authority, environment.Tokens(NativeIdentityRole.Setup),
            InfisicalNonSqlInputEffectFixture.ProjectId);
        var source = fixture.Source.CreateObserver();
        var input = fixture.PrivateInput();
        using var profiles = new NonSqlInputPrivateProfiles(fixture.Provider, input.NonSqlInputWitness!,
            fixture.Selected, alternative: null, alternativeVariant: null, operation: "CreateDefinitionAsync", fixture.Variant, input);
        var root = new NonSqlInputRootAttempt(Id: Guid.NewGuid().ToString(), CaseIdentity: "rejected-calibration", ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease,
            DeploymentId: "controlled-nonsql", SourceProfile: "controlled-fixture", RootNonce: Guid.NewGuid().ToString(), fixture.Provider,
            NonSqlValidationKind.AdministrativeConnection, InfisicalNonSqlInputEffectFixture.ProjectId,
            Environment: "env", Folder: "/borrowed/" + name, NonSqlInputSource.ControlledFixture);
        var binding = await source.OpenAsync(root, profiles, token);
        var folder = await nativePolicy.CreateFolderAsync(folderTarget, authority, native.CreateReceipt(folderTarget), cancellationToken: token);
        await Assert.That(folder.IsSuccess).IsTrue();
        await using var clientConnection = new InfisicalConnection(fixture.Origin, environment.Tokens(NativeIdentityRole.Setup), new() { AllowLoopbackDevelopmentHttp = true });
        var scope = new InfisicalDynamicScope(projectSlug: "project-slug", environmentSlug: "env", path: "/borrowed/" + name, Guid.Parse(folder.Value.Id));
        await using var client = new InfisicalDynamicClient(clientConnection, scope);
        await using var observerConnection = environment.CreateClient(NativeIdentityRole.Observer);
        await using var observer = new InfisicalDynamicClient(observerConnection, scope);
        var target = client.Definition(name);
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var arm = await source.ArmAsync(new(binding, Id: Guid.NewGuid().ToString(), OriginalName: name, null,
            Operation: "CreateDefinitionAsync", fixture.Variant, Case: "independent-effect", NonSqlInputConfiguration.Selected), token);
        var bad = fixture.Selected! with { Clickhouse = fixture.Selected.Clickhouse! with { Password = "wrong-admin" } };
        using var profile = InfisicalDynamicProfileInputs.Create(fixture.Provider, bad);
        try
        {
            // When actual backend administrative authentication rejects the save.
            var created = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromSeconds(60)),
                maximumTtl: new(TimeSpan.FromSeconds(300)), receipt, cancellationToken: token);
            // Then independent state, not a submitted-body echo, proves no commit.
            await Assert.That(created.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
            var fence = await source.CompleteAsync(arm, receipt.Evidence, token);
            await Assert.That(fence.MatchedRequests).IsEqualTo(1);
            await Assert.That(fence.MatchedCommits).IsEqualTo(0);
            await Assert.That(!fence.Applied && fence.DefinitionAbsent && fence.OriginalAttemptSettled &&
                fence.ExcludesLateCommit && fence.NoReplay).IsTrue();
            var exact = await observer.InspectDefinitionAsync(observer.Definition(target.Name), token);
            await Assert.That(await AbsenceWitness.DefinitionAbsentAsync(observer, exact, target.Name, null, token)).IsTrue();
            await Assert.That(async () => await source.ObserveAsync(binding, null, NonSqlInputConfiguration.Absent, token))
                .Throws<NativeCaseFailureException>();
        }
        finally
        {
            await Assert.That((await nativePolicy.DeleteFolderAsync(folderTarget, authority, native.CreateReceipt(folderTarget),
                cancellationToken: token)).IsSuccess).IsTrue();
            var recovery = await source.RecoverAsync(root, token);
            var release = NonSqlInputRelease.Admit(root, recovery);
            await source.ReleaseAsync(root, release, token);
        }
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    [Test]
    public async Task MatrixRetainsEveryNonSqlAdmissionKeyAndAllSixOperations()
    {
        // Given the owning admission catalog, not a sampled hard-coded subset.
        var cases = ProtectedCases().ToArray();
        // When the controlled matrix is enumerated.
        var covered = cases.Select(c => (c.Method, c.Variant, c.Boundary)).ToHashSet();
        // Then every retained selection keeps its original key/case pairing.
        await Assert.That(cases.Select(c => c.Provider).Distinct().Count()).IsEqualTo(27);
        await Assert.That(cases.Select(c => c.Method).Distinct().Count()).IsEqualTo(6);
        foreach (string method in Methods)
            foreach (string variant in Admission(method).Variants.Where(v => Selections(v).Any()))
                foreach (string boundary in Admission(method).Cases)
                    await Assert.That(covered.Contains((method, variant, boundary))).IsTrue();
        foreach (string variant in new[] { "AwsIam.access-key.IamUser", "AwsIam.access-key.Temporary",
            "AwsIam.assume-role.IamUser", "AwsIam.assume-role.Temporary", "AwsIam.irsa.IamUser", "AwsIam.irsa.Temporary",
            "Totp.manual.Sha1", "Totp.manual.Sha256", "Totp.manual.Sha512", "Ldap.static-account",
            "Kubernetes.static-account", "ElasticSearch.api-key", "Tailscale.auth_keys.api_key",
            "Tailscale.auth_keys.oauth", "Tailscale.federated_keys.api_key", "Tailscale.federated_keys.oauth",
            "Tailscale.oauth_keys.api_key", "Tailscale.oauth_keys.oauth", "RabbitMq.tags.empty", "Atlas.scopes.empty",
            "Oauth2.extraParams.empty", "NativeGatewayOptions.clearGatewayId.true", "NativeGatewayOptions.clearGatewayPoolId.true" })
            await Assert.That(cases.Any(c => c.Variant == variant)).IsTrue();
    }

    [Test]
    [Arguments("ignored-protected-field", "effect-mismatch")]
    [Arguments("uncommitted-save", "effect-mismatch")]
    [Arguments("ignored-admin", "effect-mismatch")]
    [Arguments("ignored-options", "effect-mismatch")]
    [Arguments("ignored-transport", "effect-mismatch")]
    [Arguments("retained-wrong-authority", "effect-mismatch")]
    [Arguments("foreign-source", "observer-unavailable")]
    [Arguments("foreign-profile", "observer-unavailable")]
    [Arguments("foreign-provider", "observer-unavailable")]
    [Arguments("foreign-epoch", "observer-unavailable")]
    [Arguments("foreign-attempt", "observer-unavailable")]
    [Arguments("foreign-epoch-after-open", "observer-unavailable")]
    [Arguments("late-commit", "observer-unavailable")]
    [Arguments("replay", "effect-mismatch")]
    [Arguments("borrowed-state-damage", "cleanup-incomplete")]
    public async Task FaultyIndependentSourceCannotBeCertified(string mode, string code)
    {
        // Given a faulty service/source that can still return successful metadata.
        string variant = mode == "ignored-options" ? "metadata.value" : "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(InfisicalDynamicProvider.Clickhouse, variant, mode);
        // When the admitted update attempts independent verification.
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");
        // Then the exact defect code, not a weakened unavailable expectation, is required.
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(code);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        if (mode is "replay" or "foreign-epoch-after-open" or "late-commit")
        {
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Requests.Any(request => request.Method == "DELETE")).IsFalse();
            await Assert.That(fixture.FolderDeleteRequests).IsEqualTo(0);
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        }
        if (mode == "borrowed-state-damage")
        {
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        }
    }

    [Test]
    [Arguments("newName.value", true, "lost-response-no-replay")]
    [Arguments("profile.Clickhouse", false, "lost-response-no-replay")]
    [Arguments("profile.Clickhouse", false, "independent-effect")]
    public async Task UpdateWithoutTerminalSettlementRetainsOwnedDefinition(string variant, bool renamed, string boundary)
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "unsettled-update");

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary);

        var update = fixture.Requests.Single(request => request.Method == "PATCH");
        await Assert.That(update.Applied).IsTrue();
        await Assert.That(fixture.Requests.Any(request => request.Method == "DELETE")).IsFalse();
        await Assert.That(fixture.FolderDeleteRequests).IsEqualTo(0);
        var retained = fixture.Snapshot(update.DefinitionId);
        await Assert.That(retained is not null && (retained.Name != update.Name) == renamed).IsTrue();
        await Assert.That(fixture.DefinitionCount).IsEqualTo(1);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    [Arguments("matching")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("missing")]
    public async Task NativeNonSqlDefinitionChecksScopeBeforeSendingProfiles(string mode)
    {
        const string variant = "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "lost-open-incomplete-close");
        var input = fixture.Input();
        input["nonSqlInputWitness"]!["sourceProfile"] = "native-profile";
        var scope = new NativeProviderScope
        {
            Label = mode == "other-scope" ? "other" : "offline",
            Provider = "Infisical",
            Deployment = mode == "other-deployment" ? "other" : "controlled-nonsql",
            ApiVersion = mode == "stale" ? "v0.166.3" : "v0.167.14",
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect", input,
            mode == "missing" ? [] : [scope]);
        bool matching = mode == "matching";
        await Assert.That((fixture.Source.Requests, fixture.Source.Opens, fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo(
            matching ? (2, 1, 1, 0) : (0, 0, 0, 0));
        await Assert.That(fixture.Source.OpenedRelease).IsEqualTo(matching ? scope.ApiVersion : null);
        await Assert.That(fixture.Source.RecoveredOriginalRoot).IsEqualTo(matching);
        await Assert.That(fixture.Source.ClosedOriginalRoot).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.ProviderWriteRequests).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(matching);
    }

    [Test]
    public async Task LostOpenAndIncompleteClosePreserveBothFailureSignals()
    {
        const string variant = "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "lost-open-incomplete-close");
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");
        await Assert.That((fixture.Source.Opens, fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1, 0));
        await Assert.That(fixture.Source.RecoveredOriginalRoot).IsTrue();
        await Assert.That(fixture.Source.ClosedOriginalRoot).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        await Assert.That(fixture.Requests.Count).IsEqualTo(0);
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("administrative")]
    [Arguments("observer")]
    public async Task EitherNonemptyLeaseInventoryRetainsDefinitionAndFolder(string reader)
    {
        const string variant = "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "nonempty-leases-" + reader);
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");

        var update = fixture.Requests.Single(request => request.Method == "PATCH");
        await Assert.That(update.Applied).IsTrue();
        var retained = fixture.Snapshot(update.DefinitionId);
        await Assert.That(retained).IsNotNull();
        string? path = fixture.FolderPath(retained!.FolderId);
        await Assert.That(path).IsNotNull();
        await Assert.That(fixture.LeaseInventoryReaders).IsEquivalentTo(["administrative", "observer"]);
        await Assert.That(fixture.Requests.Count(request => request.Method == "DELETE")).IsEqualTo(0);
        await Assert.That(fixture.LeaseDeleteRequests).IsEqualTo(0);
        await Assert.That(fixture.FolderDeleteRequests).IsEqualTo(0);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(0);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");

        using var environment = Environment(fixture, new());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var sandbox = fixture.PrivateInput().Sandbox;
        var scope = new InfisicalDynamicScope(sandbox.ProjectSlug, environmentSlug: sandbox.Environment, path!, Guid.Parse(retained.FolderId));
        foreach (var (role, label) in new[] { (NativeIdentityRole.Administrative, "administrative"), (NativeIdentityRole.Observer, "observer") })
        {
            await using var connection = environment.CreateClient(role);
            await using var client = new InfisicalDynamicClient(connection, scope);
            var definition = await client.InspectDefinitionAsync(client.Definition(retained.Name), deadline.Token);
            await Assert.That(definition.IsSuccess).IsTrue();
            await Assert.That(definition.Value.Id).IsEqualTo(retained.Id);
            var inventory = await client.ListLeasesAsync(definition.Value, deadline.Token);
            await Assert.That(inventory.IsSuccess).IsTrue();
            await Assert.That(inventory.Value.IsComplete).IsTrue();
            Guid[] expected = label == reader ? [InfisicalNonSqlInputEffectFixture.InventoryLeaseId] : [];
            await Assert.That(inventory.Value.Items.Select(lease => lease.Reference.Id)).IsEquivalentTo(expected);
        }
    }

    [Test]
    public async Task CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName()
    {
        const string variant = "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "cleanup-replacement");

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");

        var update = fixture.Requests.Single(request => request.Method == "PATCH");
        await Assert.That(update.Applied).IsTrue();
        await Assert.That(fixture.CleanupReplacementId.HasValue &&
            fixture.CleanupReplacementId != update.DefinitionId).IsTrue();
        await Assert.That(fixture.Requests.Count(request => request.Method == "DELETE")).IsEqualTo(0);
        await Assert.That(fixture.FolderDeleteRequests).IsEqualTo(0);
        await Assert.That(fixture.Snapshot(fixture.CleanupReplacementId)).IsNotNull();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    public async Task SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder()
    {
        const string variant = "profile.Clickhouse";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant, mode: "unsettled-seed");

        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");

        var seed = fixture.Requests.Single(request => request.Method == "POST");
        await Assert.That(seed.Applied && fixture.Requests.All(request => request.Method != "PATCH")).IsTrue();
        await Assert.That((fixture.Requests.Count(request => request.Method == "DELETE"),
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
        await Assert.That(fixture.Snapshot(seed.DefinitionId)).IsNotNull();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed).IsFalse();
    }

    [Test]
    public async Task ReusedLoopbackConnectionAuthorizesEachRequest()
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var socket = new TcpClient();
        await socket.ConnectAsync(fixture.Origin.Host, fixture.Origin.Port, deadline.Token);
        var stream = socket.GetStream();
        using var response = new StreamReader(stream);

        await stream.WriteAsync("GET /api/v1/dynamic-secrets HTTP/1.1\r\nAuthorization: Bearer runtime\r\n\r\n"u8.ToArray(),
            deadline.Token);
        await Assert.That(await response.ReadLineAsync(deadline.Token)).IsEqualTo("HTTP/1.1 200 Fixture");
        while (await response.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }
        char[] payload = new char["{\"dynamicSecrets\":[]}".Length];
        await Assert.That(await response.ReadBlockAsync(payload.AsMemory(), deadline.Token)).IsEqualTo(payload.Length);
        await Assert.That(new string(payload)).IsEqualTo("{\"dynamicSecrets\":[]}");

        await stream.WriteAsync("GET /api/v1/dynamic-secrets HTTP/1.1\r\nAuthorization: Bearer denied\r\nConnection: close\r\n\r\n"u8.ToArray(),
            deadline.Token);
        await Assert.That(await response.ReadLineAsync(deadline.Token)).IsEqualTo("HTTP/1.1 403 Fixture");
        await response.ReadToEndAsync(deadline.Token);
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Totp)]
    [Arguments(InfisicalDynamicProvider.Ssh)]
    public async Task IgnoredLocalTransformationCannotBecomeAdministrativeSuccess(InfisicalDynamicProvider provider)
    {
        // Given local-only validation with its transformation disabled.
        string variant = "profile." + provider;
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant, mode: "ignored-local");
        // When the actual public definition operation runs.
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant, boundary: "independent-effect");
        // Then remote administrative evidence cannot substitute for local lineage.
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Github, "orphan-material")]
    [Arguments(InfisicalDynamicProvider.Kubernetes, "orphan-resource")]
    public async Task CleanupRejectsOriginalSaveArtifactsAfterDefinitionRemoval(
        InfisicalDynamicProvider provider, string mode)
    {
        // Given a save-time artifact independent of the definition inventory.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant: "profile." + provider, mode);
        // When definitions are removed but the original artifact remains.
        var result = await RunAsync(fixture, method: "CreateDefinitionAsync", variant: "profile." + provider, boundary: "independent-effect");
        // Then source cleanup must report incomplete, without forced disposal.
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.DefinitionCount).IsEqualTo(0);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
    }

    [Test]
    public async Task PendingSeedSaveActionBlocksDefinitionAndFolderDeletion()
    {
        const string variant = "profile.Github";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Github, variant, mode: "pending-admin");

        var result = await RunAsync(fixture, method: "CreateDefinitionAsync", variant, boundary: "independent-effect");

        var seed = fixture.Requests.Single(request => request.Method == "POST");
        await Assert.That(seed.Applied).IsTrue();
        await Assert.That((fixture.Requests.Count(request => request.Method == "DELETE"),
            fixture.FolderDeleteRequests)).IsEqualTo((0, 0));
        await Assert.That(fixture.Snapshot(seed.DefinitionId)).IsNotNull();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
    }

    [Test]
    [Arguments("NativeGatewayOptions.gatewayId.value", InfisicalDynamicProvider.Redis)]
    [Arguments("NativeTailscaleOptions.audience.value", InfisicalDynamicProvider.Tailscale)]
    [Arguments("NativeAwsIamOptions.sessionPolicyArns.value", InfisicalDynamicProvider.AwsIam)]
    public async Task InvalidPrivateSelectionRemainsMissingInput(string variant, InfisicalDynamicProvider provider)
    {
        // Given a mismatched closed private selection, retained in admission.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, "profile." + provider);
        var input = fixture.Input();
        input["optionProvider"] = provider.ToString();
        // When selection is attempted before any owned folder or source root.
        var result = await RunAsync(fixture, method: "CreateDefinitionAsync", variant, boundary: "selected-contract", input);
        // Then it stays missing input and has zero native/source side effects.
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(fixture.Requests.Count).IsEqualTo(0);
        await Assert.That(fixture.Source.Opens).IsEqualTo(0);
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    [Test]
    public async Task MissingWitnessNeverCertifiesMetadata()
    {
        // Given no independently configured source witness.
        await using var fixture = new InfisicalNonSqlInputEffectFixture(InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        // When the public create definition operation returns valid metadata.
        var result = await RunAsync(fixture, method: "CreateDefinitionAsync", variant: "profile.Clickhouse",
            boundary: "independent-effect", fixture.Input(witness: false));
        // Then metadata-only success remains unavailable.
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "late-commit")]
    [Arguments(InfisicalDynamicProvider.Clickhouse, "borrowed-state-damage")]
    [Arguments(InfisicalDynamicProvider.Github, "orphan-material")]
    [Arguments(InfisicalDynamicProvider.Kubernetes, "orphan-resource")]
    public async Task IneligibleNonSqlRecoveryCannotRemoveRootOrDropRegistration(
        InfisicalDynamicProvider provider, string mode)
    {
        string variant = "profile." + provider;
        string method = provider == InfisicalDynamicProvider.Clickhouse ? "UpdateDefinitionAsync" : "CreateDefinitionAsync";
        await using var fixture = new InfisicalNonSqlInputEffectFixture(provider, variant, mode);
        var result = await RunAsync(fixture, method, variant, boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(mode == "late-commit" ? "observer-unavailable" : "cleanup-incomplete");
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    [Arguments("ignored-admin")]
    [Arguments("ignored-protected-field")]
    public async Task RejectedNonSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot(string mode)
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, variant: "profile.Clickhouse", mode);
        fixture.Source.SecondaryFault = "recover-pending";
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "profile.Clickhouse", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    public async Task FormerDestructiveNonSqlCloseCannotRemoveOwnedRoot()
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        var observer = fixture.Source.CreateObserver();
        var privateInput = fixture.PrivateInput();
        var root = new NonSqlInputRootAttempt(Id: Guid.NewGuid().ToString("D"), CaseIdentity: "direct-close",
            ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, DeploymentId: "controlled-nonsql", SourceProfile: "controlled-fixture",
            RootNonce: Guid.NewGuid().ToString("N"), fixture.Provider, NonSqlValidationKind.AdministrativeConnection,
            InfisicalNonSqlInputEffectFixture.ProjectId, Environment: "env", Folder: "/borrowed/direct-close",
            NonSqlInputSource.ControlledFixture);
        using var profiles = new NonSqlInputPrivateProfiles(fixture.Provider, privateInput.NonSqlInputWitness!,
            fixture.Selected, alternative: null, alternativeVariant: null, operation: "UpdateDefinitionAsync", fixture.Variant, privateInput);
        await observer.OpenAsync(root, profiles, CancellationToken.None);

        using var client = new HttpClient(fixture.Source, disposeHandler: false);
        using (var response = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/close",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root }, Options))
        {
            await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Gone);
        }
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);

        var recovery = await observer.RecoverAsync(root, CancellationToken.None);
        var release = NonSqlInputRelease.Admit(root, recovery);
        await observer.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(fixture.Source.OwnedRootPresent).IsFalse();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
    }

    [Test]
    public async Task DirectNonSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        var observer = fixture.Source.CreateObserver();
        var privateInput = fixture.PrivateInput();
        var root = new NonSqlInputRootAttempt(Id: Guid.NewGuid().ToString("D"), CaseIdentity: "direct-boundaries",
            ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, DeploymentId: "controlled-nonsql", SourceProfile: "controlled-fixture",
            RootNonce: Guid.NewGuid().ToString("N"), fixture.Provider, NonSqlValidationKind.AdministrativeConnection,
            InfisicalNonSqlInputEffectFixture.ProjectId, Environment: "env", Folder: "/borrowed/direct-boundaries",
            NonSqlInputSource.ControlledFixture);
        using var profiles = new NonSqlInputPrivateProfiles(fixture.Provider, privateInput.NonSqlInputWitness!,
            fixture.Selected, alternative: null, alternativeVariant: null, operation: "UpdateDefinitionAsync", fixture.Variant, privateInput);
        await observer.OpenAsync(root, profiles, CancellationToken.None);

        using var client = new HttpClient(fixture.Source, disposeHandler: false);
        using (var beforeRecover = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = "missing", censusHash = "missing" }, Options))
        {
            await Assert.That(beforeRecover.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        }
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        var recovery = await observer.RecoverAsync(root, CancellationToken.None);
        var release = NonSqlInputRelease.Admit(root, recovery);

        using (var forgedHash = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = release.RecoveryId, censusHash = "forged" }, Options))
        {
            await Assert.That(forgedHash.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        }
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.OwnedRootPresent).IsTrue();

        using (var consumedAfterForged = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = release.RecoveryId, censusHash = release.CensusHash }, Options))
        {
            await Assert.That(consumedAfterForged.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        }
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        NonSqlInputRelease freshRelease;
        using (var freshRecover = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/recover",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root }, Options))
        {
            await Assert.That(freshRecover.StatusCode).IsEqualTo(HttpStatusCode.OK);
            using var envelope = await JsonDocument.ParseAsync(await freshRecover.Content.ReadAsStreamAsync());
            var freshFacts = envelope.RootElement.GetProperty("facts").Deserialize<NonSqlInputRecovery>(Options)!;
            freshRelease = NonSqlInputRelease.Admit(root, freshFacts);
        }

        using (var validRelease = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = freshRelease.RecoveryId, censusHash = freshRelease.CensusHash }, Options))
        {
            await Assert.That(validRelease.StatusCode).IsEqualTo(HttpStatusCode.OK);
        }
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Source.OwnedRootPresent).IsFalse();

        using (var replayRelease = await client.PostAsJsonAsync("https://controlled.invalid/private/nonsql-input/release",
            new { nonce = Guid.NewGuid().ToString("N"), attempt = root, recoveryId = freshRelease.RecoveryId, censusHash = freshRelease.CensusHash }, Options))
        {
            await Assert.That(replayRelease.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        }
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Source.Buffers.All(buffer => buffer.All(value => value == 0))).IsTrue();
    }

    [Test]
    [Arguments("pending-delivery")]
    [Arguments("borrowed-damage")]
    public async Task ChangedNonSqlStateAfterRecoveryInvalidatesReleaseAtRemoval(string drift)
    {
        await using var fixture = new InfisicalNonSqlInputEffectFixture(
            InfisicalDynamicProvider.Clickhouse, "profile.Clickhouse");
        fixture.Source.OnRecovered = () =>
        {
            if (drift == "pending-delivery") fixture.Source.RecordPendingDelivery();
            else fixture.Source.RecordBorrowedDamage();
        };
        var result = await RunAsync(fixture, method: "UpdateDefinitionAsync", variant: "profile.Clickhouse", boundary: "independent-effect");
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

    private static LifecycleAdmission Admission(string method) =>
        InfisicalLifecycleFamilies.Catalog.Single(a => a.Operation == "i.runtime.InfisicalDynamicClient." + method);

    private static async Task<NativeCaseResult> RunAsync(InfisicalNonSqlInputEffectFixture fixture,
        string method, string variant, string boundary, JsonObject? input = null, NativeProviderScope[]? nativeScopes = null)
    {
        var admission = Admission(method);
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "offline",
            Case = boundary
        }, admission.Member);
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
        if (nativeScopes is not null)
            families[InfisicalDynamicClientEffects.Family]!["observer"] = JsonSerializer.SerializeToNode(
                new InfisicalLifecycleObservers.Settings(new("https://controlled.invalid/private/"), Token: "controlled-source-token", Identity: "nonsql-source", 15), Options);
        using var environment = Environment(fixture, families, nativeScopes);
        var registry = new NativeCaseRegistry();
        InfisicalDynamicClientEffects.Register(registry, environment, [row],
            nonSqlInputs: nativeScopes is null ? fixture.Source.CreateObserver() : null, definitionObserverTransport: fixture.Source);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
    }

    private static NativeEnvironment Environment(InfisicalNonSqlInputEffectFixture fixture, JsonObject families,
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

    private static async Task CalibrateAsync(InfisicalNonSqlInputEffectFixture fixture, bool cancelBoundary = false)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        using var environment = Environment(fixture, new());
        await using var native = environment.CreateClient(NativeIdentityRole.Setup);
        var nativePolicy = new InfisicalPolicyClient(native);
        string name = "calibration-" + Guid.NewGuid().ToString("N");
        var folderTarget = new SecretReference(native.Authority, new InfisicalFolderAddress(
            InfisicalNonSqlInputEffectFixture.ProjectId, environment: "env", InfisicalNonSqlInputEffectFixture.EnvironmentId, parentPath: "/borrowed", name: name));
        var source = fixture.Source.CreateObserver();
        var root = new NonSqlInputRootAttempt(Id: Guid.NewGuid().ToString(), CaseIdentity: "calibration", ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease,
            DeploymentId: "controlled-nonsql", SourceProfile: "controlled-fixture", RootNonce: Guid.NewGuid().ToString(), fixture.Provider,
            NonSqlInputPrivateProfiles.Kind(fixture.Provider), InfisicalNonSqlInputEffectFixture.ProjectId,
            Environment: "env", Folder: "/borrowed/" + name, NonSqlInputSource.ControlledFixture);
        var privateInput = fixture.PrivateInput();
        var selection = fixture.Selection();
        using var profiles = new NonSqlInputPrivateProfiles(fixture.Provider, privateInput.NonSqlInputWitness!,
            selection.Profile, selection.Alternative, fixture.AlternativeVariant, operation: "UpdateDefinitionAsync", fixture.Variant, privateInput);
        var binding = await source.OpenAsync(root, profiles, token);
        var folder = await nativePolicy.CreateFolderAsync(folderTarget, new InfisicalNativeAuthority(native.Authority,
            environment.Tokens(NativeIdentityRole.Setup), InfisicalNonSqlInputEffectFixture.ProjectId),
            native.CreateReceipt(folderTarget), cancellationToken: token);
        await Assert.That(folder.IsSuccess).IsTrue();
        var scope = new InfisicalDynamicScope(projectSlug: "project-slug", environmentSlug: "env", path: "/borrowed/" + name, Guid.Parse(folder.Value.Id));
        using var transport = new LifecycleTransport(cancelBoundary ? "cancellation-boundary" : "selected-contract");
        await using var clientConnection = new InfisicalConnection(fixture.Origin, environment.Tokens(NativeIdentityRole.Setup), new()
        {
            AllowLoopbackDevelopmentHttp = true,
            Transport = InfisicalTransportOptions.HostControlled(transport)
        });
        await using var client = new InfisicalDynamicClient(clientConnection, scope);
        await using var observerConnection = environment.CreateClient(NativeIdentityRole.Observer);
        await using var observer = new InfisicalDynamicClient(observerConnection, scope);
        try
        {
            var target = client.Definition(name);
            var createReceipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
            var seedArm = await source.ArmAsync(new(binding, Id: Guid.NewGuid().ToString(), OriginalName: name, null,
                Operation: "CreateDefinitionAsync", Variant: "seed", Case: "selected-contract", NonSqlInputConfiguration.Baseline), token);
            using var baseline = fixture.Create(false);
            var created = await client.CreateDefinitionAsync(target, baseline, defaultTtl: new(TimeSpan.FromSeconds(60)),
                maximumTtl: new(TimeSpan.FromSeconds(300)), createReceipt, cancellationToken: token);
            await Assert.That(created.IsSuccess).IsTrue();
            await Assert.That(createReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            var seedFence = await source.CompleteAsync(seedArm, createReceipt.Evidence, token);
            await Assert.That(seedFence.DefinitionId).IsEqualTo(created.Value.Id);
            await source.ObserveAsync(binding, created.Value.Id, NonSqlInputConfiguration.Baseline, token);
            var changedArm = await source.ArmAsync(new(binding, Id: Guid.NewGuid().ToString(), OriginalName: name, created.Value.Id,
                Operation: "UpdateDefinitionAsync", fixture.Variant, Case: "independent-effect",
                cancelBoundary || fixture.Variant == "inputs.omitted" ? NonSqlInputConfiguration.Baseline : NonSqlInputConfiguration.Selected), token);
            using var selected = fixture.Create(true);
            var updateReceipt = new InfisicalDynamicMutationReceipt(created.Value.Target, InfisicalDynamicOperation.UpdateDefinition);
            var options = fixture.Variant == "options.omitted" ? null : new NativeDynamicDefinitionOptions(
                fixture.Variant == "usernameTemplate.value" ? "owned-selected" : null,
                fixture.Variant == "metadata.omitted" ? null : fixture.Variant == "metadata.value" ?
                    [new(key: "marker", value: "selected")] : []);
            if (cancelBoundary)
            {
                using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
                Task boundary = transport.Reached.Task;
                var cancelling = boundary.ContinueWith(_ => cancellation.Cancel(), CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                transport.Arm();
                await Assert.That(async () => await client.UpdateDefinitionAsync(created.Value,
                    new(inputs: selected), updateReceipt, cancellation.Token)).Throws<OperationCanceledException>();
                await cancelling.WaitAsync(token);
                await Assert.That(updateReceipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
                var cancelledFence = await source.CompleteAsync(changedArm, updateReceipt.Evidence, token);
                await Assert.That(cancelledFence.MatchedRequests).IsEqualTo(0);
                await Assert.That(cancelledFence.MatchedCommits).IsEqualTo(0);
                await Assert.That(cancelledFence.OriginalAttemptSettled && cancelledFence.ExcludesLateCommit &&
                    cancelledFence.NoReplay && !cancelledFence.Applied).IsTrue();
                await source.ObserveAsync(binding, created.Value.Id, NonSqlInputConfiguration.Baseline, token);
                await Assert.That(async () => await source.CompleteAsync(changedArm, updateReceipt.Evidence, token))
                    .Throws<NativeCaseFailureException>();
                transport.Disarm();
                return;
            }
            var updated = await client.UpdateDefinitionAsync(created.Value, new(
                inputs: fixture.Variant == "inputs.omitted" ? null : selected, options: options,
                clear: new() { UsernameTemplate = fixture.Variant == "usernameTemplate.null" }), updateReceipt, token);
            await Assert.That(updated.IsSuccess).IsTrue();
            await Assert.That(updated.Value.Id).IsEqualTo(created.Value.Id);
            await Assert.That(updateReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            await source.CompleteAsync(changedArm, updateReceipt.Evidence, token);
            await source.ObserveAsync(binding, updated.Value.Id,
                fixture.Variant == "inputs.omitted" ? NonSqlInputConfiguration.Baseline : NonSqlInputConfiguration.Selected, token);
            var inspected = await client.InspectDefinitionAsync(target, token);
            var listed = await client.ListDefinitionsAsync(token);
            await Assert.That(inspected.IsSuccess && listed.IsSuccess && listed.Value.IsComplete &&
                listed.Value.Items.Count == 1 && listed.Value.Items[0].Id == updated.Value.Id).IsTrue();
            // A foreign client's public handle cannot be borrowed for mutation.
            await using var foreignConnection = new InfisicalConnection(fixture.Origin, environment.Tokens(NativeIdentityRole.Setup), new() { AllowLoopbackDevelopmentHttp = true });
            await using var foreign = new InfisicalDynamicClient(foreignConnection, scope);
            var foreignReceipt = new InfisicalDynamicMutationReceipt(foreign.Definition(name), InfisicalDynamicOperation.DeleteDefinition);
            var rejected = await foreign.DeleteDefinitionAsync(updated.Value, foreignReceipt, cancellationToken: token);
            await Assert.That(rejected.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(foreignReceipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        }
        finally
        {
            // Reconcile through original public handles, without force-record cleanup.
            var inventory = await client.ListDefinitionsAsync(token);
            await Assert.That(inventory.IsSuccess && inventory.Value.IsComplete).IsTrue();
            foreach (var definition in inventory.Value.Items)
            {
                var deletion = await client.DeleteDefinitionAsync(definition,
                    new(definition.Target, InfisicalDynamicOperation.DeleteDefinition), cancellationToken: token);
                await Assert.That(deletion.IsSuccess && !deletion.Value.ForcedRecordRemoval).IsTrue();
                string deletedName = definition.Target.Name;
                var exact = await observer.InspectDefinitionAsync(observer.Definition(deletedName), token);
                await Assert.That(await AbsenceWitness.DefinitionAbsentAsync(observer, exact, deletedName, definition.Id, token)).IsTrue();
            }
            await Assert.That((await nativePolicy.DeleteFolderAsync(folderTarget,
                new InfisicalNativeAuthority(native.Authority, environment.Tokens(NativeIdentityRole.Setup),
                    InfisicalNonSqlInputEffectFixture.ProjectId),
                native.CreateReceipt(folderTarget), cancellationToken: token)).IsSuccess).IsTrue();
            var recovery = await source.RecoverAsync(root, token);
            var release = NonSqlInputRelease.Admit(root, recovery);
            var closed = await source.ReleaseAsync(root, release, token);
            await Assert.That(closed.OwnedUpstreamMaterialDisposed && closed.OwnedUpstreamResourcesAbsent &&
                closed.OriginalAttemptsSettled && closed.PendingDeliveries == 0 && closed.RemainingRegistrations == 0).IsTrue();
        }
    }
}
