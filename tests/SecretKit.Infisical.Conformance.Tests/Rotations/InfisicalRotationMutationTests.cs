using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalRotationMutationTests
{
    public static IEnumerable<(string Method, string Variant, string Boundary)> OriginalCases() =>
        InfisicalLifecycleFamilies.Catalog.Where(a => a.Operation is RotationMutationEffects.Prefix + "RotateSecretsAsync" or
            RotationMutationEffects.Prefix + "SetAutomaticRotationAsync")
            .SelectMany(a => a.Variants.SelectMany(v => a.Cases.Select(c =>
                (a.Operation[RotationMutationEffects.Prefix.Length..], v, c))));

    public static IEnumerable<(InfisicalRotationProfile Profile, string Method, bool Enabled)> SourceCases() =>
        Enum.GetValues<InfisicalRotationProfile>().SelectMany(p => new[]
        {
            (p, "RotateSecretsAsync", false), (p, "SetAutomaticRotationAsync", true), (p, "SetAutomaticRotationAsync", false)
        });

    internal static InfisicalRotationProfile Profile(string variant) => variant.StartsWith("profile.", StringComparison.Ordinal) ?
        Enum.Parse<InfisicalRotationProfile>(variant[8..]) : InfisicalRotationProfile.PostgresCredentials;

    internal static NativeCaseDefinition Row(string method, string variant, string boundary)
    {
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a => a.Operation == RotationMutationEffects.Prefix + method);
        return new(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "controlled-mutation",
            Case = boundary
        }, admission.Member);
    }

    internal static NativeEnvironment Environment(NativeCaseDefinition row, RotationMutationInput input)
    {
        var m = input.Material;
        var legacy = new InfisicalRotationClientEffects.RotationInput(
            new(m.ProjectId, ProjectSlug: "project", m.Environment, EnvironmentId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Parent: "/borrowed"),
            "organization", m.Profile, "dddddddd-dddd-dddd-dddd-dddddddddddd",
            new(m.Profile, "backend.invalid", 5432, Database: "database", Account: "account"), Username1: "account-a", Username2: "account-b",
            null, 1, input.Enabled, m.MaximumItems, m.AllowedActions, m.DeniedActions);
        var node = JsonSerializer.SerializeToNode(legacy, InfisicalRotationMutationFixture.Json)!.AsObject();
        node[RotationMutationEffects.Selection] = JsonSerializer.SerializeToNode(input, InfisicalRotationMutationFixture.Json);
        var families = new JsonObject
        {
            [InfisicalRotationClientEffects.Family] = new JsonObject
            {
                ["scopes"] = new JsonObject
                {
                    [row.Key.Scope] = new JsonObject
                    {
                        [row.Key.Operation] = new JsonObject
                        { [row.Key.Variant] = new JsonObject { [row.Key.Case] = node } }
                    }
                }
            }
        };
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://mutation.invalid/",
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }, InfisicalRotationMutationFixture.Json));
    }

    internal static async Task<NativeCaseResult> Run(InfisicalRotationMutationFixture fixture,
        NativeCaseDefinition row, RotationMutationInput? input = null, IInfisicalRotationMutationSource? source = null)
    {
        using var environment = Environment(row, input ?? fixture.Input());
        var registry = new NativeCaseRegistry();
        RotationMutationEffects.Register(registry, environment, [row], source ?? fixture.Source.Client(),
            fixture.Transport, role => fixture.Consumer(environment, role));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
    }

    [Test]
    public async Task OriginalMutationDenominatorsAndPinnedProfilesStayWhole()
    {
        await Assert.That(OriginalCases().Count()).IsEqualTo(340);
        await Assert.That(OriginalCases().Count(c => c.Method == "RotateSecretsAsync")).IsEqualTo(165);
        await Assert.That(OriginalCases().Count(c => c.Method == "SetAutomaticRotationAsync")).IsEqualTo(175);
        await Assert.That(Enum.GetValues<InfisicalRotationProfile>().Count(p => RotationMaterialProfile.For(p).Pinned)).IsEqualTo(30);
    }

    [Test]
    [MethodDataSource(nameof(SourceCases))]
    public async Task ConcreteSourceCalibratesWithPublicSdkWithoutHostTrialOrEffectHandler(
        InfisicalRotationProfile profile, string method, bool enabled)
    {
        await using var fixture = new InfisicalRotationMutationFixture(profile);
        var input = fixture.Input(enabled);
        var row = Row(method, variant: "profile." + profile, boundary: "independent-effect");
        using var environment = Environment(row, input);
        var m = input.Material;
        var action = method == "RotateSecretsAsync" ? InfisicalRotationAction.RotateSecrets :
            enabled ? InfisicalRotationAction.EnableAutomaticRotation : InfisicalRotationAction.DisableAutomaticRotation;
        var root = new RotationMutationRoot(new(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, m.DeploymentId, m.SourceIdentity, m.ClockEpoch, m.Source,
            m.ProjectId, m.Environment, m.Folder, m.RotationId, m.Profile, m.Kind, m.Generation),
            Guid.NewGuid().ToString("N"), action, InfisicalRotationPrecondition.None);
        var source = fixture.Source.Client();
        using var baseline = new RotationMaterialPacket(profile, m.Kind, m.Generation, m.Fields);
        using var capability = SecretMaterial.FromText(m.SetupCapability);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        // The local root and cleanup owner precede Open.
        InfisicalRotationReceipt? live = null;
        SecretErrorCategory? status = SecretErrorCategory.Unknown;
        RotationMutationSettlement? accepted = null;
        RotationMutationBinding? opened = null;
        try
        {
            var binding = opened = await source.OpenAsync(root, baseline, capability, deadline.Token);
            await Assert.That(binding.OwnedSetup && binding.SetupSettled && binding.ExactMaterialKnown &&
                binding.IndependentJournals && binding.CompleteBackendInventory).IsTrue();
            var arm = await source.ArmAsync(binding, deadline.Token);
            using var http = new HttpClient(fixture.Transport, disposeHandler: false);

            var clientTokens = environment.Tokens(NativeIdentityRole.Runtime);
            await using var clientConnection = new InfisicalConnection(environment.Origin, clientTokens, new() { Transport = InfisicalTransportOptions.HostControlled(http) });
            var authority = clientConnection.Authority;
            var client = new InfisicalRotationClient(clientConnection, new(authority, clientTokens, m.ProjectId));
            var target = new SecretReference(authority, new InfisicalRotationAddress(m.ProjectId,
                m.Environment, path: m.Folder, profile, m.RotationId));
            var receipt = live = new InfisicalRotationReceipt(target, action);
            var result = method == "RotateSecretsAsync" ?
                await client.RotateSecretsAsync(target, receipt, cancellationToken: deadline.Token) :
                await client.SetAutomaticRotationAsync(target, enabled, receipt, cancellationToken: deadline.Token);
            status = result.Error?.Category;
            await Assert.That(result.IsSuccess).IsTrue();
            var original = RotationMutationReceipt.Capture(root, receipt, result.Error?.Category);
            var settlement = await source.SettleAsync(arm, original, deadline.Token);
            await Assert.That(settlement.Stamp.Root == root && settlement.Arm.Stamp.Root == root && settlement.Receipt == original &&
                settlement.OriginalTerminal && settlement.ExcludesLateWork && settlement.CompleteDeliveryInventory).IsTrue();
            await Assert.That(settlement.OriginalRequests).IsEqualTo(1);
            await Assert.That(settlement.OriginalCommits).IsEqualTo(1);
            await Assert.That(fixture.RequestJournal.Count).IsEqualTo(1);
            bool changed = method == "RotateSecretsAsync" || enabled;
            await Assert.That(fixture.BackendJournal.Count).IsEqualTo(changed ? 1 : 0);
            await Assert.That(fixture.MappingJournal.Count).IsEqualTo(changed ? 2 : 1);
            await Assert.That(settlement.Generation).IsEqualTo(changed ? 8 : 7);
            if (method == "SetAutomaticRotationAsync")
            {
                await Assert.That(fixture.ConfigurationJournal.Single().Enabled).IsEqualTo(enabled);
                await Assert.That(fixture.SchedulerJournal.Count).IsEqualTo(1);
                await Assert.That(settlement.InjectedClock && settlement.QualifiedOpportunity &&
                    settlement.QueueTerminalBeforeOpportunity).IsTrue();
                await Assert.That(fixture.SchedulerJournal.Single().After != fixture.SchedulerJournal.Single().Before)
                    .IsEqualTo(enabled);
            }
            if (changed)
            {
                await Assert.That(settlement.PreviousActiveAccepted).IsEqualTo(fixture.NativeOverlap);
                await Assert.That(settlement.OverwrittenRetired && settlement.IdentityRetirementQualified).IsTrue();
            }
            var finalInput = m with { Generation = settlement.Generation, Fields = settlement.Fields };
            await using var consumer = fixture.Consumer(environment, NativeIdentityRole.Runtime);
            using var actual = await RotationMaterialPacket.ReadAsync(consumer, finalInput, denied: false, deadline.Token);
            using var wrong = actual.Wrong();
            var auth = await source.AuthenticateAsync(arm, actual, wrong, deadline.Token);
            await Assert.That(auth.ExactSuppliedMaterial && auth.CoherentGeneration && auth.FreshSessions &&
                auth.IndependentBackend).IsTrue();
            await Assert.That(auth.Valid).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(auth.Wrong).IsEqualTo(BackendAuthentication.Rejected);
            await Assert.That(auth.Recheck).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(auth.AllowedActions.SequenceEqual(m.AllowedActions) &&
                auth.DeniedActions.SequenceEqual(m.DeniedActions)).IsTrue();
            await Assert.That(RotationMutationReceipt.Capture(root, receipt, result.Error?.Category)).IsEqualTo(original);
            accepted = settlement;
            var replay = method == "RotateSecretsAsync" ?
                await client.RotateSecretsAsync(target, receipt, cancellationToken: deadline.Token) :
                await client.SetAutomaticRotationAsync(target, enabled, receipt, cancellationToken: deadline.Token);
            await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(fixture.RequestJournal.Count).IsEqualTo(1);
            await Assert.That(RotationMutationReceipt.Capture(root, receipt, result.Error?.Category)).IsEqualTo(original);
        }
        finally
        {
            var recovery = await source.RecoverAsync(root, deadline.Token);
            var cleanup = await source.ReleaseAsync(RotationMutationRelease.Admit(root, input, recovery,
                live is null ? null : RotationMutationReceipt.Capture(root, live, status), accepted, opened), deadline.Token);
            await Assert.That(cleanup.Root == root && cleanup.OriginalTerminal && cleanup.ExcludesLateWork &&
                cleanup.CompleteInventory && cleanup.CapturedSetsRetired && cleanup.OwnedIdentitiesAbsent &&
                cleanup.OwnedResourcesAbsent && cleanup.NativeSetupAbsent && cleanup.MappedSecretsAbsent &&
                cleanup.BorrowedPreserved && cleanup.PrivateDestroyed).IsTrue();
        }
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    [MethodDataSource(nameof(OriginalCases))]
    public async Task IndependentEffectCalibrationCoversEveryOriginalMutationRow(string method, string variant, string boundary)
    {
        await using var fixture = new InfisicalRotationMutationFixture(Profile(variant));
        var result = await Run(fixture, Row(method, variant, boundary));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        bool precondition = RotationMutationEffects.Precondition(variant) != InfisicalRotationPrecondition.None;
        await Assert.That(fixture.RequestJournal.Count).IsEqualTo(precondition ? 0 : 1);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Arms).IsEqualTo(1);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.Source.OriginalRoot == fixture.Source.RecoveredStamp!.Root).IsTrue();
        await Assert.That(fixture.ReadJournal.Count).IsEqualTo(fixture.NativeFields.Length * 2);
        await Assert.That(fixture.AuthenticationJournal.Select(a => a.Accepted).ToArray())
            .IsEquivalentTo(new[] { true, false, true, true, false });
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved && fixture.PrivateDestroyed).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    public async Task LateOriginalDeliveryCannotAuthorizeRotationRemoval()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, "late-work");
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));

        await Assert.That(fixture.SelectedSends).IsEqualTo(1);
        await Assert.That(fixture.OriginalDeliveries).IsEqualTo(2);
        await Assert.That(fixture.ExcludesLateWork).IsFalse();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedInventory).IsEqualTo((true, fixture.NativeFields.Length, 2, 1));
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    public async Task RejectedRecoveryCannotMaskLostSettlementOrRemoveRotation()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, "lost-settle");
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover") facts["completeInventory"] = false;
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));

        await Assert.That(fixture.SelectedSends).IsEqualTo(1);
        await Assert.That(fixture.RequestJournal.Single().Attempt).IsEqualTo(fixture.Source.OriginalRoot!.AttemptId);
        await Assert.That(fixture.OriginalCommits).IsEqualTo(1);
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedInventory).IsEqualTo((true, fixture.NativeFields.Length, 2, 1));
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
    }

    [Test]
    [Arguments("lost-open", false, 0, "observer-unavailable")]
    [Arguments("lost-open", true, 0, "observer-unavailable")]
    [Arguments("lost-arm", false, 0, "observer-unavailable")]
    [Arguments("throw-after-ingress", false, 1, "observer-unavailable")]
    [Arguments("throw-after-ingress", true, 1, "observer-unavailable")]
    [Arguments("undecodable-original", false, 1, "contract-mismatch")]
    [Arguments("lost-settle", false, 1, "observer-unavailable")]
    public async Task OriginalReceiptAndRecoveryCensusMustAgreeBeforeRelease(string mode, bool contradict,
        int sends, string originalReason)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        fixture.Source.Change = (route, facts) =>
        {
            if (!contradict || route != "recover") return;
            facts["requests"] = sends == 0 ? new JsonArray(JsonValue.Create(fixture.Source.OriginalRoot!.AttemptId)) : new JsonArray();
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo(originalReason);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(contradict);
        await Assert.That(fixture.SelectedSends).IsEqualTo(sends);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(contradict ? 0 : 1);
        await Assert.That(fixture.Residual > 0).IsEqualTo(contradict);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(contradict ? (mode == "lost-open" ? 1 : 2) : 0);
    }

    [Test]
    [Arguments("identity")]
    [Arguments("mapping")]
    [Arguments("history")]
    [Arguments("delivery")]
    [Arguments("scheduler")]
    [Arguments("coordinated-identity")]
    [Arguments("coordinated-resource")]
    public async Task RecoveryCannotRewriteAnAcceptedRotationSettlement(string field)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "recover") return;
            switch (field)
            {
                case "coordinated-identity":
                case "coordinated-resource":
                    bool identity = field == "coordinated-identity";
                    string member = identity ? "identity" : "resource";
                    var ids = facts[identity ? "ownedIdentities" : "ownedResources"]!.AsArray();
                    string old = ids[0]!.GetValue<string>(), replacement = "replacement-" + member;
                    ids[0] = replacement;
                    foreach (var generation in facts["capturedGenerations"]!.AsArray())
                        if (generation![member]!.GetValue<string>() == old) generation[member] = replacement;
                    if (!identity && facts["setupResource"]!.GetValue<string>() == old) facts["setupResource"] = replacement;
                    break;
                case "identity": facts["ownedIdentities"] = new JsonArray(); break;
                case "mapping": facts["mappings"]![0]!["value"] = "different-material"; break;
                case "history": facts["capturedGenerations"]![0]!["accepted"] = true; break;
                case "delivery": facts["deliveries"]![0] = "unrelated-attempt"; break;
                case "scheduler": facts["enabled"] = !facts["enabled"]!.GetValue<bool>(); break;
            }
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
    }

    [Test]
    [Arguments("missing-retirement", 0)]
    [Arguments("foreign-retirement", 0)]
    [Arguments("different-host-census", 1)]
    public async Task LostSettleCannotReleaseAnIdentityOmittedFromRecovery(string fault, int releaseRequests)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, "lost-settle");
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "recover") return;
            // Generation 7's account is distinct from the current generation 8
            // account. Leave its canonical coordinates intact, but omit ownership.
            var history = facts["capturedGenerations"]!.AsArray();
            var previous = history[^2]!;
            string identity = previous["identity"]!.GetValue<string>();
            var ids = facts["ownedIdentities"]!.AsArray();
            ids.Remove(ids.Single(n => n!.GetValue<string>() == identity));
            previous["identityOwned"] = false;
            previous["accepted"] = false;
            if (fault == "missing-retirement") return;
            var row = new RotationMutationRetirement(fault == "foreign-retirement" ? "other-attempt" :
                fixture.Source.OriginalRoot!.AttemptId, facts["generation"]!.GetValue<long>(), Queued: false,
                previous["generation"]!.GetValue<long>(), RotationMutationObject.Identity, identity);
            facts["retirements"]!.AsArray().Add(JsonSerializer.SerializeToNode(row, InfisicalRotationMutationFixture.Json));
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.SelectedSends).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(releaseRequests);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedInventory).IsEqualTo((true, fixture.NativeFields.Length, 2, 1));
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
    }

    [Test]
    public async Task LostSettleCanReleaseAfterJournaledIdentityAndResourceRetirement()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.RedisCredentials, "lost-settle");
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        var retired = fixture.Source.Settlement!.Ownership.Retirements;
        await Assert.That(retired.Select(r => r.Kind)).IsEquivalentTo(new[] { RotationMutationObject.Identity, RotationMutationObject.Resource });
        await Assert.That(retired.All(r => r.AttemptId == fixture.Source.OriginalRoot!.AttemptId &&
            r.CredentialGeneration == 6 && r.DeliveryGeneration == 8 && !r.Queued)).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
    }

    [Test]
    [Arguments("ownedIdentities")]
    [Arguments("ownedResources")]
    public async Task OriginalRotationEvidencePinsCanonicalOwnershipBeforeRecovery(string inventory)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        var priorIds = new HashSet<string>(StringComparer.Ordinal);
        string[] recovered = [];
        fixture.Source.Change = (route, facts) =>
        {
            if (route is "open" or "settle" && facts["ownership"]?[inventory] is JsonArray prior)
                priorIds.UnionWith(prior.Select(id => id!.GetValue<string>()));
            if (route == "recover") recovered = facts[inventory]!.AsArray().Select(id => id!.GetValue<string>()).ToArray();
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(recovered.Length).IsEqualTo(inventory == "ownedIdentities" ? 2 : 1);
        await Assert.That(priorIds.SetEquals(recovered)).IsTrue();
    }

    [Test]
    [Arguments("pending-work")]
    [Arguments("incomplete-inventory")]
    public async Task IneligibleRecoveryDoesNotIssueDestructiveAuthority(string mode)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        string? measured = null;
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover") measured = facts.Deserialize<RotationMutationRecovery>(InfisicalRotationMutationFixture.Json)!.Fingerprint();
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        // The controlled HTTP handler, not typed host admission, must refuse this request.
        using var handler = new HttpMessageInvoker(fixture.Source, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/rotation-mutation/release")
        { Content = new StringContent(JsonSerializer.Serialize(new { fence = fixture.Source.RecoveredStamp!, censusHash = measured }, InfisicalRotationMutationFixture.Json)) };
        request.Headers.Authorization = new(scheme: "Bearer", parameter: "mutation-source-token");
        using var refused = await handler.SendAsync(request, CancellationToken.None);
        await Assert.That(refused.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.RecoveryFence).IsNull();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
    }

    [Test]
    public async Task ChangedIngressAfterRecoveryInvalidatesReleaseAtRemoval()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        bool granted = false;
        fixture.Source.Change = (route, _) =>
        {
            if (route != "recover") return;
            granted = fixture.Source.RecoveryFence is not null;
            // After the source has measured and granted, a duplicate admission
            // appears in its live journal. Do not alter the eligible wire reply.
            fixture.RequestJournal.Add(fixture.RequestJournal.Single());
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That(granted).IsTrue();
        await Assert.That(fixture.RequestJournal.Count).IsEqualTo(2);
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(2);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
    }

    [Test]
    [Arguments(long.MaxValue, true)]
    [Arguments(long.MinValue, false)]
    public async Task RotationMaterialGenerationBoundaryCalibration(long generation, bool valid)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        var m = fixture.Input().Material;
        if (valid)
        {
            using var packet = new RotationMaterialPacket(m.Profile, m.Kind, generation, m.Fields);
            await Assert.That(packet.Generation).IsEqualTo(generation);
        }
        else
            await Assert.That(() =>
            {
                using var packet = new RotationMaterialPacket(m.Profile, m.Kind, generation, m.Fields);
            }).Throws<NativeCaseFailureException>().WithMessage("missing-input");
    }

    [Test]
    [Arguments(long.MaxValue - 1, long.MaxValue, true)]
    [Arguments(long.MaxValue, long.MinValue, false)]
    public async Task LostSettlementRejectsWrappedOriginalGeneration(long baseline, long final, bool releasable)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials,
            "lost-settle", initialGeneration: baseline);
        RotationMutationRecovery? census = null;
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover") census = facts.Deserialize<RotationMutationRecovery>(InfisicalRotationMutationFixture.Json);
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        var recovery = census ?? throw new InvalidOperationException("missing-recovery");
        await Assert.That(fixture.Source.Settlement!.Receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(recovery.Requests.Single()).IsEqualTo(recovery.Stamp.Root.AttemptId);
        await Assert.That(recovery.Deliveries.Single()).IsEqualTo(recovery.Requests[0]);
        await Assert.That((recovery.OriginalCommits, recovery.QueuedDeliveries, recovery.Opportunity)).IsEqualTo((1, 0, false));
        await Assert.That((recovery.Generation, recovery.OpportunityBaseline)).IsEqualTo((final, final));
        await Assert.That(recovery.CapturedGenerations.Select(g => g.Generation).SequenceEqual(new[] { baseline - 1, baseline, final })).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!releasable);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(releasable ? 1 : 0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(releasable ? 0 : 2);
        await Assert.That(fixture.Residual > 0).IsEqualTo(!releasable);
    }

    [Test]
    public async Task FormerDestructiveCloseCannotReleaseAnOpenedRoot()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var m = input.Material;
        var row = Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect");
        var root = new RotationMutationRoot(new(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, m.DeploymentId, m.SourceIdentity, m.ClockEpoch, m.Source,
            m.ProjectId, m.Environment, m.Folder, m.RotationId, m.Profile, m.Kind, m.Generation),
            Guid.NewGuid().ToString("N"), InfisicalRotationAction.RotateSecrets, InfisicalRotationPrecondition.None);
        using var baseline = new RotationMaterialPacket(m.Profile, m.Kind, m.Generation, m.Fields);
        using var capability = SecretMaterial.FromText(m.SetupCapability);
        var source = fixture.Source.Client();
        var binding = await source.OpenAsync(root, baseline, capability, CancellationToken.None);
        using var service = new HttpMessageInvoker(fixture.Source, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/rotation-mutation/close")
        { Content = new StringContent(JsonSerializer.Serialize(new { root }, InfisicalRotationMutationFixture.Json)) };
        request.Headers.Authorization = new(scheme: "Bearer", parameter: "mutation-source-token");
        using var reply = await service.SendAsync(request, CancellationToken.None);
        await Assert.That(reply.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Gone);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        await source.ReleaseAsync(RotationMutationRelease.Admit(root, input, recovered, local: null, accepted: null, binding), CancellationToken.None);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task RejectedRotationCloseDoesNotMaskLostOpen()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, "lost-open");
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "release") facts["capturedSetsRetired"] = false;
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect"));
        await Assert.That((fixture.Source.Opens, fixture.Source.Arms, fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 0, 1, 1));
        await Assert.That(fixture.Source.OriginalRoot is not null && fixture.Source.OriginalRoot == fixture.Source.RecoveredStamp!.Root).IsTrue();
        await Assert.That((fixture.SelectedSends, fixture.OriginalCommits, fixture.OriginalDeliveries,
            fixture.QueuedDeliveries, fixture.SchedulerJournal.Count)).IsEqualTo((0, 0, 0, 0, 0));
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("RotateSecretsAsync", "no-backend-change", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "unrelated-event", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "retained-overwritten", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "wrong-material", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "mixed-generation", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "wrong-accepted", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "valid-outage", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "overbroad-grants", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "denied-material-accepted", "effect-mismatch")]
    [Arguments("RotateSecretsAsync", "echo-source", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "replay", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "late-work", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "pending-delivery", "cleanup-incomplete")]
    [Arguments("RotateSecretsAsync", "pending-work", "cleanup-incomplete")]
    [Arguments("RotateSecretsAsync", "incomplete-inventory", "cleanup-incomplete")]
    [Arguments("RotateSecretsAsync", "borrowed-damage", "cleanup-incomplete")]
    [Arguments("RotateSecretsAsync", "incomplete-cleanup", "cleanup-incomplete")]
    [Arguments("RotateSecretsAsync", "lost-open", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "lost-arm", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "lost-settle", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "lost-authenticate", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "lost-release", "cleanup-incomplete")]
    [Arguments("SetAutomaticRotationAsync", "ignored-setting", "effect-mismatch")]
    [Arguments("SetAutomaticRotationAsync", "partial-setting", "effect-mismatch")]
    [Arguments("SetAutomaticRotationAsync", "no-backend-change", "effect-mismatch")]
    [Arguments("SetAutomaticRotationAsync", "no-opportunity", "effect-mismatch")]
    [Arguments("SetAutomaticRotationAsync", "native-clock", "effect-mismatch")]
    public async Task IndependentJournalsRejectConcreteFaults(string method, string mode, string code)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        var result = await Run(fixture, Row(method, variant: method == "RotateSecretsAsync" ?
            "precondition.None" : "enabled.true", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(code);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        bool retained = mode is "late-work" or "pending-delivery" or "pending-work" or "incomplete-inventory" or "replay";
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(retained ? 0 : 1);
        await Assert.That(fixture.Source.OriginalRoot == fixture.Source.RecoveredStamp!.Root).IsTrue();
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
        if (retained) await Assert.That((fixture.DestructiveCleanupEntries, fixture.Source.Registrations, result.CleanupIncomplete)).IsEqualTo((0, 2, true));
        if (!retained && mode != "incomplete-cleanup") await Assert.That(fixture.Residual).IsEqualTo(0);
        else await Assert.That(fixture.Residual).IsGreaterThan(0);
    }

    [Test]
    [Arguments("unknown-nonapplied", 0)]
    [Arguments("unknown-partial", 2)]
    [Arguments("deferred-original", 1)]
    public async Task UnknownReceiptRemainsUnknownAcrossOriginalTerminalOutcomes(string mode, int outcome)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.CloudflareApiToken, mode);
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        var settlement = fixture.Source.Settlement!;
        await Assert.That(settlement.Outcome).IsEqualTo((RotationMutationOutcome)outcome);
        await Assert.That(settlement.Receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(settlement.Receipt.Effect).IsEqualTo(InfisicalRotationEffect.Unknown);
        await Assert.That(settlement.OriginalRequests).IsEqualTo(1);
        await Assert.That(settlement.OriginalTerminal && settlement.ExcludesLateWork).IsTrue();
        await Assert.That(fixture.RequestJournal.Count).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task DisabledSettingDoesNotDrainPreviouslyQueuedWork()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.RedisCredentials, "queued-after-disable");
        var result = await Run(fixture, Row(method: "SetAutomaticRotationAsync", variant: "enabled.false", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        var settlement = fixture.Source.Settlement!;
        await Assert.That(settlement.Enabled).IsFalse();
        await Assert.That(settlement.QueuedBackendDeliveries).IsEqualTo(1);
        await Assert.That(settlement.OriginalBackendDeliveries).IsEqualTo(0);
        await Assert.That(settlement.Generation).IsEqualTo(8);
        await Assert.That(settlement.OpportunityBaselineGeneration).IsEqualTo(8);
        await Assert.That(fixture.SchedulerJournal.Single().Before).IsEqualTo(fixture.SchedulerJournal.Single().After);
        await Assert.That(settlement.QueueTerminalBeforeOpportunity && settlement.QualifiedOpportunity).IsTrue();
    }

    [Test]
    [Arguments("enabled.false", 1, 7)]
    [Arguments("enabled.false", 1, 8)]
    [Arguments("enabled.true", 0, 6)]
    public async Task ScheduledSettlementRejectsContradictoryGenerationAccounting(
        string variant, int queuedDeliveries, int opportunityBaseline)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.RedisCredentials);
        fixture.Source.Change = (route, node) =>
        {
            if (route != "settle") return;
            node["queuedBackendDeliveries"] = queuedDeliveries;
            node["opportunityBaselineGeneration"] = opportunityBaseline;
        };

        var result = await Run(fixture, Row(method: "SetAutomaticRotationAsync", variant, boundary: "independent-effect"));

        await Assert.That(fixture.SchedulerJournal.Count).IsEqualTo(1);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("ignored-setting")]
    [Arguments("partial-setting")]
    [Arguments("no-opportunity")]
    public async Task DisabledSettingAloneCannotQualifyScheduledAbsence(string mode)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.Auth0ClientSecret, mode);
        var result = await Run(fixture, Row(method: "SetAutomaticRotationAsync", variant: "enabled.false", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task PartialSettlementCannotClaimMoreQueuedRotationsThanGenerations()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.CloudflareApiToken, "unknown-partial");
        bool authenticated = false;
        fixture.Source.Change = (route, node) =>
        {
            if (route == "settle") node["queuedBackendDeliveries"] = 2;
            if (route == "authenticate") authenticated = true;
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(authenticated).IsFalse();
        await Assert.That(fixture.RequestJournal.Count).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task PartialOriginalDeliveryCannotCreditAnUnrelatedAttempt()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.AwsIamUserSecret, "unknown-partial");
        fixture.Source.Change = (route, node) => { if (route == "settle") node["eventAttemptId"] = "unrelated-attempt"; };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.RequestJournal.Count).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("originalRequests", 0, "observer-unavailable")]
    [Arguments("originalCommits", 0, "effect-mismatch")]
    [Arguments("emptyPartial", 0, "effect-mismatch")]
    public async Task UnknownCannotConcealContradictoryOriginalCounts(string fault, int value, string code)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.DatabricksServicePrincipalSecret);
        fixture.Source.Change = (route, node) =>
        {
            if (route != "settle") return;
            if (fault == "emptyPartial")
            {
                node["outcome"] = (int)RotationMutationOutcome.Partial;
                node["originalCommits"] = 0;
                node["originalBackendDeliveries"] = 0;
            }
            else node[fault] = value;
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(code);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task UnknownNonAppliedOriginalSeparatelyAccountsForPreexistingQueuedChange()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.RedisCredentials, "unknown-nonapplied-queued");
        var result = await Run(fixture, Row(method: "SetAutomaticRotationAsync", variant: "enabled.false", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        var settlement = fixture.Source.Settlement!;
        await Assert.That(settlement.Outcome).IsEqualTo(RotationMutationOutcome.NonApplied);
        await Assert.That(settlement.OriginalCommits).IsEqualTo(0);
        await Assert.That(settlement.OriginalBackendDeliveries).IsEqualTo(0);
        await Assert.That(settlement.QueuedBackendDeliveries).IsEqualTo(1);
        await Assert.That(settlement.Enabled).IsTrue();
        await Assert.That(settlement.Generation).IsEqualTo(8);
        await Assert.That(fixture.SchedulerJournal.Count).IsEqualTo(0);
        await Assert.That(settlement.Receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseUnknown);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    public async Task CompleteGcpKeyCannotSilentlyChangeTheSelectedTargetEmail()
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.GcpServiceAccountKey, "changed-target");
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "profile.GcpServiceAccountKey", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(fixture.NativeFields).IsEquivalentTo(new[] { "serviceAccountKey" });
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("observed")]
    [Arguments("lost")]
    [Arguments("canceled")]
    [Arguments("before-send")]
    public async Task OriginalReceiptDistinguishesBeforeSendCancellationFromPossibleCommit(string boundary)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.OpenaiServiceAccount, "deferred-original");
        var input = fixture.Input();
        var m = input.Material;
        var row = Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect");
        using var environment = Environment(row, input);
        var root = new RotationMutationRoot(new(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, m.DeploymentId, m.SourceIdentity, m.ClockEpoch, m.Source,
            m.ProjectId, m.Environment, m.Folder, m.RotationId, m.Profile, m.Kind, m.Generation),
            Guid.NewGuid().ToString("N"), InfisicalRotationAction.RotateSecrets, InfisicalRotationPrecondition.None);
        var source = fixture.Source.Client();
        using var packet = new RotationMaterialPacket(m.Profile, m.Kind, m.Generation, m.Fields);
        using var capability = SecretMaterial.FromText(m.SetupCapability);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        InfisicalRotationReceipt? live = null;
        SecretErrorCategory? status = SecretErrorCategory.Unknown;
        RotationMutationSettlement? accepted = null;
        RotationMutationBinding? opened = null;
        async ValueTask Release()
        {
            var recovery = await source.RecoverAsync(root, deadline.Token);
            await source.ReleaseAsync(RotationMutationRelease.Admit(root, input, recovery,
                live is null ? null : RotationMutationReceipt.Capture(root, live, status), accepted, opened), deadline.Token);
        }
        try
        {
            var binding = opened = await source.OpenAsync(root, packet, capability, deadline.Token);
            var arm = await source.ArmAsync(binding, deadline.Token);
            using var transport = new RotationMutationEffects.BoundaryTransport(cancel: boundary == "canceled", lose: boundary == "lost", fixture.Transport);
            using var http = new HttpClient(transport);

            var clientTokens = environment.Tokens(NativeIdentityRole.Runtime);
            await using var clientConnection = new InfisicalConnection(environment.Origin, clientTokens, new() { Transport = InfisicalTransportOptions.HostControlled(http) });
            var authority = clientConnection.Authority;
            var client = new InfisicalRotationClient(clientConnection, new(authority, clientTokens, m.ProjectId));
            var target = new SecretReference(authority, new InfisicalRotationAddress(m.ProjectId, m.Environment, path: m.Folder, m.Profile, m.RotationId));
            var receipt = live = new InfisicalRotationReceipt(target, root.Action);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            bool beforeSend = boundary == "before-send";
            if (beforeSend) cancellation.Cancel();
            Task? cancel = boundary == "canceled" ? transport.Reached.Task.ContinueWith(_ => cancellation.Cancel(),
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default) : null;
            bool canceled = false;
            try { status = (await client.RotateSecretsAsync(target, receipt, cancellationToken: cancellation.Token)).Error?.Category; }
            catch (OperationCanceledException) when (beforeSend ||
                boundary == "canceled" && transport.Reached.Task.IsCompletedSuccessfully)
            { canceled = true; }
            if (cancel is not null) await cancel.WaitAsync(deadline.Token);
            await Assert.That(canceled).IsEqualTo(beforeSend || boundary == "canceled");
            var original = RotationMutationReceipt.Capture(root, receipt, status);
            var settlement = await source.SettleAsync(arm, original, deadline.Token);
            int expectedRequests = beforeSend ? 0 : 1;
            await Assert.That(settlement.Outcome).IsEqualTo(beforeSend ?
                RotationMutationOutcome.NonApplied : RotationMutationOutcome.Applied);
            await Assert.That(settlement.OriginalRequests).IsEqualTo(expectedRequests);
            await Assert.That(settlement.OriginalBackendDeliveries).IsEqualTo(expectedRequests);
            await Assert.That(settlement.OriginalTerminal && settlement.ExcludesLateWork).IsTrue();
            await Assert.That(receipt.Dispatch).IsEqualTo(boundary switch
            {
                "before-send" => InfisicalRotationDispatch.NotDispatched,
                "observed" => InfisicalRotationDispatch.ResponseObserved,
                _ => InfisicalRotationDispatch.ResponseUnknown
            });
            if (!beforeSend)
            {
                var replay = await client.RotateSecretsAsync(target, receipt, cancellationToken: deadline.Token);
                await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            }
            await Assert.That(fixture.RequestJournal.Count).IsEqualTo(expectedRequests);
            await Assert.That(RotationMutationReceipt.Capture(root, receipt, status)).IsEqualTo(original);
            accepted = settlement;
            await Release();
            await Assert.That(RotationMutationReceipt.Capture(root, receipt, status)).IsEqualTo(original);
        }
        finally
        {
            if (fixture.Source.Recoveries == 0) await Release();
        }
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("lost-response-no-replay")]
    [Arguments("cancellation-boundary")]
    public async Task DeferredOriginalBackendWorkSettlesWithoutRedispatch(string boundary)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.GcpServiceAccountKey, "deferred-original");
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "profile.GcpServiceAccountKey", boundary));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Source.Settlement!.OriginalRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Settlement.OriginalBackendDeliveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Settlement.PendingDeliveries).IsEqualTo(0);
        await Assert.That(fixture.BackendJournal.Single().Attempt).IsEqualTo(fixture.Source.OriginalRoot!.AttemptId);
        await Assert.That(fixture.TerminalJournal.Single()).IsEqualTo(fixture.Source.OriginalRoot.AttemptId);
    }

    [Test]
    [Arguments("open", "root")]
    [Arguments("arm", "nonce")]
    [Arguments("settle", "source")]
    [Arguments("settle", "epoch")]
    [Arguments("settle", "version")]
    [Arguments("settle", "kind")]
    [Arguments("settle", "identity")]
    [Arguments("settle", "attempt")]
    [Arguments("authenticate", "sequence")]
    [Arguments("authenticate", "event")]
    public async Task HostRejectsStaleOrCrossAttemptEvidence(string stage, string fault)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.LdapPassword);
        fixture.Source.Change = (route, node) =>
        {
            if (route != stage) return;
            var stamp = node["stamp"]!.AsObject();
            var root = stamp["root"]!.AsObject();
            var material = root["material"]!.AsObject();
            switch (fault)
            {
                case "root": material["id"] = "unrelated-root"; break;
                case "nonce": material["nonce"] = "unrelated-nonce"; break;
                case "source": material["sourceIdentity"] = "wrong-source"; break;
                case "epoch": material["clockEpoch"] = "stale-epoch"; break;
                case "version": material["providerVersion"] = "wrong-version"; break;
                case "kind": material["kind"] = (int)RotationMaterialKind.Token; break;
                case "identity": material["caseIdentity"] = "unrelated-case"; break;
                case "attempt": root["attemptId"] = "unrelated-attempt"; break;
                case "sequence": stamp["sequence"] = 0; break;
                case "event": stamp["eventId"] = "mutation-event-1"; break;
            }
        };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "profile.LdapPassword", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("open", "ownedSetup")]
    [Arguments("open", "independentJournals")]
    [Arguments("arm", "captureArmed")]
    [Arguments("settle", "originalTerminal")]
    [Arguments("settle", "completeDeliveryInventory")]
    [Arguments("settle", "excludesLateWork")]
    [Arguments("settle", "configurationMatchesOutcome")]
    [Arguments("settle", "completeCredentialHistory")]
    [Arguments("authenticate", "coherentGeneration")]
    [Arguments("release", "capturedSetsRetired")]
    [Arguments("recover", "completeInventory")]
    public async Task RequiredEvidenceCannotBeOmittedFromConcreteChannel(string stage, string field)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.SnowflakeUserKeyPair);
        fixture.Source.Change = (route, node) => { if (route == stage) node.Remove(field); };
        var result = await Run(fixture, Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "selected-contract"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(stage is "recover" or "release" ? "cleanup-incomplete" : "observer-unavailable");
        if (stage == "recover")
        {
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Residual).IsGreaterThan(0);
        }
        else await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }
}
