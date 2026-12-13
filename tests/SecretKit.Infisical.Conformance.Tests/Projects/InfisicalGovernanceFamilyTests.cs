using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalGovernanceFamilyTests
{
    private const string Org = "00000000-0000-0000-0000-000000000001";
    private const string Identity = "00000000-0000-0000-0000-000000000004";
    private const string Date = "2026-10-12T00:00:00.000Z";

    [Test]
    public async Task InventoryBindingsAreExactAndMissingInputsAreExecutionFailures()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        NativeCaseDefinition[] expected = inventory.RootElement.GetProperty("operations").EnumerateArray()
            .Where(o => InfisicalGovernanceFamilies.Owns(o.GetProperty("id").GetString()!))
            .SelectMany(o => o.GetProperty("variants").EnumerateArray().SelectMany(v =>
                o.GetProperty("requiredCases").EnumerateArray().Select(c => new NativeCaseDefinition(
                    new()
                    {
                        Provider = "Infisical",
                        Operation = o.GetProperty("id").GetString()!,
                        Variant = v.GetString()!,
                        Scope = "local",
                        Case = c.GetString()!
                    },
                    o.GetProperty("member").GetString()!)))).ToArray();
        await Assert.That(expected.All(InfisicalGovernanceFamilies.Valid)).IsTrue();
        await Assert.That(expected.Select(d => d.Key.Operation).Distinct().Count()).IsEqualTo(21);
        await Assert.That(expected.Length).IsGreaterThan(2000);
        using NativeEnvironment environment = Environment(new("http://127.0.0.1:1/"), scopes: false);
        var registry = new NativeCaseRegistry();
        InfisicalGovernanceFamilies.Register(registry, environment, expected);
        IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, expected, CancellationToken.None);
        foreach (var reason in results.GroupBy(r => r.ReasonCode))
            Console.WriteLine($"C08 missing fixture execution: {reason.Key} cases={reason.Count()}");
        await Assert.That(results.All(r => !r.Passed && r.ReasonCode is "missing-input" or "observer-unavailable")).IsTrue();
        int executable = expected.Count(d => InfisicalGovernanceFamilies.UnavailableReason(d) is null);
        await Assert.That(executable).IsGreaterThan(0);
        await Assert.That(results.Count(r => r.ReasonCode == "observer-unavailable")).IsEqualTo(expected.Length - executable);
        Console.WriteLine($"C08 governance coverage: operations=21 variants={expected.Select(d => (d.Key.Operation, d.Key.Variant)).Distinct().Count()} cases={expected.Length} executable={executable} unavailable={expected.Length - executable}");
        foreach (var group in expected.Where(d => InfisicalGovernanceFamilies.UnavailableReason(d) is not null)
            .GroupBy(d => InfisicalGovernanceFamilies.UnavailableReason(d)))
            Console.WriteLine($"C08 unavailable: {group.Key} cases={group.Count()}");
    }

    [Test]
    [Arguments("member")]
    [Arguments("variant")]
    [Arguments("case")]
    [Arguments("scope")]
    public async Task CorruptBindingsCannotReachProvider(string field)
    {
        NativeCaseDefinition d = Definition(suffix: "GatewayAdministrationOperations.Create", variant: "auth.Token");
        d = field switch
        {
            "member" => d with { Member = d.Member + ".wrong" },
            "variant" => d with { Key = d.Key with { Variant = "wrong" } },
            "case" => d with { Key = d.Key with { Case = "wrong" } },
            _ => d with { Key = d.Key with { Scope = "wrong" } }
        };
        using NativeEnvironment environment = Environment(new("http://127.0.0.1:1/"));
        NativeCaseResult result = await RunAsync(environment, d, new());
        await Assert.That(result.ReasonCode).IsEqualTo(field == "scope" ? "missing-input" : "contract-mismatch");
    }

    [Test]
    [Arguments("selected-contract", "good", "observed")]
    [Arguments("independent-effect", "good", "observed")]
    [Arguments("denied-authority", "good", "observed")]
    [Arguments("cancellation-boundary", "good", "observed")]
    [Arguments("independent-effect", "heartbeat-drift", "effect-mismatch")]
    [Arguments("independent-effect", "cleanup", "cleanup-incomplete")]
    public async Task GatewayCreationMeasuresActualAgentAndCleanup(string caseName, string mode, string reason)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(suffix: "GatewayAdministrationOperations.Create",
            variant: "auth.Token", caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(backend.AdministrativeMutations).IsEqualTo(
            caseName is "denied-authority" or "cancellation-boundary" ? 0 : 1);
        if (mode != "cleanup") await Assert.That(backend.GatewayCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("Create", "independent-effect", "good", "observed", false, 1, 0)]
    [Arguments("Create", "cancellation-boundary", "good", "observed", false, 0, 0)]
    [Arguments("Create", "denied-authority", "good", "observed", false, 0, 0)]
    [Arguments("Create", "lost-response-no-replay", "good", "observer-unavailable", true, 0, 1)]
    [Arguments("Create", "independent-effect", "gateway-replacement", "effect-mismatch", true, 0, 1)]
    [Arguments("Create", "independent-effect", "gateway-removal-race", "cleanup-incomplete", true, 1, 1)]
    [Arguments("Create", "independent-effect", "gateway-renamed-after-removal", "cleanup-incomplete", true, 1, 1)]
    [Arguments("Update", "independent-effect", "good", "observed", false, 1, 0)]
    [Arguments("Update", "independent-effect", "gateway-other-candidate", "cleanup-incomplete", true, 0, 2)]
    public async Task GatewayCleanupRequiresAcknowledgedIdentity(
        string operation, string caseName, string mode, string reason, bool incomplete, int calls, int remaining)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(suffix: "GatewayAdministrationOperations." + operation,
            variant: operation == "Update" ? "name.value" : "auth.Token", caseName), backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(incomplete);
        await Assert.That(backend.GatewayRemovals.Count).IsEqualTo(calls);
        await Assert.That(backend.GatewayCount).IsEqualTo(remaining);
        foreach (var removal in backend.GatewayRemovals)
        {
            await Assert.That(removal.Id).IsEqualTo(backend.CreatedGatewayId);
            await Assert.That(removal.Name).IsEqualTo(operation == "Update" ? backend.UpdatedGatewayName : backend.CreatedGatewayName);
        }
        bool cleanupCredit = environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed;
        await Assert.That(cleanupCredit).IsEqualTo(!incomplete && calls == 1);
        if (calls == 1 && mode is "good" or "gateway-renamed-after-removal")
            await Assert.That(backend.GatewayReadAfterRemoval).IsTrue();
    }

    [Test]
    public async Task LostGatewayCreationDoesNotAuthenticateAnUnboundGateway()
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(suffix: "GatewayAdministrationOperations.Create",
            variant: "auth.Token", caseName: "lost-response-no-replay"), backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.AdministrativeMutations).IsEqualTo(1);
        await Assert.That(backend.AcceptedAgents).IsEqualTo(0);
        await Assert.That(backend.GatewayCount).IsEqualTo(1);
        await Assert.That(backend.GatewayRemovals).IsEmpty();
    }

    [Test]
    [Arguments("auth.Aws")]
    [Arguments("Aws.allowedAccountIds.empty")]
    [Arguments("Aws.allowedPrincipalArns.value")]
    [Arguments("auth.Gcp.Gce")]
    [Arguments("auth.Gcp.Iam")]
    [Arguments("Gcp.allowedZones.value")]
    [Arguments("auth.Kubernetes.Api")]
    [Arguments("gatewayId.null")]
    [Arguments("gatewayPoolId.value")]
    [Arguments("verifyTlsCertificate.false")]
    [Arguments("Kubernetes.tokenReviewerJwt.value")]
    public async Task GatewayBranchesUseTheirActualTypedInputs(string variant)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "GatewayAdministrationOperations.Create", variant), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.AcceptedAgents).IsEqualTo(1);
        await Assert.That(backend.GatewayCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("denied-authority")]
    [Arguments("cancellation-boundary")]
    public async Task EnrollmentUsesReturnedTokenAndNativeHeartbeat(string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(suffix: "GatewayAdministrationOperations.GenerateEnrollmentToken",
            variant: "input.organizationId-gatewayId", caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.AcceptedAgents).IsEqualTo(caseName is "denied-authority" or "cancellation-boundary" ? 0 : 1);
        await Assert.That(backend.GatewayCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("denied-authority")]
    [Arguments("cancellation-boundary")]
    [Arguments("lost-response-no-replay")]
    public async Task SuppliedGatewayUpdateIsObservedWithoutAssumingNestedPatchPersistence(string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "GatewayAdministrationOperations.Update", variant: "name.value", caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.GatewayCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("CreateShare", "password.value", "selected-contract")]
    [Arguments("CreateShare", "maximumViews.value", "independent-effect")]
    [Arguments("CreateShare", "authorizedEmails.values", "selected-contract")]
    [Arguments("CreateShare", "audience.Anyone", "selected-contract")]
    [Arguments("CreateShare", "password.omitted", "denied-authority")]
    [Arguments("CreateShare", "password.value", "cancellation-boundary")]
    [Arguments("GetShare", "selector.exact", "selected-contract")]
    [Arguments("DeleteShare", "input.organizationId-shareId", "independent-effect")]
    [Arguments("ListShares", "collection.bounded", "selected-contract")]
    [Arguments("AccessShare", "password.value", "selected-contract")]
    [Arguments("AccessShare", "password.omitted", "lost-response-no-replay")]
    public async Task SharingMeasuresRecipientMaterialViewsExpiryAndDenial(string operation, string variant, string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "SharingOperations." + operation, variant, caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("SharingOperations.GetShare", "selector.exact")]
    [Arguments("SharingOperations.CreateShare", "password.value")]
    public async Task ObservedShareOperationDoesNotAttestAdministrativeRights(string operation, string variant)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        var definition = Definition(suffix: operation, variant);
        var result = await RunAsync(environment, definition, backend.Observers);
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(backend.ShareCount).IsEqualTo(0);
        var rows = environment.PrerequisiteResults(
            [new(Provider: "Infisical", definition.Key.Scope, Prerequisite: "scoped-administrative-rights"),
             new(Provider: "Infisical", definition.Key.Scope, Prerequisite: "approved-sandbox-cleanup")]);
        await Assert.That(rows.Where(row => row.Confirmed).Select(row => row.Prerequisite))
            .IsEquivalentTo(["approved-sandbox-cleanup"]);
    }

    [Test]
    [Arguments("SharingOperations.CreateShare", "password.value", "good", 1)]
    [Arguments("ManagementClient.ExecuteAsync", "factory.i.management.SharingOperations.CreateShare", "good", 1)]
    [Arguments("SharingOperations.CreateShare", "password.value", "share-create-absent", 0)]
    [Arguments("SharingOperations.CreateShare", "password.value", "share-create-late", 0)]
    public async Task LostShareCreateCannotSettleCleanupWithoutItsOriginalId(
        string operation, string variant, string mode, int remaining)
    {
        await using var backend = new Backend(mode, creationSettlementAvailable: false);
        using NativeEnvironment environment = Environment(backend.Origin);

        NativeCaseResult result = await RunAsync(environment, Definition(suffix: operation, variant, caseName: "lost-response-no-replay"),
            backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(backend.RecipientDeliveries).IsEqualTo(0);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.ShareCount).IsEqualTo(remaining);
        if (mode == "share-create-late")
        {
            backend.CommitPendingShare();
            await Assert.That(backend.ShareCount).IsEqualTo(1);
        }
        await Assert.That(backend.ShareCreateRequests).IsEqualTo(1);
        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(0);
    }

    [Test]
    [Arguments("CreateShare", "good", "lost-response-no-replay", "observed", 1, 1)]
    [Arguments("CreateShare", "good", "selected-contract", "observed", 1, 1)]
    [Arguments("CreateShare", "good", "cancellation-boundary", "observed", 0, 0)]
    [Arguments("CreateShare", "good", "denied-authority", "observed", 1, 0)]
    [Arguments("CreateShare", "share-create-absent", "lost-response-no-replay", "effect-mismatch", 1, 0)]
    [Arguments("CreateShare", "share-create-undecodable", "selected-contract", "contract-mismatch", 1, 1)]
    [Arguments("DeleteShare", "share-create-drop-reply", "selected-contract", "missing-prerequisite", 1, 1)]
    [Arguments("AccessShare", "share-create-undecodable", "selected-contract", "missing-prerequisite", 1, 1)]
    public async Task OriginalCreationFenceSettlesLostOrRejectedCreate(string operation, string mode, string boundary,
        string reason, int creates, int deletes)
    {
        await using var backend = new Backend(mode);
        using var environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations." + operation,
            variant: operation == "DeleteShare" ? "input.organizationId-shareId" : "password.omitted", caseName: boundary), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ShareCreateRequests).IsEqualTo(creates);
        await Assert.That(backend.SetupShareDeletes).IsEqualTo(deletes);
        await Assert.That(backend.SelectedShareRequests).IsEqualTo(0);
        await Assert.That(backend.RecipientDeliveries).IsEqualTo(reason == "observed" && deletes == 1 ? 1 : 0);
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("DeleteShare", "share-create-late", "selected-contract", "observer-unavailable")]
    [Arguments("DeleteShare", "share-create-late-undecodable", "selected-contract", "missing-prerequisite")]
    [Arguments("CreateShare", "share-create-late", "lost-response-no-replay", "observer-unavailable")]
    [Arguments("AccessShare", "share-create-substituted-id", "selected-contract", "effect-mismatch")]
    [Arguments("CreateShare", "share-create-substituted-id", "selected-contract", "effect-mismatch")]
    [Arguments("CreateShare", "share-create-extra-commit", "lost-response-no-replay", "observer-unavailable")]
    [Arguments("CreateShare", "share-create-foreign-intent", "lost-response-no-replay", "observer-unavailable")]
    [Arguments("CreateShare", "share-create-borrowed-id", "lost-response-no-replay", "observer-unavailable")]
    public async Task UnprovenOriginalCreationNeverSelectsAnotherShare(string operation, string mode, string boundary, string reason)
    {
        await using var backend = new Backend(mode);
        using var environment = Environment(backend.Origin);
        bool borrowed = mode == "share-create-borrowed-id";
        if (borrowed)
        {
            using var material = SecretMaterial.FromText("borrowed-fixture-material");
            var before = await backend.ReadAsync(() => SharingOperations.CreateShare(organizationId: Org, name: "borrowed-fixture", material, 5,
                ShareAudience.Organization), Org, environment.Tokens(NativeIdentityRole.Setup), CancellationToken.None);
            using var existing = before.Value;
        }
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations." + operation,
            variant: operation == "DeleteShare" ? "input.organizationId-shareId" : "password.omitted", caseName: boundary), backend.Observers);
        await Assert.That(backend.ShareCreateRequests).IsEqualTo(borrowed ? 2 : 1);
        await Assert.That(backend.ShareLookups).IsEqualTo(0);
        await Assert.That(backend.ViewMeasurements).IsEqualTo(0);
        await Assert.That(backend.SelectedShareRequests).IsEqualTo(0);
        await Assert.That(backend.RecipientDeliveries).IsEqualTo(0);
        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.EffectObserved).IsFalse();
        if (mode is "share-create-late" or "share-create-late-undecodable")
        {
            await Assert.That(backend.ShareCount).IsEqualTo(0);
            backend.CommitPendingShare();
        }
        await Assert.That(backend.ShareCount).IsEqualTo(borrowed ? 2 : 1);
    }

    [Test]
    [Arguments("DeleteShare", "lost-response-no-replay", "share-original-pending", "observer-unavailable")]
    [Arguments("AccessShare", "lost-response-no-replay", "share-original-pending", "observer-unavailable")]
    [Arguments("AccessShare", "selected-contract", "share-original-pending-bad-reply", "contract-mismatch")]
    public async Task PendingShareOriginalBlocksRecipientAndCleanup(string operation, string boundary, string mode, string reason)
    {
        await using var backend = new Backend(mode);
        using var environment = Environment(backend.Origin);
        bool delete = operation == "DeleteShare";
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations." + operation,
            variant: delete ? "input.organizationId-shareId" : "password.omitted", caseName: boundary), backend.Observers);
        await Assert.That(backend.SetupShareDeletes).IsEqualTo(0);
        await Assert.That(backend.RecipientDeliveries).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(backend.ShareCount).IsEqualTo(1);
        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(delete ? 1 : 0);
        await Assert.That(backend.SelectedShareRequests).IsEqualTo(1);
        backend.CommitPendingShare();
        await Assert.That(backend.ShareCount).IsEqualTo(delete ? 0 : 1);
    }

    [Test]
    [Arguments("DeleteShare", "lost-response-no-replay")]
    [Arguments("DeleteShare", "denied-authority")]
    [Arguments("DeleteShare", "cancellation-boundary")]
    [Arguments("AccessShare", "lost-response-no-replay")]
    [Arguments("AccessShare", "denied-authority")]
    [Arguments("AccessShare", "cancellation-boundary")]
    public async Task SettledShareOriginalAllowsOnlyTheRemainingWork(string operation, string boundary)
    {
        await using var backend = new Backend("good");
        using var environment = Environment(backend.Origin);
        bool delete = operation == "DeleteShare", removed = delete && boundary == "lost-response-no-replay";
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations." + operation,
            variant: delete ? "input.organizationId-shareId" : "password.omitted", caseName: boundary), backend.Observers);
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.SelectedShareRequests).IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
        await Assert.That(backend.RecipientDeliveries).IsEqualTo(removed ? 0 : 1);
        await Assert.That(backend.SetupShareDeletes).IsEqualTo(removed ? 0 : 1);
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("DeleteShare", "input.organizationId-shareId")]
    [Arguments("AccessShare", "password.omitted")]
    public async Task RecipientLookupAloneCannotArmSelectedShareMutation(string operation, string variant)
    {
        await using var backend = new Backend("good");
        using var environment = Environment(backend.Origin);
        var lookupOnly = new InfisicalShareObserver(new(new InfisicalLifecycleObservers.Settings(
            new("https://observer.invalid/"), Token: "fixture-service", Identity: "fixture-observer", 1)), environment.CreateManagementClient());
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations." + operation, variant),
            new GovernanceObservers { Share = lookupOnly });
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.ShareCreateRequests).IsEqualTo(0);
        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(0);
    }

    [Test]
    [Arguments("share-delete-response-name-omitted")]
    [Arguments("share-delete-response-name-null")]
    public async Task CorroboratedShareDeletionAllowsAbsentResponseName(string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "SharingOperations.GetShare", variant: "selector.exact"), backend.Observers);

        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(1);
        await Assert.That(backend.ShareCount).IsEqualTo(0);
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    [Test]
    [Arguments("CreateShare", "password.value", "share-renamed", 0, 1)]
    [Arguments("GetShare", "selector.exact", "share-renamed", 0, 1)]
    [Arguments("GetShare", "selector.exact", "share-delete-renamed", 1, 1)]
    [Arguments("GetShare", "selector.exact", "share-delete-response-renamed", 1, 0)]
    public async Task RenamedAcknowledgedShareCannotBeCertifiedAsCleaned(string operation, string variant, string mode,
        int deletes, int remaining)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);

        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "SharingOperations." + operation, variant), backend.Observers);

        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(deletes);
        await Assert.That(backend.ShareCount).IsEqualTo(remaining);
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    [Arguments("SetOrganizationAuditSettings", "isEnabled.false", "selected-contract")]
    [Arguments("SetProjectAuditSettings", "eventClass.Authorization", "selected-contract")]
    [Arguments("SetProjectAuditSettings", "eventClass.Authentication", "denied-authority")]
    [Arguments("SetProjectAuditSettings", "eventClass.Authentication", "cancellation-boundary")]
    [Arguments("SetProjectAuditSettings", "eventClass.Authentication", "lost-response-no-replay")]
    [Arguments("GetOrganizationAuditSettings", "eventClass.Authentication", "selected-contract")]
    [Arguments("ReadAudit", "eventClass.array.values", "selected-contract")]
    [Arguments("ReadAudit", "eventType.array.catalog-values", "selected-contract")]
    [Arguments("ReadAudit", "actor.value", "selected-contract")]
    public async Task AuditNeedsASeparatelyProducedEvent(string operation, string variant, string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "GovernanceOperations." + operation, variant, caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ProducedEvents).IsEqualTo(1);
        await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "good", "observed", 1, 0)]
    [Arguments(true, "good", "observed", 1, 0)]
    [Arguments(true, "audit-lost-provision", "observer-unavailable", 0, 1)]
    [Arguments(false, "audit-wrong-ack", "missing-prerequisite", 0, 1)]
    [Arguments(true, "audit-substituted-scope", "cleanup-incomplete", 1, 1)]
    [Arguments(true, "audit-wrong-cleanup-receipt", "cleanup-incomplete", 1, 0)]
    public async Task AuditCleanupRequiresAcknowledgedScope(
        bool project, string mode, string reason, int calls, int remaining)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: project ? "GovernanceOperations.GetProjectAuditSettings" :
            "GovernanceOperations.GetOrganizationAuditSettings", variant: "eventClass.Authentication", caseName: "selected-contract"),
            backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(reason != "observed");
        await Assert.That(backend.AuditRemovalCalls).IsEqualTo(calls);
        await Assert.That(backend.AuditScopeCount).IsEqualTo(remaining);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(reason == "observed");
    }

    [Test]
    [Arguments("SetOrganizationAuditSettings", "eventClass.Management")]
    [Arguments("SetOrganizationAuditSettings", "eventClass.DataAccess")]
    [Arguments("SetProjectAuditSettings", "eventClass.Management")]
    [Arguments("SetProjectAuditSettings", "eventClass.DataAccess")]
    public async Task PermanentAuditClassWritesRejectBeforeOwnedSetupOrProducer(string operation, string variant)
    {
        foreach (string caseName in new[] { "selected-contract", "independent-effect", "denied-authority",
            "cancellation-boundary", "lost-response-no-replay" })
        {
            await using var backend = new Backend("good");
            using NativeEnvironment environment = Environment(backend.Origin);
            var result = await RunAsync(environment, Definition(suffix: "GovernanceOperations." + operation, variant, caseName),
                backend.Observers);

            await Assert.That(result.ReasonCode).IsEqualTo("observed");
            await Assert.That(backend.AuditProvisions).IsEqualTo(0);
            await Assert.That(backend.ProducedEvents).IsEqualTo(0);
            await Assert.That(backend.AdministrativeMutations).IsEqualTo(0);
            await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("Create", "credential.static-secret", "selected-contract")]
    [Arguments("Create", "credential.role.CredentialSubstitution", "independent-effect")]
    [Arguments("Create", "credential.surface.Path", "selected-contract")]
    [Arguments("Create", "credential.surface.Query", "selected-contract")]
    [Arguments("Create", "credential.surface.Body", "selected-contract")]
    [Arguments("Create", "credential.dynamic-secret", "selected-contract")]
    [Arguments("Create", "ProxiedServiceCreation.isEnabled.false", "selected-contract")]
    [Arguments("Create", "credential.static-secret", "denied-authority")]
    [Arguments("Create", "credential.static-secret", "cancellation-boundary")]
    [Arguments("Delete", "input.organizationId-projectId-serviceId", "selected-contract")]
    [Arguments("Get", "selector.exact", "selected-contract")]
    [Arguments("GetByName", "secretPath.value", "selected-contract")]
    [Arguments("List", "secretPath.omitted", "selected-contract")]
    public async Task ProxyRequiresActualTunneledBackendDelivery(string operation, string variant, string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "ProxiedServiceAdministrationOperations." + operation, variant, caseName), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ProjectCount).IsEqualTo(0);
        await Assert.That(backend.ProxyCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("Create", "independent-effect", "good", "observed", 0, false)]
    [Arguments("Create", "denied-authority", "good", "observed", 0, false)]
    [Arguments("Create", "cancellation-boundary", "good", "observed", 0, false)]
    [Arguments("Create", "lost-response-no-replay", "good", "observer-unavailable", 1, true)]
    [Arguments("Create", "independent-effect", "proxy-create-invalid-ack", "contract-mismatch", 1, true)]
    [Arguments("Create", "independent-effect", "proxy-create-unresolved-empty", "contract-mismatch", 0, true)]
    [Arguments("Get", "selected-contract", "proxy-create-invalid-ack", "missing-prerequisite", 1, true)]
    [Arguments("Delete", "selected-contract", "proxy-create-invalid-ack", "missing-prerequisite", 1, true)]
    [Arguments("Get", "selected-contract", "proxy-cleanup-substitution", "effect-mismatch", 2, true)]
    [Arguments("Create", "independent-effect", "proxy-prepare-fails", "observer-unavailable", 0, false)]
    [Arguments("Create", "independent-effect", "proxy-remove-fails", "cleanup-incomplete", 0, true)]
    [Arguments("Create", "independent-effect", "proxy-prepare-and-remove-fail", "observer-unavailable", 0, true)]
    public async Task OriginalProxyRequiresAcknowledgedFixtureOwnership(
        string operation, string boundary, string mode, string reason, int remaining, bool retain)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        string variant = operation switch
        {
            "Create" => "credential.static-secret",
            "Delete" => "input.organizationId-projectId-serviceId",
            _ => "selector.exact"
        };
        var result = await RunAsync(environment, Definition(suffix: "ProxiedServiceAdministrationOperations." + operation,
            variant, caseName: boundary), backend.Observers);
        bool prepareFailed = mode is "proxy-prepare-fails" or "proxy-prepare-and-remove-fail";
        bool removeFailed = mode is "proxy-remove-fails" or "proxy-prepare-and-remove-fail";
        bool delivered = operation == "Create" && boundary == "independent-effect" &&
            mode is "good" or "proxy-remove-fails";
        await Assert.That(backend.ProxySendCalls).IsEqualTo(delivered ? 2 : 0);
        await Assert.That(backend.ProxyDeleteDispatches).IsEqualTo(delivered ? 1 : 0);
        int creates = prepareFailed || boundary == "cancellation-boundary" ? 0 : 1;
        await Assert.That(backend.ProxyCreateDispatches).IsEqualTo(creates);
        if (operation != "Create" && mode == "proxy-create-invalid-ack")
            await Assert.That(backend.ProxyExactReads).IsEqualTo(0);
        await Assert.That(backend.ProxyCount).IsEqualTo(remaining);
        await Assert.That(backend.ProxyFixtureCount).IsEqualTo(retain ? 1 : 0);
        await Assert.That(backend.ProjectCount).IsEqualTo(retain ? 1 : 0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed" || delivered);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retain);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(!retain);
        if (prepareFailed || removeFailed)
        {
            var prepared = backend.ProxyPreparations.Single();
            var removal = backend.ProxyFixtureRemovals.Single();
            await Assert.That((removal.Project, removal.Name)).IsEqualTo(prepared);
            await Assert.That(removal.FixturePresent).IsTrue();
            await Assert.That(removal.Services).IsEqualTo(0);
            if (removeFailed)
                await Assert.That(backend.ProxyProjectDeletes.Count).IsEqualTo(0);
            else
                await Assert.That(backend.ProxyProjectDeletes.Single()).IsEqualTo((prepared.Project, 0));
        }
    }

    [Test]
    [Arguments("SetOrganizationAuditSettings", "selected-contract", "good")]
    [Arguments("SetOrganizationAuditSettings", "independent-effect", "good")]
    [Arguments("SetOrganizationAuditSettings", "denied-authority", "good")]
    [Arguments("SetOrganizationAuditSettings", "cancellation-boundary", "good")]
    [Arguments("SetOrganizationAuditSettings", "lost-response-no-replay", "good")]
    [Arguments("SetOrganizationAuditSettings", "independent-effect", "audit-event")]
    [Arguments("SetProjectAuditSettings", "selected-contract", "good")]
    [Arguments("SetProjectAuditSettings", "independent-effect", "good")]
    [Arguments("SetProjectAuditSettings", "denied-authority", "good")]
    [Arguments("SetProjectAuditSettings", "cancellation-boundary", "good")]
    [Arguments("SetProjectAuditSettings", "lost-response-no-replay", "good")]
    [Arguments("SetProjectAuditSettings", "independent-effect", "audit-event")]
    public async Task GenericAuditSetterRequiresIndependentEvent(string operation, string caseName, string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        var definition = Definition(suffix: "ManagementClient.ExecuteAsync",
            variant: "factory.i.management.GovernanceOperations." + operation, caseName);

        NativeCaseResult result = await RunAsync(environment, definition, backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo(mode == "good" ? "observed" : "effect-mismatch");
        await Assert.That(result.Passed).IsEqualTo(mode == "good");
        await Assert.That(result.EffectObserved).IsEqualTo(mode == "good");
        await Assert.That(backend.AuditProvisions).IsEqualTo(1);
        await Assert.That(backend.ProducedEvents).IsEqualTo(1);
        await Assert.That(backend.AdministrativeMutations).IsEqualTo(caseName is "denied-authority" or "cancellation-boundary" ? 0 : 1);
        await Assert.That(backend.DeniedAuditWrites).IsEqualTo(caseName == "denied-authority" ? 1 : 0);
        await Assert.That(backend.AuditRemovalCalls).IsEqualTo(1);
        await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    [Test]
    [Arguments("factory.i.management.GatewayAdministrationOperations.Create", "selected-contract")]
    [Arguments("factory.i.management.GovernanceOperations.SetProjectAuditSettings", "denied-authority")]
    [Arguments("factory.i.management.ProxiedServiceAdministrationOperations.Create", "independent-effect")]
    public async Task GenericClientExecutesTheSelectedClosedFactory(string variant, string caseName)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(suffix: "ManagementClient.ExecuteAsync", variant, caseName),
            backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.GatewayCount + backend.ShareCount + backend.ProxyCount + backend.ProjectCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("proxy-value")]
    [Arguments("proxy-surface")]
    [Arguments("audit-event")]
    [Arguments("share-material")]
    [Arguments("share-denial")]
    public async Task MetadataCannotConcealAnIncorrectIndependentEffect(string fault)
    {
        await using var backend = new Backend(fault);
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseDefinition definition = fault.StartsWith("proxy", StringComparison.Ordinal) ?
            Definition(suffix: "ProxiedServiceAdministrationOperations.Create", variant: "credential.surface.Path", caseName: "independent-effect") :
            fault == "audit-event" ? Definition(suffix: "GovernanceOperations.SetProjectAuditSettings", variant: "eventClass.Authentication", caseName: "independent-effect") :
            Definition(suffix: "SharingOperations.CreateShare", variant: "password.value", caseName: "independent-effect");
        NativeCaseResult result = await RunAsync(environment, definition, backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(backend.ProjectCount + backend.ProxyCount + backend.ShareCount + backend.AuditScopeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("share")]
    [Arguments("proxy")]
    public async Task CleanupNeverDeletesASubstitutedResourceId(string kind)
    {
        await using var backend = new Backend(kind + "-cleanup-substitution");
        using NativeEnvironment environment = Environment(backend.Origin);
        var definition = kind == "share" ? Definition(suffix: "SharingOperations.GetShare", variant: "selector.exact") :
            Definition(suffix: "ProxiedServiceAdministrationOperations.Get", variant: "selector.exact");
        var result = await RunAsync(environment, definition, backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(kind == "share" ? backend.ShareCount : backend.ProxyCount).IsEqualTo(2);
        if (kind == "share")
            await Assert.That(backend.ShareDeleteRequests).IsEqualTo(0);
    }

    [Test]
    [Arguments("good", "observed", false, 1, 0)]
    [Arguments("share-list-organization-omitted", "effect-mismatch", true, 0, 1)]
    [Arguments("share-list-organization-null", "effect-mismatch", true, 0, 1)]
    [Arguments("share-list-incomplete", "cleanup-incomplete", true, 0, 1)]
    public async Task ShareCleanupRequiresConfirmedOrganization(string mode, string reason,
        bool cleanupIncomplete, int deletes, int remaining)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);

        var result = await RunAsync(environment, Definition(suffix: "SharingOperations.GetShare", variant: "selector.exact"),
            backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(cleanupIncomplete);
        await Assert.That(backend.ShareDeleteRequests).IsEqualTo(deletes);
        await Assert.That(backend.ShareCount).IsEqualTo(remaining);
    }

    [Test]
    [Arguments("proxy-inventory-scope")]
    [Arguments("proxy-inventory-id")]
    [Arguments("proxy-inventory-name")]
    public async Task ProxyAbsenceRequiresMatchingScopeAndOmissionByIdAndName(string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        var definition = Definition(suffix: "ProxiedServiceAdministrationOperations.Get", variant: "selector.exact");

        var result = await RunAsync(environment, definition, backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.ProxyCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("actor.value")]
    [Arguments("eventClass.array.values")]
    [Arguments("eventType.array.catalog-values")]
    [Arguments("actorType.selected")]
    [Arguments("environment.value")]
    [Arguments("eventMetadata.value")]
    [Arguments("secretKey.value")]
    [Arguments("secretPath.value")]
    [Arguments("userAgentType.selected")]
    public async Task IgnoredAuditSelectorsCannotCertifyFiltering(string variant)
    {
        await using var backend = new Backend("ignore-audit-selectors");
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "GovernanceOperations.ReadAudit", variant), backend.Observers);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("actor.value")]
    [Arguments("actorType.selected")]
    [Arguments("environment.value")]
    [Arguments("eventMetadata.value")]
    [Arguments("secretKey.value")]
    [Arguments("secretPath.value")]
    [Arguments("userAgentType.selected")]
    [Arguments("eventClass.array.values")]
    [Arguments("eventType.array.catalog-values")]
    [Arguments("selectors.omitted")]
    [Arguments("eventClass.array.empty")]
    [Arguments("eventType.array.empty")]
    public async Task AuditSelectorsUsePositiveNegativeAndTimeWindowQueries(string variant)
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "GovernanceOperations.ReadAudit", variant), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ProducedEvents).IsEqualTo(1);
        await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("audit-contradictory-duplicate", "contract-mismatch")]
    [Arguments("audit-wrong-actor-type", "contract-mismatch")]
    [Arguments("audit-wrong-agent-type", "contract-mismatch")]
    [Arguments("audit-matching-agent-type", "observed")]
    [Arguments("audit-null-agent-type", "observed")]
    [Arguments("audit-null-timestamp", "contract-mismatch")]
    [Arguments("audit-offsetless-timestamp", "contract-mismatch")]
    [Arguments("audit-numeric-offset", "observed")]
    [Arguments("audit-before-window", "contract-mismatch")]
    [Arguments("audit-after-window", "contract-mismatch")]
    [Arguments("audit-at-window-start", "observed")]
    [Arguments("audit-at-window-end", "observed")]
    [Arguments("audit-observer-empty", "effect-mismatch")]
    [Arguments("duplicate-audit", "effect-mismatch")]
    public async Task AuditReadRequiresConsistentSelectedAndObserverPages(string mode, string reason)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);

        var result = await RunAsync(environment, Definition(suffix: "GovernanceOperations.ReadAudit", variant: "actorType.selected"),
            backend.Observers);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(backend.AuditScopeCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("2026-10-12T00:00:00.000", false)]
    [Arguments(null, false)]
    [Arguments(Date, true)]
    [Arguments("2026-10-12T01:00:00.000+01:00", true)]
    [Arguments("2026-10-11T19:00:00.000-05:00", true)]
    [Arguments("2026-10-12T00:00:00.000+01:00", false)]
    public async Task AuditEvidenceTimeRequiresExplicitZoneAndComparesInstants(string? timestamp, bool expected)
    {
        var center = new DateTimeOffset(year: 2026, month: 10, day: 12, hour: 0, minute: 0, second: 0, TimeSpan.Zero);

        bool matched = GovernanceEffects.AuditTimeMatches(timestamp, from: center.AddMinutes(-1), until: center.AddMinutes(1));

        await Assert.That(matched).IsEqualTo(expected);
    }

    [Test]
    public async Task DuplicateAuditPersistenceCannotCertifySettings()
    {
        await using var backend = new Backend("duplicate-audit");
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "GovernanceOperations.SetProjectAuditSettings",
            variant: "eventClass.Authentication"), backend.Observers);
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
    }

    [Test]
    public async Task UnlimitedRecipientAccessCannotCertifyMaximumViews()
    {
        await using var backend = new Backend("unlimited-views");
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations.CreateShare",
            variant: "maximumViews.value"), backend.Observers);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("maximumViews.value", "share-at-cap", true)]
    [Arguments("maximumViews.value", "share-above-cap", false)]
    [Arguments("maximumViews.value", "share-before-creation", false)]
    [Arguments("maximumViews.omitted", "share-default-cap", true)]
    [Arguments("maximumViews.omitted", "share-default-cap-hidden", false)]
    [Arguments("maximumViews.omitted", "share-default-cap-changed", false)]
    [Arguments("password.value", "share-reported-cap", true)]
    [Arguments("password.value", "share-reported-above-cap", false)]
    [Arguments("password.value", "share-reported-orphan-exhaustion", false)]
    [Arguments("password.value", "share-reported-missing-exhaustion", false)]
    public async Task FiniteShareDeliveryRespectsCapWithInjectedObserver(string variant, string mode, bool passed)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations.CreateShare",
            variant), backend.Observers);
        await Assert.That(result.Passed).IsEqualTo(passed);
        if (!passed)
            await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("good", true)]
    [Arguments("share-delivery-stale-count", false)]
    [Arguments("share-delivery-advanced-count", false)]
    [Arguments("share-negative-baseline", false)]
    public async Task ShareDeliveryMustStartAtTheObservedAccessCount(string mode, bool passed)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(suffix: "SharingOperations.AccessShare",
            variant: "password.value"), backend.Observers);
        await Assert.That(result.Passed).IsEqualTo(passed);
        await Assert.That(result.ReasonCode).IsEqualTo(passed ? "observed" : "effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ShareCount).IsEqualTo(0);
    }

    [Test]
    public async Task InterruptedDeniedRecipientAccessDisposesTheEarlierMaterialCopy()
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        using SecretMaterial material = SecretMaterial.FromText("owned-recipient-material");
        var created = await backend.ReadAsync(() => SharingOperations.CreateShare(organizationId: Org, name: "owned", material,
            5, ShareAudience.Organization), Org, environment.Tokens(NativeIdentityRole.Setup), CancellationToken.None);
        using var share = created.Value;
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var denied = new CancelOnToken(cancellation);
        try
        {
            await Assert.That(async () =>
            {
                using var facts = await backend.DeliverAsync(organizationId: Org, shareId: share.Metadata.Id, null,
                    runtime: environment.Tokens(NativeIdentityRole.Runtime), denied, cancellation.Token);
            }).Throws<OperationCanceledException>();
            await Assert.That(denied.Entered.Task.IsCompletedSuccessfully).IsTrue();
            await Assert.That(backend.CopiedShareMaterial).IsNotNull();
            await Assert.That(() => backend.CopiedShareMaterial!.Reveal()).Throws<ObjectDisposedException>();
        }
        finally { backend.CopiedShareMaterial?.Dispose(); }
    }

    private sealed class CancelOnToken(CancellationTokenSource cancellation) : IInfisicalTokenSource
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
        {
            Entered.TrySetResult();
            cancellation.Cancel();
            token.ThrowIfCancellationRequested();
            throw new InvalidOperationException("unreachable-token-boundary");
        }
    }

    [Test]
    public async Task MissingHostObserverFailsBeforeSetup()
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment,
            Definition(suffix: "GatewayAdministrationOperations.Create", variant: "auth.Token"), new());
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(backend.GatewayCount + backend.AdministrativeMutations).IsEqualTo(0);
    }

    [Test]
    public async Task ObserverFactsRedactCoordinatesAndMaterial()
    {
        const string protectedValue = "protected-observer-coordinate";
        using var proxy = new ProxyCredentialFixture(secretKey: protectedValue, dynamicSecretName: protectedValue, dynamicSecretField: protectedValue,
            hostPattern: protectedValue, SecretMaterial.FromText(protectedValue));
        using var delivery = new ShareDeliveryFacts(protectedValue, null, deniedStatus: SecretErrorCategory.Denied,
            viewsBefore: 0, viewsAfter: 1, expiresAt: DateTimeOffset.UnixEpoch, expiredObservationTime: DateTimeOffset.UnixEpoch, SecretErrorCategory.Absent,
            SecretMaterial.FromText(protectedValue), ShareAudience.Organization, 3, allowExternalEmails: false, [protectedValue]);
        foreach (object value in new object[]
        {
            proxy, delivery, new GatewayAgentFacts(GatewayId: protectedValue, IdentityId: protectedValue, GatewayAuthenticationMethod.Token, DateTimeOffset.UnixEpoch, 1),
            new GatewayEnrollmentFacts(protectedValue, IssuedTokens: 1, EnrolledAgents: 1), new OwnedAuditScope(OrganizationId: protectedValue, ProjectId: protectedValue, OwnedName: protectedValue),
            new AuditEventFacts(protectedValue, 1, [protectedValue], [AuditEventClass.Management]),
            new AuditCleanupFacts(new(OrganizationId: protectedValue, ProjectId: protectedValue, OwnedName: protectedValue), RemainingOrganizations: 0, RemainingProjects: 0), new ShareAccessFacts(protectedValue, 1)
        })
        {
            await Assert.That(value.ToString()!.Contains(protectedValue, StringComparison.Ordinal)).IsFalse();
            await Assert.That(JsonSerializer.Serialize(value).Contains(protectedValue, StringComparison.Ordinal)).IsFalse();
        }
    }

    private static NativeCaseDefinition Definition(string suffix, string variant, string caseName = "selected-contract")
    {
        string operation = "i.management." + suffix;
        return new(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            InfisicalGovernanceFamilies.Bindings[operation].Member);
    }

    private static async Task<NativeCaseResult> RunAsync(NativeEnvironment environment, NativeCaseDefinition d,
        GovernanceObservers observers)
    {
        var registry = new NativeCaseRegistry();
        InfisicalGovernanceFamilies.Register(registry, environment, [d], observers);
        return (await NativeCaseRunner.RunAsync(registry, [d], CancellationToken.None))[0];
    }

    private static NativeEnvironment Environment(Uri origin, bool scopes = true)
    {
        var input = new
        {
            organizationId = Org,
            administrativeIdentityId = "00000000-0000-0000-0000-000000000002",
            observerIdentityId = "00000000-0000-0000-0000-000000000003",
            runtimeIdentityId = Identity,
            allowedAccountIds = "123456789012",
            allowedPrincipalArns = "arn:aws:iam::123456789012:role/witness",
            allowedProjects = "project-witness",
            allowedServiceAccounts = "witness@example.test",
            allowedZones = "zone-witness",
            allowedNames = "witness",
            allowedNamespaces = "witness",
            caCertificate = "certificate-witness",
            gatewayId = "00000000-0000-0000-0000-000000000005",
            gatewayPoolId = "00000000-0000-0000-0000-000000000006",
            kubernetesHost = "https://kubernetes.example.test",
            tokenReviewerJwt = "jwt-witness",
            recipientEmail = "recipient@example.test",
            secondRecipientEmail = "second@example.test"
        };
        var families = new Dictionary<string, object>();
        foreach (string family in new[] { "GatewayAdministration", "Governance", "ProxiedServiceAdministration", "ManagementClient" })
            families["C08-IM-" + family] = new { scopes = scopes ? new Dictionary<string, object> { ["local"] = input } : [] };
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup-token",
            runtime = "runtime-token",
            denied = "denied-token",
            administrative = "administrative-token",
            observer = "observer-token",
            families
        }));
    }

    private sealed class Backend : IAsyncDisposable, IGatewayAgentObserver, IShareOriginalObserver,
        IAuditEventObserver, IProxyBackendObserver
    {
        private readonly string mode;
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource stop = new();
        private readonly Task accepting;
        private readonly ConcurrentBag<Task> connections = [];
        private readonly object gate = new();
        private readonly Dictionary<string, JsonObject> gateways = [], shares = [], projects = [], services = [];
        private JsonObject? deletedService;
        private readonly Dictionary<string, string> shareValues = [], enrollmentTokens = [], proxyValues = [];
        private readonly Dictionary<string, int> issued = [], enrolled = [], views = [];
        private Action? pendingShareCommit;
        private readonly bool creationSettlementAvailable;
        private ShareCreationArm? creationArm;
        private bool creationFenced;
        private int creationIngress, creationTerminal;
        private readonly List<string> creationCommits = [];
        private ShareOriginal? armedShare;
        private bool shareFenced;
        private int terminalShares, appliedShares;
        internal int SelectedShareRequests { get; private set; }
        internal int SetupShareDeletes { get; private set; }
        internal int RecipientDeliveries { get; private set; }
        private readonly HashSet<string> expiredShares = [];
        private readonly Dictionary<string, List<AuditClassSetting>> auditSettings = [];
        private readonly Dictionary<string, OwnedAuditScope> auditScopes = [];
        private readonly Dictionary<string, JsonObject> auditEvents = [];
        private readonly Dictionary<string, TriggeredAuditEvent> auditSelectors = [];
        private const string ForeignId = "00000000-0000-0000-0000-000000000099";
        internal SecretMaterial? CopiedShareMaterial { get; private set; }
        public Uri Origin { get; }
        public GovernanceObservers Observers => new() { Gateway = this, Share = this, Audit = this, Proxy = this };
        public int AdministrativeMutations { get; private set; }
        public int DeniedAuditWrites { get; private set; }
        public int AcceptedAgents { get; private set; }
        public int ProducedEvents { get; private set; }
        public int GatewayCount { get { lock (gate) return gateways.Count; } }
        public string? CreatedGatewayId { get; private set; }
        public string? CreatedGatewayName { get; private set; }
        public string? UpdatedGatewayName { get; private set; }
        public List<(string? Id, string Name)> GatewayRemovals { get; } = [];
        public bool GatewayReadAfterRemoval { get; private set; }
        public int ShareCount { get { lock (gate) return shares.Count; } }
        public int ShareCreateRequests { get; private set; }
        internal int ShareLookups { get; private set; }
        internal int ViewMeasurements { get; private set; }
        public int ShareDeleteRequests { get; private set; }
        internal void CommitPendingShare()
        {
            lock (gate)
            {
                var commit = pendingShareCommit ?? throw new InvalidOperationException("no-pending-share");
                pendingShareCommit = null;
                commit();
            }
        }
        public int ProjectCount { get { lock (gate) return projects.Count; } }
        public int ProxyCount { get { lock (gate) return services.Count; } }
        public int ProxyFixtureCount { get { lock (gate) return proxyValues.Count; } }
        public int ProxyCreateDispatches { get; private set; }
        public int ProxyDeleteDispatches { get; private set; }
        public int ProxyExactReads { get; private set; }
        public int ProxySendCalls { get; private set; }
        public List<(string Project, string Name)> ProxyPreparations { get; } = [];
        public List<(string Project, string Name, bool FixturePresent, int Services)> ProxyFixtureRemovals { get; } = [];
        public List<(string Project, int Fixtures)> ProxyProjectDeletes { get; } = [];
        public int AuditScopeCount { get { lock (gate) return auditSettings.Count; } }
        public int AuditProvisions { get; private set; }
        public int AuditRemovalCalls { get; private set; }

        public Backend(string mode, bool creationSettlementAvailable = true)
        {
            this.mode = mode;
            this.creationSettlementAvailable = creationSettlementAvailable;
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accepting = AcceptAsync();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (!stop.IsCancellationRequested)
                    connections.Add(HandleAsync(await listener.AcceptTcpClientAsync(stop.Token)));
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (SocketException) when (stop.IsCancellationRequested) { }
        }

        private async Task HandleAsync(TcpClient connection)
        {
            using (connection)
            {
                try
                {
                    NetworkStream stream = connection.GetStream();
                    var header = new List<byte>();
                    byte[] one = new byte[1];
                    while (header.Count < 65536)
                    {
                        if (await stream.ReadAsync(one, stop.Token) == 0) return;
                        header.Add(one[0]);
                        if (header.Count >= 4 && header[^4] == 13 && header[^3] == 10 && header[^2] == 13 && header[^1] == 10) break;
                    }
                    string[] lines = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                    string[] first = lines[0].Split(' ');
                    var headers = lines.Skip(1).Select(line => line.Split(':', 2))
                        .ToDictionary(keySelector: parts => parts[0], elementSelector: parts => parts[1].Trim(), StringComparer.OrdinalIgnoreCase);
                    int length = headers.TryGetValue(key: "Content-Length", value: out string? size) ? int.Parse(size, CultureInfo.InvariantCulture) : 0;
                    byte[] bytes = new byte[length];
                    await stream.ReadExactlyAsync(bytes, stop.Token);
                    JsonObject body = length == 0 ? new() : JsonNode.Parse(bytes)!.AsObject();
                    string role = headers["Authorization"].Replace(oldValue: "Bearer ", newValue: "", StringComparison.Ordinal);
                    Uri uri = new(Origin, first[1]);
                    (int status, JsonObject response) reply;
                    lock (gate) reply = Respond(first[0], uri, role, body, bytes);
                    byte[] response = Encoding.UTF8.GetBytes(reply.response.ToJsonString());
                    byte[] responseHeader = Encoding.ASCII.GetBytes($"HTTP/1.1 {reply.status} Response\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(responseHeader, stop.Token);
                    if (mode == "share-create-drop-reply" && uri.AbsolutePath == "/api/v1/shared-secrets" && first[0] == "POST")
                        return; // Original committed; headers promise a body, but the socket closes before it.
                    await stream.WriteAsync(response, stop.Token);
                }
                catch (IOException) { }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            }
        }

        private (int, JsonObject) Respond(string method, Uri uri, string role, JsonObject body, byte[] bytes)
        {
            string[] p = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length >= 3 && p[2] == "shared-secrets")
                return ShareIngress(method, p, role, body, bytes);
            if (p is [_, _, "projects", var projectId] && method == "DELETE")
                ProxyProjectDeletes.Add((projectId, proxyValues.Count));
            if (p is [_, _, "proxied-services"] && method == "POST") ProxyCreateDispatches++;
            if (p is [_, _, "proxied-services", _])
            {
                if (method == "DELETE") ProxyDeleteDispatches++;
                if (method == "GET") ProxyExactReads++;
            }
            if (role == "denied-token" && method == "PUT" && uri.AbsolutePath.EndsWith("/audit-log-settings", StringComparison.Ordinal))
                DeniedAuditWrites++;
            if (role == "denied-token" && !(mode == "share-denial" && uri.AbsolutePath.EndsWith("/access", StringComparison.Ordinal)))
                return (403, new());
            if (p[0] == "tunnel") return TunnelResponse(uri, p);
            if (method is "POST" or "PATCH" or "PUT" or "DELETE" && role == "administrative-token")
                AdministrativeMutations++;
            if (p[2] == "gateways")
            {
                if (p.Length == 3 && method == "POST")
                {
                    string id = Guid.NewGuid().ToString();
                    JsonObject auth = body["authMethod"]!.AsObject();
                    string kind = Text(auth, "method");
                    var config = new JsonObject();
                    if (kind is "aws" or "gcp" or "kubernetes")
                    {
                        config["id"] = Guid.NewGuid().ToString(); config["createdAt"] = Date; config["updatedAt"] = Date;
                        foreach ((string key, JsonNode? value) in auth.Where(a => a.Key != "method")) config[key] = value?.DeepClone();
                        foreach (string field in kind == "aws" ? new[] { "allowedAccountIds", "allowedPrincipalArns" } :
                            kind == "gcp" ? new[] { "allowedProjects", "allowedServiceAccounts", "allowedZones", "type" } :
                            new[] { "allowedAudience", "allowedNames", "allowedNamespaces", "caCertificate", "kubernetesHost", "tokenReviewMode" })
                            if (!config.ContainsKey(field)) config[field] = "";
                        if (kind == "kubernetes")
                        {
                            if (!config.ContainsKey("gatewayId")) config["gatewayId"] = null;
                            if (!config.ContainsKey("gatewayPoolId")) config["gatewayPoolId"] = null;
                            config["hasTokenReviewerJwt"] = auth["tokenReviewerJwt"] is not null && Text(auth, "tokenReviewerJwt") != "";
                            config["verifyTlsCertificate"] = auth["verifyTlsCertificate"]?.DeepClone() ?? JsonValue.Create(value: true);
                        }
                    }
                    gateways[id] = new JsonObject
                    {
                        ["id"] = id,
                        ["name"] = body["name"]!.DeepClone(),
                        ["createdAt"] = Date,
                        ["updatedAt"] = Date,
                        ["canRevoke"] = true,
                        ["authMethod"] = new JsonObject { ["method"] = kind, ["config"] = config },
                        ["heartbeat"] = null,
                        ["identityId"] = null,
                        ["directAddress"] = null
                    };
                    issued[id] = 0; enrolled[id] = 0;
                    CreatedGatewayId = id;
                    CreatedGatewayName = Text(gateways[id], "name");
                    return (200, Clone(gateways[id]));
                }
                if (method == "GET" && p[3] == CreatedGatewayId && GatewayRemovals.Count != 0)
                    GatewayReadAfterRemoval = true;
                if (!gateways.TryGetValue(p[3], out JsonObject? g)) return (404, new());
                if (p.Length > 4)
                {
                    issued[p[3]]++;
                    string material = Guid.NewGuid().ToString("N");
                    enrollmentTokens[p[3]] = material;
                    return (200, new() { ["token"] = material, ["expiresAt"] = "2099-01-01T00:00:00.000Z" });
                }
                if (method == "PATCH")
                {
                    g["name"] = body["name"]!.DeepClone();
                    UpdatedGatewayName = Text(g, "name");
                    if (mode == "gateway-other-candidate") AddGatewayReplacement(g, CreatedGatewayName!);
                }
                return (200, Clone(g));
            }
            if (uri.AbsolutePath.EndsWith("/audit-log-settings", StringComparison.Ordinal))
            {
                string scope = p[2] == "organization" ? "organization" : p[3];
                if (method == "PUT")
                    auditSettings[scope] = [new(AuditEventClass.Management, isEnabled: true), new(AuditEventClass.DataAccess, isEnabled: true),
                        .. body["eventClasses"]!.AsArray().Select(n =>
                            new AuditClassSetting(ParseClass(Text(n!.AsObject(), "eventClass")), n["isEnabled"]!.GetValue<bool>()))];
                return (200, new()
                {
                    ["auditLogSettings"] = new JsonObject
                    {
                        ["shouldUseNewPrivilegeSystem"] = true,
                        ["eventClasses"] = new JsonArray(auditSettings[scope].Select(s => (JsonNode)new JsonObject
                        { ["eventClass"] = Class(s.EventClass), ["isEnabled"] = s.IsEnabled }).ToArray())
                    }
                });
            }
            if (uri.AbsolutePath.EndsWith("/audit-logs", StringComparison.Ordinal))
            {
                var query = uri.Query.TrimStart('?').Split('&').Select(q => q.Split('=', 2))
                    .ToLookup(keySelector: q => Uri.UnescapeDataString(q[0]), elementSelector: q => Uri.UnescapeDataString(q[1]));
                bool Matches(TriggeredAuditEvent e)
                {
                    foreach (var (field, value) in new[]
                    {
                        ("actor", e.Actor), ("actorType", e.ActorType), ("environment", e.Environment),
                        ("eventClass", Class(e.EventClass)), ("eventType", e.EventType),
                        ("eventMetadata", e.EventMetadata), ("secretKey", e.SecretKey),
                        ("secretPath", e.SecretPath), ("userAgentType", e.UserAgentType)
                    })
                        if (mode != "ignore-audit-selectors" && query.Contains(field) && !query[field].Contains(value))
                            return false;
                    var timestamp = DateTimeOffset.Parse(Date, CultureInfo.InvariantCulture);
                    return timestamp >= DateTimeOffset.Parse(query["startDate"].Single(), CultureInfo.InvariantCulture) &&
                        timestamp <= DateTimeOffset.Parse(query["endDate"].Single(), CultureInfo.InvariantCulture);
                }
                var rows = new JsonArray(auditEvents
                    .Where(e => Matches(auditSelectors[e.Key])).Select(e => e.Value.DeepClone()).ToArray());
                // Alter the positive wire response, not the fixture's selector or persistence state.
                if (mode == "audit-observer-empty" && role == "observer-token") rows.Clear();
                foreach (JsonNode? row in rows)
                {
                    var triggered = auditSelectors[Text(row!.AsObject(), "id")];
                    switch (mode)
                    {
                        case "audit-wrong-actor-type": row["actor"]!["type"] = "user"; break;
                        case "audit-wrong-agent-type": row["userAgentType"] = "web"; break;
                        case "audit-matching-agent-type": row["userAgentType"] = "cli"; break;
                        case "audit-null-agent-type": row["userAgentType"] = null; break;
                        case "audit-null-timestamp": row["createdAt"] = null; break;
                        case "audit-offsetless-timestamp": row["createdAt"] = "2026-10-12T00:00:00.000"; break;
                        case "audit-numeric-offset": row["createdAt"] = "2026-10-12T01:00:00.000+01:00"; break;
                        case "audit-before-window": row["createdAt"] = WindowDate(triggered.From.AddMilliseconds(-1)); break;
                        case "audit-after-window": row["createdAt"] = WindowDate(triggered.Until.AddMilliseconds(1)); break;
                        case "audit-at-window-start": row["createdAt"] = WindowDate(triggered.From); break;
                        case "audit-at-window-end": row["createdAt"] = WindowDate(triggered.Until.ToOffset(TimeSpan.FromHours(1))); break;
                    }
                }
                if (mode == "audit-contradictory-duplicate" && rows.Count == 1)
                {
                    JsonNode contradiction = rows[0]!.DeepClone();
                    contradiction["event"]!["type"] = "create-secret";
                    rows.Add(contradiction);
                }
                return (200, new() { ["auditLogs"] = rows });

                static string WindowDate(DateTimeOffset time) =>
                    time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
            }
            if (p[2] == "projects") return ProjectResponse(method, p, body);
            if (p[2] == "identities")
                return (200, new()
                {
                    ["identityMembership"] = new JsonObject
                    {
                        ["id"] = Guid.NewGuid().ToString(),
                        ["identityId"] = p[3],
                        ["projectId"] = Text(body, "projectId"),
                        ["createdAt"] = Date,
                        ["updatedAt"] = Date
                    }
                });
            if (p[2] == "proxied-services") return ProxyResponse(method, uri, p, body);
            return (404, new());
        }

        private (int, JsonObject) ShareIngress(string method, string[] p, string role, JsonObject body, byte[] bytes)
        {
            if (method == "POST" && p.Length == 3)
            {
                ShareCreateRequests++;
                if (creationArm is { Intent: var creation })
                {
                    if (creationFenced || creation.Organization != Org || Text(body, "name") != creation.OwnedName ||
                        role != creation.Role.ToString().ToLowerInvariant() + "-token" ||
                        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)) != creation.InputHash)
                        return (409, new());
                    creationIngress++;
                    if (role == "denied-token") { creationTerminal++; return (403, new()); }
                }
            }
            if (method == "DELETE")
            {
                ShareDeleteRequests++;
                if (role == "setup-token") SetupShareDeletes++;
            }
            bool delete = method == "DELETE" && p.Length == 4;
            bool access = method == "POST" && p.Length == 5 && p[4] == "access";
            bool selected = (delete || access) && (role == "administrative-token" ||
                role == "denied-token" && !shareFenced && armedShare?.Case.Key.Case == "denied-authority");
            if (selected) SelectedShareRequests++;
            if (selected && armedShare is { } arm && (shareFenced || arm.ShareId != p[3] ||
                arm.Case.Key.Operation.EndsWith(".DeleteShare", StringComparison.Ordinal) != delete)) return (409, new());
            if (role == "denied-token" && !(mode == "share-denial" && p[^1] == "access"))
            {
                if (selected && !shareFenced) terminalShares++;
                return (403, new());
            }
            if (method is "POST" or "DELETE" && role == "administrative-token") AdministrativeMutations++;
            if (selected && mode == "share-original-pending" && method == "DELETE")
            {
                var response = ShareMetadata(shares[p[3]]);
                pendingShareCommit = () => { shares.Remove(p[3]); shareValues.Remove(p[3]); terminalShares++; appliedShares++; };
                return (200, response);
            }
            var reply = ShareResponse(method, p, body);
            if (selected)
            {
                void Finish() { terminalShares++; if (reply.Item1 == 200) appliedShares++; }
                // A view can already be visible while the original still has admitted work.
                if (mode is "share-original-pending" or "share-original-pending-bad-reply") pendingShareCommit = Finish;
                else Finish();
                if (mode == "share-original-pending-bad-reply") reply.Item2["secretValue"] = "wrong-material";
            }
            return reply;
        }

        private (int, JsonObject) ShareResponse(string method, string[] p, JsonObject body)
        {
            if (p.Length == 3 && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                JsonObject row = new()
                {
                    ["id"] = id,
                    ["name"] = body["name"]!.DeepClone(),
                    ["orgId"] = Org,
                    ["expiresAt"] = "2099-01-01T00:00:00.000Z",
                    ["accessType"] = body["accessType"]!.DeepClone(),
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["type"] = "shared-secret",
                    ["isAuthorizedUser"] = true,
                    ["isPasswordProtected"] = body["password"] is not null,
                    ["allowExternalEmails"] = body["allowExternalEmails"]?.DeepClone() ?? JsonValue.Create(value: false),
                    ["expiresAfterViews"] = mode.StartsWith("share-default-cap", StringComparison.Ordinal)
                        ? JsonValue.Create(2) : body["maxViews"]?.DeepClone(),
                    ["sharedSecretLink"] = "https://share.example.test/" + id,
                    ["authorizedEmails"] = body["authorizedEmails"]?.DeepClone(),
                    ["identityId"] = Identity,
                    ["lastViewedAt"] = null,
                    ["userId"] = null
                };
                void CommitShare()
                {
                    shares[id] = row;
                    shareValues[id] = Text(body, "secretValue"); views[id] = 0;
                    if (creationArm is not null) { creationCommits.Add(id); creationTerminal++; }
                }
                if (mode is "share-create-late" or "share-create-late-undecodable") pendingShareCommit = CommitShare;
                else if (mode != "share-create-absent") CommitShare();
                else if (creationArm is not null) creationTerminal++;
                if (mode == "share-cleanup-substitution")
                {
                    var foreign = Clone(shares[id]); foreign["id"] = ForeignId; foreign["name"] = "unrelated";
                    shares[ForeignId] = foreign; shareValues[ForeignId] = "unrelated"; views[ForeignId] = 0;
                }
                JsonObject created = Clone(row);
                if (creationArm is not null && mode == "share-create-substituted-id") created["id"] = ForeignId;
                if (creationArm is not null && mode is ("share-create-undecodable" or "share-create-late-undecodable")) return (200, new());
                created.Remove("isAuthorizedUser"); created.Remove("isPasswordProtected");
                return (200, created);
            }
            if (p.Length == 3)
            {
                if (mode == "share-list-incomplete" && shares.Count == 1)
                {
                    JsonObject owned = ShareMetadata(shares.Values.Single());
                    var page = new JsonArray(owned);
                    for (int i = 1; i < 100; i++)
                    {
                        JsonObject unrelated = Clone(owned);
                        unrelated["id"] = new Guid(i, b: 0, c: 0, new byte[8]).ToString();
                        unrelated["name"] = $"unrelated-{i}";
                        page.Add(unrelated);
                    }
                    return (200, new() { ["secrets"] = page, ["totalCount"] = 101 });
                }
                return (200, new()
                {
                    ["secrets"] = new JsonArray(shares.Values.Select(s =>
                    {
                        var value = ShareMetadata(s);
                        if (mode == "share-cleanup-substitution" && Text(s, "id") != ForeignId) value["id"] = ForeignId;
                        if (mode == "share-list-organization-omitted") value.Remove("orgId");
                        if (mode == "share-list-organization-null") value["orgId"] = null;
                        return (JsonNode)value;
                    }).ToArray()),
                    ["totalCount"] = shares.Count
                });
            }
            if (!shares.TryGetValue(p[3], out JsonObject? share)) return (404, new());
            if (p.Length > 4 && expiredShares.Contains(p[3])) return (403, new());
            if (p.Length > 4 && mode != "unlimited-views" &&
                share["expiresAfterViews"]?.GetValue<int>() is { } maximum && views[p[3]] >= maximum)
                return (403, new());
            JsonObject result = ShareMetadata(share, method == "GET");
            if (method == "DELETE")
            {
                if (mode == "share-delete-renamed") share["name"] = "renamed-original";
                else { shares.Remove(p[3]); shareValues.Remove(p[3]); }
                if (mode == "share-delete-response-renamed") result["name"] = "renamed-original";
                if (mode == "share-delete-response-name-omitted") result.Remove("name");
                if (mode == "share-delete-response-name-null") result["name"] = null;
            }
            else if (p.Length > 4)
            {
                views[p[3]]++;
                result["secretValue"] = mode == "share-material" ? "incorrect-backend-material" : shareValues[p[3]];
                result["orgName"] = "witness";
            }
            return (200, result);
        }

        private static JsonObject ShareMetadata(JsonObject share, bool inspection = false)
        {
            JsonObject result = Clone(share);
            result.Remove("sharedSecretLink");
            if (inspection) { result.Remove("allowExternalEmails"); result.Remove("authorizedEmails"); }
            else { result.Remove("isAuthorizedUser"); result.Remove("isPasswordProtected"); }
            return result;
        }

        private (int, JsonObject) ProjectResponse(string method, string[] p, JsonObject body)
        {
            if (p.Length == 3 && method == "GET")
                return (200, new()
                {
                    ["projects"] = new JsonArray(projects.Values.Select(v => v.DeepClone()).ToArray()),
                    ["totalCount"] = projects.Count
                });
            if (p.Length == 3 && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                projects[id] = new()
                {
                    ["id"] = id,
                    ["_id"] = id,
                    ["orgId"] = Org,
                    ["name"] = body["projectName"]!.DeepClone(),
                    ["slug"] = body["slug"]!.DeepClone(),
                    ["type"] = "secret-manager",
                    ["hasDeleteProtection"] = false,
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["environments"] = new JsonArray(),
                    ["deletedEnvironments"] = new JsonArray(),
                    ["description"] = null,
                    ["auditLogsRetentionDays"] = 30,
                    ["secretSharing"] = false,
                    ["autoCapitalization"] = false,
                    ["enforceEncryptedSecretManagerSecretMetadata"] = false,
                    ["pitVersionLimit"] = 10,
                    ["showSnapshotsLegacy"] = false,
                    ["secretDetectionIgnoreValues"] = new JsonArray()
                };
                return (200, new() { ["project"] = Clone(projects[id]) });
            }
            string? key = p[3] == "slug" ? projects.Keys.SingleOrDefault(id => Text(projects[id], "slug") == p[4]) : p[3];
            if (key is null || !projects.TryGetValue(key, out JsonObject? project)) return (404, new());
            if (p.Length > 4 && p[4] == "memberships")
                return (200, new()
                {
                    ["identityMembership"] = new JsonObject
                    {
                        ["id"] = Guid.NewGuid().ToString(),
                        ["identityId"] = p[6],
                        ["projectId"] = key,
                        ["createdAt"] = Date,
                        ["updatedAt"] = Date
                    }
                });
            if (p.Length > 4 && p[4] == "environments")
            {
                string id = Guid.NewGuid().ToString();
                var environment = new JsonObject
                {
                    ["id"] = id,
                    ["projectId"] = key,
                    ["name"] = body["name"]!.DeepClone(),
                    ["slug"] = body["slug"]!.DeepClone(),
                    ["position"] = 1,
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["softDeletedAt"] = null,
                    ["deleteAfter"] = null
                };
                project["environments"]!.AsArray().Add(new JsonObject
                { ["id"] = id, ["name"] = body["name"]!.DeepClone(), ["slug"] = body["slug"]!.DeepClone() });
                return (200, new() { ["environment"] = environment, ["projectId"] = key });
            }
            JsonObject result = Clone(project);
            if (method == "DELETE")
            {
                projects.Remove(key);
                result.Remove("_id"); result.Remove("environments"); result.Remove("deletedEnvironments");
            }
            if (p[3] == "slug")
            {
                result.Remove("_id"); result.Remove("environments"); result.Remove("deletedEnvironments");
                return (200, result);
            }
            return (200, new() { ["project"] = result });
        }

        private (int, JsonObject) ProxyResponse(string method, Uri uri, string[] p, JsonObject body)
        {
            if (p.Length == 3 && method == "POST")
            {
                if (mode == "proxy-create-unresolved-empty") return (503, new());
                string id = Guid.NewGuid().ToString();
                var credentials = new JsonArray(body["credentials"]!.AsArray().Select(n =>
                {
                    JsonObject c = Clone(n!.AsObject()); c["id"] = Guid.NewGuid().ToString(); c["serviceId"] = id; c["callerCanLease"] = true;
                    return (JsonNode)c;
                }).ToArray());
                services[id] = new()
                {
                    ["id"] = id,
                    ["name"] = body["name"]!.DeepClone(),
                    ["folderId"] = Guid.NewGuid().ToString(),
                    ["hostPattern"] = body["hostPattern"]!.DeepClone(),
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["isEnabled"] = body["isEnabled"]?.DeepClone() ?? JsonValue.Create(value: true),
                    ["canProxy"] = true,
                    ["credentials"] = credentials
                };
                if (mode == "proxy-cleanup-substitution")
                {
                    var foreign = Clone(services[id]); foreign["id"] = ForeignId; foreign["name"] = "unrelated";
                    services[ForeignId] = foreign;
                }
                return mode == "proxy-create-invalid-ack" ? (200, new()) :
                    (200, new() { ["service"] = Clone(services[id]) });
            }
            if (p.Length == 3)
            {
                var query = Query(uri);
                string slug = Text(projects[query["projectId"]], "slug");
                var rows = new JsonArray(services.Values.Select(s => s.DeepClone()).ToArray());
                if (deletedService is not null && mode is "proxy-inventory-id" or "proxy-inventory-name")
                {
                    var retained = Clone(deletedService);
                    if (mode == "proxy-inventory-id") retained["name"] = "renamed";
                    else
                    {
                        string replacementId = Guid.NewGuid().ToString();
                        retained["id"] = replacementId;
                        foreach (var credential in retained["credentials"]!.AsArray())
                            credential!["serviceId"] = replacementId;
                    }
                    rows.Add(retained);
                }
                return (200, new()
                {
                    ["projectSlug"] = mode == "proxy-inventory-scope" ? "foreign" : slug,
                    ["services"] = rows
                });
            }
            string? key = p[3] == "slug" ? services.Keys.SingleOrDefault(id => Text(services[id], "name") == p[4]) : p[3];
            if (key is null || !services.TryGetValue(key, out JsonObject? service)) return (404, new());
            JsonObject result = Clone(service);
            if (p[3] == "slug" && mode == "proxy-cleanup-substitution")
            {
                result["id"] = ForeignId;
                foreach (var credential in result["credentials"]!.AsArray()) credential!["serviceId"] = ForeignId;
            }
            if (method == "DELETE")
            {
                deletedService = Clone(service);
                services.Remove(key);
                result.Remove("credentials");
            }
            return (200, new() { ["service"] = result });
        }

        private (int, JsonObject) TunnelResponse(Uri uri, string[] path)
        {
            if (!services.TryGetValue(path[1], out JsonObject? service)) return (404, new());
            if (!service["isEnabled"]!.GetValue<bool>()) return (403, new());
            JsonObject credential = service["credentials"]![0]!.AsObject();
            string role = Text(credential, "role");
            string surface = credential["substitutionSurfaces"]?[0]?.GetValue<string>() ?? "header";
            if (mode == "proxy-surface") surface = "body";
            string name = Text(service, "name");
            string actual = (credential["headerPrefix"]?.GetValue<string>() ?? "") + proxyValues[name];
            if (mode == "proxy-value") actual = "incorrect-backend-material";
            // This is the owned loopback proxy's backend request capture, not canProxy metadata.
            return (200, new()
            {
                ["serviceId"] = path[1],
                ["challenge"] = path[2],
                ["backendRequests"] = 1,
                ["role"] = role,
                ["surface"] = surface,
                ["headerName"] = credential["headerName"]?.DeepClone(),
                ["value"] = actual
            });
        }

        public async ValueTask<SecretOutcome<GatewaySummary>> FindOwnedAsync(string organizationId, string name,
            IInfisicalTokenSource observer, CancellationToken token)
        {
            string? id;
            lock (gate)
            {
                id = gateways.Keys.SingleOrDefault(k => Text(gateways[k], "name") == name);
                if (id == CreatedGatewayId && id is not null && mode == "gateway-replacement")
                {
                    id = AddGatewayReplacement(gateways[id], name);
                    gateways.Remove(CreatedGatewayId!);
                }
            }
            if (id is null) return SecretOutcome<GatewaySummary>.Failure(new SecretError(SecretErrorCode.Absent));
            return await ReadAsync(() => GatewayAdministrationOperations.Get(organizationId, gatewayId: id), organizationId, observer, token);
        }

        public async ValueTask<GatewayAgentFacts> AuthenticateAsync(string organizationId, GatewaySummary gateway,
            IInfisicalTokenSource runtime, CancellationToken token)
        {
            using InfisicalAccessToken selected = (await runtime.GetTokenAsync(token)).Value;
            if (selected.Material.Reveal() != "runtime-token") throw new NativeCaseFailureException("effect-mismatch");
            lock (gate)
            {
                gateways[gateway.Id]["heartbeat"] = Date; gateways[gateway.Id]["identityId"] = Identity; AcceptedAgents++;
                return new GatewayAgentFacts(GatewayId: gateway.Id, IdentityId: Identity, gateway.Authentication.Method,
                    mode == "heartbeat-drift" ? DateTimeOffset.Parse(Date, CultureInfo.InvariantCulture).AddMinutes(1) :
                        DateTimeOffset.Parse(Date, CultureInfo.InvariantCulture), 1);
            }
        }

        public ValueTask<GatewayAgentFacts> EnrollAsync(string organizationId, GatewaySummary gateway,
            SecretMaterial enrollmentToken, IInfisicalTokenSource runtime, CancellationToken token)
        {
            lock (gate)
            {
                if (enrollmentTokens[gateway.Id] != enrollmentToken.Reveal()) throw new NativeCaseFailureException("effect-mismatch");
                enrolled[gateway.Id]++;
            }
            return AuthenticateAsync(organizationId, gateway, runtime, token);
        }

        public ValueTask<GatewayEnrollmentFacts> ObserveEnrollmentAsync(string gatewayId, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate) return ValueTask.FromResult(new GatewayEnrollmentFacts(gatewayId, IssuedTokens: issued[gatewayId], EnrolledAgents: enrolled[gatewayId]));
        }

        public ValueTask<SecretErrorCategory?> RemoveOwnedAsync(string organizationId, string name, string expectedGatewayId, IInfisicalTokenSource setup,
            CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                GatewayRemovals.Add((expectedGatewayId, name));
                string? id = gateways.Keys.SingleOrDefault(k => Text(gateways[k], "name") == name);
                if (id is null) return ValueTask.FromResult<SecretErrorCategory?>(SecretErrorCategory.Absent);
                if (mode == "cleanup") return ValueTask.FromResult<SecretErrorCategory?>(SecretErrorCategory.Denied);
                if (mode == "gateway-removal-race")
                {
                    string replacement = AddGatewayReplacement(gateways[id], name);
                    gateways.Remove(id);
                    id = replacement;
                }
                if (id != expectedGatewayId) return ValueTask.FromResult<SecretErrorCategory?>(SecretErrorCategory.Conflict);
                if (mode == "gateway-renamed-after-removal")
                {
                    gateways[id]["name"] = "externally-renamed";
                    return ValueTask.FromResult<SecretErrorCategory?>(null);
                }
                gateways.Remove(id); return ValueTask.FromResult<SecretErrorCategory?>(null);
            }
        }

        private string AddGatewayReplacement(JsonObject gateway, string name)
        {
            string id = Guid.NewGuid().ToString();
            gateways[id] = Clone(gateway);
            gateways[id]["id"] = id;
            gateways[id]["name"] = name;
            return id;
        }

        async ValueTask<SecretOutcome<SharedSecretMetadata>> IShareRecipientObserver.FindOwnedAsync(string organizationId,
            string name, IInfisicalTokenSource observer, CancellationToken token)
        {
            ShareLookups++;
            SecretOutcome<ManagementPage<SharedSecretMetadata>> page = await ReadAsync(
                () => SharingOperations.ListShares(organizationId), organizationId, observer, token);
            if (!page.IsSuccess) return page.ConvertFailure<SharedSecretMetadata>();
            SharedSecretMetadata? found = page.Value.Items.SingleOrDefault(m => m.Name == name);
            return found is null ? SecretOutcome<SharedSecretMetadata>.Failure(new SecretError(SecretErrorCode.Absent)) :
                SecretOutcome<SharedSecretMetadata>.Success(found);
        }

        public ValueTask<ShareCreationArm> ArmCreationAsync(ShareCreation intent, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (creationArm is not null || intent.Organization != Org || shares.Values.Any(s => Text(s, "name") == intent.OwnedName))
                    throw new NativeCaseFailureException("observer-unavailable");
                creationArm = new(intent, shares.Keys.ToImmutableHashSet(StringComparer.Ordinal));
                return ValueTask.FromResult(creationArm);
            }
        }

        public ValueTask<ShareCreationFence> FenceCreationAsync(ShareCreation intent, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (creationArm is not { } arm || arm.Intent != intent || !creationSettlementAvailable)
                    throw new NativeCaseFailureException("observer-unavailable");
                creationFenced = true;
                var facts = new ShareCreationFence(arm.Intent, Requests: creationIngress, TerminalRequests: creationTerminal, Commits: creationCommits.Count,
                    creationCommits.Count == 1 ? creationCommits[0] : null, creationIngress == creationTerminal);
                return ValueTask.FromResult(mode switch
                {
                    "share-create-borrowed-id" => facts with { CommittedId = arm.ExistingIds.Single() },
                    "share-create-extra-commit" => facts with { Commits = 2 },
                    "share-create-foreign-intent" => facts with { Intent = intent with { Nonce = "foreign" } },
                    _ => facts
                });
            }
        }

        public ValueTask ArmAsync(ShareOriginal original, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (armedShare is not null || !shares.TryGetValue(original.ShareId, out var share) ||
                    Text(share, "orgId") != original.Organization || Text(share, "name") != original.OwnedName)
                    throw new NativeCaseFailureException("observer-unavailable");
                armedShare = original;
            }
            return ValueTask.CompletedTask;
        }

        public ValueTask<ShareOriginalFence> FenceAsync(ShareOriginal original, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (original != armedShare) throw new NativeCaseFailureException("observer-unavailable");
                shareFenced = true;
                return ValueTask.FromResult(new ShareOriginalFence(original, Requests: SelectedShareRequests,
                    TerminalRequests: terminalShares, Applied: appliedShares, pendingShareCommit is null));
            }
        }

        public ValueTask<ShareAccessFacts> ObserveViewsAsync(string shareId, IInfisicalTokenSource observer, CancellationToken token)
        {
            ViewMeasurements++;
            token.ThrowIfCancellationRequested();
            lock (gate) return ValueTask.FromResult(new ShareAccessFacts(shareId,
                views[shareId] - (mode == "share-negative-baseline" ? 1 : 0)));
        }

        public async ValueTask<ShareDeliveryFacts> DeliverAsync(string organizationId, string shareId, SecretMaterial? password,
            IInfisicalTokenSource runtime, IInfisicalTokenSource denied, CancellationToken token)
        {
            int before;
            DateTimeOffset expiry;
            ShareAudience audience;
            int? maximumViews;
            bool? external;
            string[]? emails;
            lock (gate)
            {
                RecipientDeliveries++;
                before = views[shareId];
                expiry = DateTimeOffset.Parse(Text(shares[shareId], "expiresAt"), CultureInfo.InvariantCulture);
                audience = Text(shares[shareId], "accessType") == "organization" ? ShareAudience.Organization : ShareAudience.Anyone;
                maximumViews = shares[shareId]["expiresAfterViews"]?.GetValue<int>();
                external = shares[shareId]["allowExternalEmails"]?.GetValue<bool>();
                emails = shares[shareId]["authorizedEmails"]?.AsArray().Select(e => e!.GetValue<string>()).ToArray();
            }
            SecretOutcome<SharedValue> received = await ReadAsync(() => SharingOperations.AccessShare(organizationId, shareId, password),
                organizationId, runtime, token);
            SecretMaterial? material = null;
            if (received.IsSuccess)
            {
                using SharedValue value = received.Value;
                material = value.Material.Copy();
                CopiedShareMaterial = material;
            }
            try
            {
                SecretOutcome<SharedValue> refused = await ReadAsync(() => SharingOperations.AccessShare(organizationId, shareId, password),
                    organizationId, denied, token);
                if (refused.IsSuccess) refused.Value.Dispose();
                int after;
                lock (gate) after = views[shareId];
                ShareViewLimitFacts? limit = null;
                if (maximumViews is { } maximum)
                {
                    for (int consumed = after; consumed < maximum; consumed++)
                    {
                        var next = await ReadAsync(() => SharingOperations.AccessShare(organizationId, shareId, password),
                            organizationId, runtime, token);
                        if (!next.IsSuccess) throw new NativeCaseFailureException("effect-mismatch");
                        next.Value.Dispose();
                    }
                    int atLimit;
                    lock (gate) atLimit = views[shareId];
                    var exhausted = await ReadAsync(() => SharingOperations.AccessShare(organizationId, shareId, password),
                        organizationId, runtime, token);
                    bool returned = exhausted.IsSuccess;
                    if (returned) exhausted.Value.Dispose();
                    int remaining;
                    lock (gate) remaining = views[shareId];
                    limit = new(MaximumViews: maximum, ViewsBeforeExhaustedAccess: atLimit, ViewsAfterExhaustedAccess: remaining, DateTimeOffset.Parse(Date, CultureInfo.InvariantCulture),
                        exhausted.Error?.Category, returned);
                    if (mode == "share-before-creation")
                        limit = limit with { ExhaustedObservationTime = limit.ExhaustedObservationTime.AddTicks(-1) };
                }
                // Expiry is isolated by the unlimited variants. An exhausted share's
                // later denial cannot independently establish expiry enforcement.
                lock (gate) expiredShares.Add(shareId);
                SecretOutcome<SharedValue> expired = await ReadAsync(() => SharingOperations.AccessShare(organizationId, shareId, password),
                    organizationId, runtime, token);
                if (expired.IsSuccess) expired.Value.Dispose();
                // Change only the observer's delivery measurement; retain the
                // separate exhaustion probe and its actual controlled counters.
                if (mode is "share-at-cap" or "share-above-cap")
                {
                    after = maximumViews!.Value + (mode == "share-above-cap" ? 1 : 0);
                    before = after - 1;
                }
                if (mode == "share-default-cap-hidden")
                {
                    maximumViews = null;
                    limit = null;
                }
                if (mode == "share-default-cap-changed" || mode.StartsWith("share-reported-", StringComparison.Ordinal))
                {
                    maximumViews = mode == "share-reported-orphan-exhaustion" ? null : 1;
                    after = mode == "share-reported-above-cap" ? 2 : 1;
                    before = after - 1;
                    limit = mode == "share-reported-missing-exhaustion" ? null :
                        new(MaximumViews: 1, ViewsBeforeExhaustedAccess: 1, ViewsAfterExhaustedAccess: 1, expiry.AddSeconds(-1), SecretErrorCategory.Denied, MaterialReturned: false);
                }
                if (mode is "share-delivery-stale-count" or "share-delivery-advanced-count" or "share-negative-baseline")
                {
                    int shift = mode == "share-delivery-advanced-count" ? 1 : -1;
                    before += shift;
                    after += shift;
                }
                var facts = new ShareDeliveryFacts(shareId, recipientStatus: received.Error?.Category, deniedStatus: refused.Error?.Category, viewsBefore: before, viewsAfter: after,
                    expiresAt: expiry, expiredObservationTime: expiry, expired.Error?.Category, material, audience, maximumViews, external, emails, limit);
                material = null;
                if (mode == "share-renamed")
                {
                    lock (gate) shares[shareId]["name"] = "renamed-original";
                }
                return facts;
            }
            finally { material?.Dispose(); }
        }

        public ValueTask<OwnedAuditScope> ProvisionAsync(string ownedName, bool projectScope, IInfisicalTokenSource setup,
            IInfisicalTokenSource administrative, IInfisicalTokenSource observer, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var scope = new OwnedAuditScope(OrganizationId: Guid.NewGuid().ToString(), ProjectId: projectScope ? Guid.NewGuid().ToString() : null, ownedName);
            lock (gate)
            {
                AuditProvisions++;
                auditScopes[ownedName] = scope;
                auditSettings[scope.ProjectId ?? "organization"] = [new(AuditEventClass.Management, isEnabled: true),
                    new(AuditEventClass.DataAccess, isEnabled: true), new(AuditEventClass.Authentication, isEnabled: false),
                    new(AuditEventClass.Authorization, isEnabled: false)];
            }
            if (mode == "audit-lost-provision") throw new NativeCaseFailureException("observer-unavailable");
            return ValueTask.FromResult(mode == "audit-wrong-ack" ? scope with { OwnedName = "other" } : scope);
        }

        public ValueTask<TriggeredAuditEvent> TriggerAsync(OwnedAuditScope scope, AuditEventClass eventClass, string correlation,
            IInfisicalTokenSource runtime, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var from = DateTimeOffset.Parse(Date, CultureInfo.InvariantCulture);
            var triggered = new TriggeredAuditEvent(Id: Guid.NewGuid().ToString(), correlation, scope.OrganizationId, scope.ProjectId,
                eventClass, "get-secret", From: from.AddMinutes(-1), Until: from.AddMinutes(1), Actor: Identity, ActorType: "identity", Environment: "witness",
                SecretKey: "WITNESS", SecretPath: "/", EventMetadata: "metadata-witness", UserAgentType: "cli");
            lock (gate)
            {
                ProducedEvents++;
                auditSelectors[triggered.Id] = triggered;
                if (mode != "audit-event" && auditSettings[scope.ProjectId ?? "organization"].Any(s => s.EventClass == eventClass && s.IsEnabled))
                    auditEvents[triggered.Id] = new()
                    {
                        ["id"] = triggered.Id,
                        ["orgId"] = scope.OrganizationId,
                        ["projectId"] = scope.ProjectId,
                        ["createdAt"] = Date,
                        ["updatedAt"] = Date,
                        ["actor"] = new JsonObject { ["type"] = "identity" },
                        ["event"] = new JsonObject { ["type"] = "get-secret", ["class"] = Class(eventClass) }
                    };
            }
            return ValueTask.FromResult(triggered);
        }

        public ValueTask<AuditEventFacts> ObserveAsync(OwnedAuditScope scope, TriggeredAuditEvent triggered,
            IInfisicalTokenSource observer, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate) return ValueTask.FromResult(new AuditEventFacts(triggered.Correlation, ProducedEvents,
                mode == "duplicate-audit" ? [triggered.Id, triggered.Id] : auditEvents.Keys.ToArray(),
                auditSettings[scope.ProjectId ?? "organization"].Where(s => s.IsEnabled).Select(s => s.EventClass).ToArray()));
        }

        public ValueTask<AuditCleanupFacts> RemoveOwnedAsync(OwnedAuditScope scope, IInfisicalTokenSource setup, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                AuditRemovalCalls++;
                if (mode == "audit-substituted-scope" && auditScopes.TryGetValue(scope.OwnedName, out var original))
                    auditScopes[scope.OwnedName] = original with { ProjectId = Guid.NewGuid().ToString("D") };
                if (!auditScopes.TryGetValue(scope.OwnedName, out var actual) || actual != scope)
                    throw new NativeCaseFailureException("cleanup-incomplete");
                auditScopes.Remove(scope.OwnedName);
                auditSettings.Remove(scope.ProjectId ?? "organization");
                foreach (string id in auditSelectors.Values.Where(x => x.OrganizationId == scope.OrganizationId &&
                    x.ProjectId == scope.ProjectId).Select(x => x.Id).ToArray())
                {
                    auditEvents.Remove(id);
                    auditSelectors.Remove(id);
                }
                return ValueTask.FromResult(new AuditCleanupFacts(mode == "audit-wrong-cleanup-receipt" ?
                    scope with { OrganizationId = "other" } : scope, RemainingOrganizations: 0, RemainingProjects: 0));
            }
        }

        public ValueTask<ProxyCredentialFixture> PrepareAsync(string organizationId, string projectId, string environment,
            string ownedName, IInfisicalTokenSource setup, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                string value = Guid.NewGuid().ToString("N");
                proxyValues[ownedName] = value;
                ProxyPreparations.Add((projectId, ownedName));
                if (mode is "proxy-prepare-fails" or "proxy-prepare-and-remove-fail")
                    throw new NativeCaseFailureException("observer-unavailable");
                return ValueTask.FromResult(new ProxyCredentialFixture(secretKey: "WITNESS", dynamicSecretName: "dynamic-witness", dynamicSecretField: "password",
                    hostPattern: "backend.example.test", SecretMaterial.FromText(value)));
            }
        }

        public ValueTask<ProxyBackendFacts> SendThroughAsync(string serviceId, string challenge, ProxiedServiceCredentialRole role,
            ProxiedServiceSubstitutionSurface surface, IInfisicalTokenSource selectedIdentity, CancellationToken token) =>
            SendProxyAsync(serviceId, challenge, selectedIdentity, token);

        private async ValueTask<ProxyBackendFacts> SendProxyAsync(string serviceId, string challenge,
            IInfisicalTokenSource selectedIdentity, CancellationToken token)
        {
            lock (gate) ProxySendCalls++;
            SecretOutcome<InfisicalAccessToken> result = await selectedIdentity.GetTokenAsync(token);
            using InfisicalAccessToken access = result.Value;
            using var http = new HttpClient();
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(Origin, "tunnel/" + serviceId + "/" + challenge));
            request.Headers.Authorization = new(scheme: "Bearer", parameter: access.Material.Reveal());
            using HttpResponseMessage response = await http.SendAsync(request, token);
            if (response.StatusCode != HttpStatusCode.OK)
                return new(serviceId, challenge, response.StatusCode == HttpStatusCode.Forbidden ?
                    SecretErrorCategory.Denied : SecretErrorCategory.Absent, 0, null);
            using JsonDocument json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(token));
            JsonElement measured = json.RootElement;
            return new(measured.GetProperty("serviceId").GetString()!, measured.GetProperty("challenge").GetString()!,
                null, measured.GetProperty("backendRequests").GetInt32(),
                SecretMaterial.FromText(measured.GetProperty("value").GetString()!),
                measured.GetProperty("role").GetString() == "header-rewrite" ?
                    ProxiedServiceCredentialRole.HeaderRewrite : ProxiedServiceCredentialRole.CredentialSubstitution,
                measured.GetProperty("surface").GetString() switch
                {
                    "path" => ProxiedServiceSubstitutionSurface.Path,
                    "query" => ProxiedServiceSubstitutionSurface.Query,
                    "body" => ProxiedServiceSubstitutionSurface.Body,
                    _ => ProxiedServiceSubstitutionSurface.Header
                }, measured.GetProperty("headerName").GetString());
        }

        public ValueTask<SecretErrorCategory?> RemoveFixtureAsync(string projectId, string ownedName, IInfisicalTokenSource setup,
            CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                ProxyFixtureRemovals.Add((projectId, ownedName, proxyValues.ContainsKey(ownedName), services.Count));
                if (mode is "proxy-remove-fails" or "proxy-prepare-and-remove-fail")
                    return ValueTask.FromResult<SecretErrorCategory?>(SecretErrorCategory.Unavailable);
                proxyValues.Remove(ownedName);
                return ValueTask.FromResult<SecretErrorCategory?>(SecretErrorCategory.Absent);
            }
        }

        internal async ValueTask<SecretOutcome<T>> ReadAsync<T>(Func<ManagementRequest<T>> factory, string organizationId,
            IInfisicalTokenSource tokens, CancellationToken token) where T : notnull
        {
            using var transport = new ManagementTransport(Origin, new() { AllowLoopbackDevelopmentHttp = true });
            var client = new ManagementClient(transport);
            using ManagementRequest<T> request = factory();
            var authority = new ManagementAuthority(client.Authority, tokens, organizationId, request.Target.ProjectId);
            return await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                request.IsMutation ? client.CreateReceipt(request) : null, token);
        }

        private static string Text(JsonObject value, string field) => value[field]!.GetValue<string>();
        private static JsonObject Clone(JsonObject value) => (JsonObject)value.DeepClone();
        private static Dictionary<string, string> Query(Uri uri) => uri.Query.TrimStart('?').Split('&')
            .Select(p => p.Split('=', 2)).ToDictionary(keySelector: p => Uri.UnescapeDataString(p[0]), elementSelector: p => Uri.UnescapeDataString(p[1]));
        private static string Class(AuditEventClass value) => value switch
        {
            AuditEventClass.Management => "management",
            AuditEventClass.Authentication => "authentication",
            AuditEventClass.Authorization => "authorization",
            _ => "data-access"
        };
        private static AuditEventClass ParseClass(string value) => value switch
        {
            "management" => AuditEventClass.Management,
            "authentication" => AuditEventClass.Authentication,
            "authorization" => AuditEventClass.Authorization,
            _ => AuditEventClass.DataAccess
        };
        public async ValueTask DisposeAsync()
        {
            stop.Cancel(); listener.Stop();
            await accepting; await Task.WhenAll(connections);
            stop.Dispose();
        }
    }
}
