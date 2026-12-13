using System.Net;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureRoleEffectValidationTests
{
    [Test]
    [Arguments("window")]
    [Arguments("selector")]
    [Arguments("sequence")]
    [Arguments("phase")]
    [Arguments("parent")]
    [Arguments("definition")]
    [Arguments("secret-version")]
    [Arguments("start")]
    [Arguments("finish")]
    [Arguments("request-id")]
    [Arguments("digest")]
    [Arguments("incomplete")]
    [Arguments("incomplete-metadata")]
    public async Task RoleMeasurementRequiresExactWindowCoordinatesAndNativeReads(string fault)
    {
        var measured = Measurement([], []);
        var facts = new LeaseFacts(measured.Nonce, measured.LeaseId, ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2022-04-01", measured.StartedAt, [Vault().ExportResourceId()]);
        var lease = new RoleAdministrationEffects.Lease(facts, Vault().VaultName, AssignmentId, RuntimeSecretName: "canary",
            RuntimeSecretVersion: new string('1', 32), RuntimeSecretSha256: new string('0', 64), ObservedCall.Accepted);
        var armed = new ObservationSubscription(facts.LeaseId, facts.Nonce, measured.SubscriptionId, measured.StartedAt);
        FixtureSelector selector = measured.Selector;
        RoleAdministrationEffects.ValidateMeasurement(measured, lease, armed, selector, Vault(), Scope(), DefinitionId,
            RoleAdministrationCollector.Phase.After);
        measured = fault switch
        {
            "window" => measured with { SubscriptionId = Guid.NewGuid() },
            "selector" => measured with { Selector = selector with { Case = "foreign" } },
            "sequence" => measured with { Sequence = 0 },
            "phase" => measured with { Phase = RoleAdministrationCollector.Phase.Baseline },
            "parent" => measured with { Coordinates = measured.Coordinates with { TargetParentResourceId = "/foreign" } },
            "definition" => measured with { Coordinates = measured.Coordinates with { DefinitionId = OtherId } },
            "secret-version" => measured with { Coordinates = measured.Coordinates with { SecretVersion = new string('2', 32) } },
            "start" => measured with { StartedAt = measured.StartedAt.AddTicks(-1) },
            "finish" => measured with { ObservedAt = measured.StartedAt.AddTicks(-1) },
            "request-id" => measured with { Denied = measured.Denied with { NativeRequestId = "" } },
            "digest" => measured with { Observer = measured.Observer with { Sha256 = "not-a-digest" } },
            "incomplete-metadata" => measured with { DefinitionsComplete = false },
            _ => measured with { Intended = measured.Intended with { Complete = false } }
        };
        await Assert.That(() => RoleAdministrationEffects.ValidateMeasurement(measured, lease, armed, selector, Vault(),
            Scope(), DefinitionId, RoleAdministrationCollector.Phase.After)).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("intended-digest")]
    [Arguments("denied-success")]
    [Arguments("denied-material")]
    [Arguments("observer-denied")]
    [Arguments("observer-digest")]
    public async Task AllThreeIndependentReadsMustMatchExpectedAuthorityAndActualDigest(string fault)
    {
        var measured = Measurement([], []);
        RoleAdministrationEffects.ValidateReads(measured, ObservedCall.Accepted, new string('0', 64));
        measured = fault switch
        {
            "intended-digest" => measured with { Intended = measured.Intended with { Sha256 = new string('2', 64) } },
            "denied-success" => measured with { Denied = measured.Denied with { Status = ObservedCall.Accepted, Sha256 = new string('0', 64) } },
            "denied-material" => measured with { Denied = measured.Denied with { Sha256 = new string('0', 64) } },
            "observer-denied" => measured with { Observer = measured.Observer with { Status = ObservedCall.Rejected(SecretErrorCategory.Denied), Sha256 = null } },
            _ => measured with { Observer = measured.Observer with { Sha256 = new string('2', 64) } }
        };
        await Assert.That(() => RoleAdministrationEffects.ValidateReads(measured, ObservedCall.Accepted, new string('0', 64)))
            .Throws<NativeCaseFailureException>();
    }

    private static readonly Guid Subscription = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid AssignmentId = Guid.Parse("33333333-3333-3333-3333-333333333333");
    private static readonly Guid DefinitionId = Guid.Parse("44444444-4444-4444-4444-444444444444");
    private static readonly Guid PrincipalId = Guid.Parse("55555555-5555-5555-5555-555555555555");
    private static readonly Guid OtherId = Guid.Parse("66666666-6666-6666-6666-666666666666");
    private static VaultScope Vault() => new(new(new(Subscription), "owned-group"), "owned-vault");
    private static RoleAssignmentScope Scope() => new(Vault(), AssignmentId);
    private static RoleDefinitionScope Role() => new(new(Subscription), DefinitionId);

    [Test]
    [Arguments(true, false)]
    [Arguments(false, false)]
    [Arguments(true, true)]
    [Arguments(false, true)]
    public async Task MutationRequiresContrastingIndependentBaseline(bool create, bool transition)
    {
        string? state = create == transition ? null : AssignmentJson(AssignmentId);
        using var backend = new Backend((request, _) =>
        {
            if (request.Method == HttpMethod.Put)
            {
                state = AssignmentJson(AssignmentId);
                return Task.FromResult(Json(201, state));
            }
            if (request.Method == HttpMethod.Delete)
            {
                state = null;
                return Task.FromResult(Json(204, ""));
            }
            return Task.FromResult(state is null ? Json(404, Error("RoleAssignmentNotFound")) : Json(200, state));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        RoleAdministrationEffects.Assignment[] baseline = await MeasureAsync(observer);
        if (transition)
            RoleAdministrationEffects.ValidateBaseline(create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync",
                Scope(), PrincipalId, DefinitionId, baseline);
        else
            await Assert.That(() => RoleAdministrationEffects.ValidateBaseline(
                create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync", Scope(), PrincipalId, DefinitionId, baseline))
                .Throws<NativeCaseFailureException>();
        var client = new VaultAdministration(new Credential("administrative"), transport);
        RoleAssignmentScope scope = Scope();
        string operation = create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync";
        var receipt = client.PrepareReceipt(scope, create ?
            ManagementMutation.CreateRoleAssignment : ManagementMutation.DeleteRoleAssignment);
        if (create)
        {
            var outcome = await client.Roles.CreateRoleAssignmentAsync(scope, Role(), PrincipalId, receipt);
            await Assert.That(outcome.IsSuccess).IsTrue();
            RoleAdministrationEffects.MatchAssignment(outcome.Value, await MeasureAsync(observer));
        }
        else
            await Assert.That((await client.Roles.DeleteRoleAssignmentAsync(scope, receipt)).IsSuccess).IsTrue();
        ManagementAdmission.Receipt(receipt, "independent-effect");
        var measured = await MeasureAsync(observer);
        if (transition)
            RoleAdministrationEffects.ValidateMutation(operation, denied: false, Scope(), PrincipalId, DefinitionId, baseline, observed: measured);
        else
            await Assert.That(() => RoleAdministrationEffects.ValidateMutation(operation, denied: false, Scope(), PrincipalId,
                DefinitionId, baseline, observed: measured)).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments(true, "unchanged")]
    [Arguments(false, "unchanged")]
    [Arguments(true, "metadata")]
    [Arguments(false, "metadata")]
    [Arguments(true, "removed")]
    [Arguments(false, "added")]
    public async Task SuccessfulMutationPreservesUnrelatedAssignmentInventory(bool create, string collateral)
    {
        string? target = create ? null : AssignmentJson(AssignmentId);
        bool mutated = false;
        using var backend = new Backend((request, _) =>
        {
            if (request.Method == HttpMethod.Put)
            {
                target = AssignmentJson(AssignmentId);
                mutated = true;
                return Task.FromResult(Json(201, target));
            }
            if (request.Method == HttpMethod.Delete)
            {
                target = null;
                mutated = true;
                return Task.FromResult(Json(204, ""));
            }
            var rows = new List<string>();
            if (target is not null) rows.Add(target);
            if (!mutated || collateral != "removed")
                rows.Add(AssignmentJson(OtherId, mutated && collateral == "metadata" ? "changed" : "baseline"));
            if (mutated && collateral == "added") rows.Add(AssignmentJson(PrincipalId));
            return Task.FromResult(Json(200, """{"value":[""" + string.Join(",", rows) + "]}"));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var selected = new VaultAdministration(new Credential("administrative"), transport);
        var limits = new CollectionLimits(maximumPages: 1, maximumItems: 10, TimeSpan.FromSeconds(5));
        var before = await observer.Roles.ListRoleAssignmentsAsync(Vault(), limits);
        await Assert.That(before.IsSuccess).IsTrue();
        await Assert.That(before.Complete).IsTrue();

        var scope = Scope();
        var receipt = selected.PrepareReceipt(scope, create
            ? ManagementMutation.CreateRoleAssignment : ManagementMutation.DeleteRoleAssignment);
        ObservedCall status = create
            ? (await selected.Roles.CreateRoleAssignmentAsync(scope, Role(), PrincipalId, receipt)).ToObservation()
            : (await selected.Roles.DeleteRoleAssignmentAsync(scope, receipt)).ToObservation();
        await Assert.That(status).IsEqualTo(ObservedCall.Accepted);
        ManagementAdmission.Receipt(receipt, "independent-effect");
        var after = await observer.Roles.ListRoleAssignmentsAsync(Vault(), limits);
        await Assert.That(after.IsSuccess).IsTrue();
        await Assert.That(after.Complete).IsTrue();
        var baseline = before.Items.Select(Assignment).ToArray();
        var observed = after.Items.Select(Assignment).ToArray();

        if (collateral == "unchanged") Validate();
        else
        {
            var rejection = await Assert.That(Validate).Throws<NativeCaseFailureException>();
            await Assert.That(rejection!.Message).IsEqualTo("effect-mismatch");
        }

        void Validate() => RoleAdministrationEffects.ValidateMutation(
            create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync", denied: false,
            scope, PrincipalId, DefinitionId, baseline, observed);
    }

    [Test]
    [Arguments(true, false)]
    [Arguments(false, false)]
    [Arguments(true, true)]
    [Arguments(false, true)]
    public async Task DeniedMutationMustPreserveAssignmentMetadata(bool create, bool preserve)
    {
        string? state = create ? null : AssignmentJson(AssignmentId);
        using var backend = new Backend((request, _) =>
        {
            if (request.Method != HttpMethod.Get)
            {
                if (!preserve)
                    state = AssignmentJson(AssignmentId, description: "changed");
                return Task.FromResult(Json(403, Error("Forbidden")));
            }
            return Task.FromResult(state is null ? Json(404, Error("RoleAssignmentNotFound")) : Json(200, state));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var baseline = await MeasureAsync(observer);
        RoleAdministrationEffects.ValidateBaseline(create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync",
            Scope(), PrincipalId, DefinitionId, baseline);
        var client = new VaultAdministration(new Credential("denied"), transport);
        RoleAssignmentScope scope = Scope();
        string operation = create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync";
        var receipt = client.PrepareReceipt(scope, create ?
            ManagementMutation.CreateRoleAssignment : ManagementMutation.DeleteRoleAssignment);
        ObservedCall status = create
            ? (await client.Roles.CreateRoleAssignmentAsync(scope, Role(), PrincipalId, receipt)).ToObservation()
            : (await client.Roles.DeleteRoleAssignmentAsync(scope, receipt)).ToObservation();
        await Assert.That(status).IsEqualTo(ObservedCall.Rejected(SecretErrorCategory.Denied));
        ManagementAdmission.Receipt(receipt, "denied-authority");
        var measured = await MeasureAsync(observer);
        if (preserve)
            RoleAdministrationEffects.ValidateMutation(operation, denied: true, Scope(), PrincipalId, DefinitionId, baseline, observed: measured);
        else
            await Assert.That(() => RoleAdministrationEffects.ValidateMutation(operation, denied: true, Scope(), PrincipalId,
                DefinitionId, baseline, observed: measured)).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments(false, false, false)]
    [Arguments(true, false, false)]
    [Arguments(false, true, false)]
    [Arguments(true, true, false)]
    [Arguments(false, false, true)]
    [Arguments(true, false, true)]
    [Arguments(false, true, true)]
    [Arguments(true, true, true)]
    public async Task InventoryCannotSubstituteDuplicateIdentities(bool definitions, bool bounded, bool faithful)
    {
        string Row(Guid id) => definitions ? DefinitionJson(id) : AssignmentJson(id);
        using var backend = new Backend((request, _) =>
        {
            bool observer = request.Headers.Authorization?.Parameter == "observer";
            string rows = observer || faithful ? Row(AssignmentId) + "," + Row(OtherId) :
                Row(AssignmentId) + "," + Row(AssignmentId);
            if (bounded) rows += "," + Row(PrincipalId);
            return Task.FromResult(Json(200, """{"value":[""" + rows + "]}"));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var client = new VaultAdministration(new Credential("administrative"), transport);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var limits = new CollectionLimits(maximumPages: 1, maximumItems: bounded ? 2 : 10, TimeSpan.FromSeconds(5));
        RoleAdministrationEffects.Result result;
        RoleAdministrationEffects.Measurement measured;
        if (definitions)
        {
            var observed = await observer.Roles.ListRoleDefinitionsAsync(new(Subscription), new(maximumPages: 1, maximumItems: 10, TimeSpan.FromSeconds(5)));
            await Assert.That(observed.IsSuccess).IsTrue();
            var actual = await client.Roles.ListRoleDefinitionsAsync(new(Subscription), limits);
            result = new(actual.ToObservation(), Definitions: actual);
            measured = Measurement([], observed.Items.Select(Definition).ToArray());
        }
        else
        {
            var observed = await observer.Roles.ListRoleAssignmentsAsync(Vault(), new(maximumPages: 1, maximumItems: 10, TimeSpan.FromSeconds(5)));
            await Assert.That(observed.IsSuccess).IsTrue();
            var actual = await client.Roles.ListRoleAssignmentsAsync(Vault(), limits);
            result = new(actual.ToObservation(), Assignments: actual);
            measured = Measurement(observed.Items.Select(Assignment).ToArray(), []);
        }
        await Assert.That(result.Status).IsEqualTo(ObservedCall.Accepted);
        if (faithful)
            RoleAdministrationEffects.ValidateInventory(result, measured, limits.MaximumItems);
        else
            await Assert.That(() => RoleAdministrationEffects.ValidateInventory(result, measured, limits.MaximumItems))
                .Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task IndependentInventoryAlsoRejectsDuplicateIdentities(bool definitions)
    {
        string row = definitions ? DefinitionJson(AssignmentId) : AssignmentJson(AssignmentId);
        using var backend = new Backend((request, _) => Task.FromResult(Json(200,
            """{"value":[""" + row + (request.Headers.Authorization?.Parameter == "observer" ? "," + row : "") + "]}")));
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var selected = new VaultAdministration(new Credential("administrative"), transport);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var limits = new CollectionLimits(maximumPages: 1, maximumItems: 10, TimeSpan.FromSeconds(5));
        RoleAdministrationEffects.Result result;
        RoleAdministrationEffects.Measurement measured;
        if (definitions)
        {
            var actual = await selected.Roles.ListRoleDefinitionsAsync(new(Subscription), limits);
            var independent = await observer.Roles.ListRoleDefinitionsAsync(new(Subscription), limits);
            await Assert.That(independent.IsSuccess).IsTrue();
            result = new(actual.ToObservation(), Definitions: actual);
            measured = Measurement([], independent.Items.Select(Definition).ToArray());
        }
        else
        {
            var actual = await selected.Roles.ListRoleAssignmentsAsync(Vault(), limits);
            var independent = await observer.Roles.ListRoleAssignmentsAsync(Vault(), limits);
            await Assert.That(independent.IsSuccess).IsTrue();
            result = new(actual.ToObservation(), Assignments: actual);
            measured = Measurement(independent.Items.Select(Assignment).ToArray(), []);
        }
        await Assert.That(result.Status).IsEqualTo(ObservedCall.Accepted);
        await Assert.That(() => RoleAdministrationEffects.ValidateInventory(result, measured, 10))
            .Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task MissingBaselineFieldsNeverProveAbsence()
    {
        var measured = Measurement([], []);
        RoleAdministrationEffects.ValidateTargetMeasurement(measured, Scope());
        foreach (string property in new[] { "targetPresent", "assignmentsComplete", "assignments" })
        {
            var json = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(measured, ManagementAdmission.Json))!;
            json.AsObject().Remove(property);
            using var backend = new Backend((_, _) => Task.FromResult(Json(200, json.ToJsonString())));
            using var observer = new OwnedManagementObserver(new(new("https://observer.invalid/"), "offline",
                TimeSpan.FromSeconds(5)), backend);
            await Assert.That(async () =>
            {
                var incomplete = await observer.PostAsync<ObserveLease, RoleAdministrationEffects.Measurement>("role/observe",
                    new(measured.LeaseId, measured.Nonce, "assignment-baseline-before-dispatch"), CancellationToken.None);
                RoleAdministrationEffects.ValidateTargetMeasurement(incomplete, Scope());
            })
                .Throws<NativeCaseFailureException>();
        }
        await Assert.That(() => RoleAdministrationEffects.ValidateBaseline("CreateRoleAssignmentAsync",
            Scope(), PrincipalId, DefinitionId, null)).Throws<NativeCaseFailureException>();
        await Assert.That(() => RoleAdministrationEffects.ValidateTargetMeasurement(measured with { TargetPresent = true },
            Scope())).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("principal")]
    [Arguments("definition")]
    [Arguments("principal-type")]
    [Arguments("description")]
    [Arguments("condition")]
    [Arguments("condition-version")]
    [Arguments("collateral")]
    public async Task DenialPreservesEveryIndependentlyMeasuredAssignmentField(string change)
    {
        bool mutated = false;
        string Rows()
        {
            string selected = AssignmentJson(AssignmentId);
            string collateral = AssignmentJson(OtherId);
            if (mutated)
            {
                var node = System.Text.Json.Nodes.JsonNode.Parse(change == "collateral" ? collateral : selected)!;
                var properties = node["properties"]!;
                switch (change)
                {
                    case "principal": properties["principalId"] = OtherId.ToString("D"); break;
                    case "definition":
                        properties["roleDefinitionId"] = $"/subscriptions/{Subscription:D}/providers/Microsoft.Authorization/roleDefinitions/{OtherId:D}";
                        break;
                    case "principal-type": properties["principalType"] = "User"; break;
                    case "condition": properties["condition"] = "changed"; break;
                    case "condition-version": properties["conditionVersion"] = "2.0"; break;
                    default: properties["description"] = "changed"; break;
                }
                if (change == "collateral") collateral = node.ToJsonString();
                else selected = node.ToJsonString();
            }
            return """{"value":[""" + selected + "," + collateral + "]}";
        }
        using var backend = new Backend((request, _) =>
        {
            if (request.Method == HttpMethod.Delete)
            {
                mutated = true;
                return Task.FromResult(Json(403, Error("Forbidden")));
            }
            return Task.FromResult(Json(200, Rows()));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var limits = new CollectionLimits(maximumPages: 1, maximumItems: 10, TimeSpan.FromSeconds(5));
        var before = await observer.Roles.ListRoleAssignmentsAsync(Vault(), limits);
        await Assert.That(before.IsSuccess).IsTrue();
        var baseline = before.Items.Select(Assignment).ToArray();
        RoleAdministrationEffects.ValidateBaseline("DeleteRoleAssignmentAsync", Scope(), PrincipalId, DefinitionId, baseline);
        var selected = new VaultAdministration(new Credential("denied"), transport);
        var scope = Scope();
        var receipt = selected.PrepareReceipt(scope, ManagementMutation.DeleteRoleAssignment);
        await Assert.That((await selected.Roles.DeleteRoleAssignmentAsync(scope, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        var after = await observer.Roles.ListRoleAssignmentsAsync(Vault(), limits);
        await Assert.That(after.IsSuccess).IsTrue();
        await Assert.That(() => RoleAdministrationEffects.ValidateMutation("DeleteRoleAssignmentAsync", denied: true, scope,
            PrincipalId, DefinitionId, baseline, observed: after.Items.Select(Assignment).ToArray())).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments(true, "lost-response-no-replay")]
    [Arguments(false, "lost-response-no-replay")]
    [Arguments(true, "cancellation-boundary")]
    [Arguments(false, "cancellation-boundary")]
    public async Task UncertainMutationStillRequiresIndependentTransition(bool create, string @case)
    {
        string? state = create ? null : AssignmentJson(AssignmentId);
        using var backend = new Backend((request, _) =>
        {
            if (request.Method == HttpMethod.Put)
            {
                state = AssignmentJson(AssignmentId);
                return Task.FromResult(Json(201, state));
            }
            if (request.Method == HttpMethod.Delete)
            {
                state = null;
                return Task.FromResult(Json(204, ""));
            }
            return Task.FromResult(state is null ? Json(404, Error("RoleAssignmentNotFound")) : Json(200, state));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var observer = new VaultAdministration(new Credential("observer"), transport);
        var baseline = await MeasureAsync(observer);
        string operation = create ? "CreateRoleAssignmentAsync" : "DeleteRoleAssignmentAsync";
        RoleAdministrationEffects.ValidateBaseline(operation, Scope(), PrincipalId, DefinitionId, baseline);
        using var cancellation = new CancellationTokenSource();
        var boundary = new ManagementBoundaryTransport(transport, @case, cancellation);
        Task subscribed = boundary.ResponseReceived;
        var client = new VaultAdministration(new Credential("administrative"), boundary);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, create ?
            ManagementMutation.CreateRoleAssignment : ManagementMutation.DeleteRoleAssignment);
        ObservedCall? status = null;
        bool canceled = false;
        try
        {
            status = create
                ? (await client.Roles.CreateRoleAssignmentAsync(scope, Role(), PrincipalId, receipt, cancellation.Token)).ToObservation()
                : (await client.Roles.DeleteRoleAssignmentAsync(scope, receipt, cancellation.Token)).ToObservation();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { canceled = true; }
        await subscribed.WaitAsync(TimeSpan.FromSeconds(5));
        if (@case == "lost-response-no-replay")
            await Assert.That(status).IsEqualTo(ObservedCall.Rejected(SecretErrorCategory.Unknown));
        else
            await Assert.That(canceled).IsTrue();
        ManagementAdmission.Receipt(receipt, @case);
        RoleAdministrationEffects.ValidateMutation(operation, denied: false, scope, PrincipalId, DefinitionId,
            baseline, observed: await MeasureAsync(observer));
    }

    [Test]
    public async Task DefinitionPermissionsMustMatchWithMultiplicity()
    {
        using var backend = new Backend((_, _) => Task.FromResult(Json(200,
            DefinitionJson(DefinitionId, """{"actions":["read"],"notActions":[],"dataActions":[],"notDataActions":[]},{"actions":["read"],"notActions":[],"dataActions":[],"notDataActions":[]}"""))));
        using var http = new HttpClient(backend);
        var outcome = await new VaultAdministration(new Credential(), new HttpClientTransport(http)).Roles.GetRoleDefinitionAsync(Role());
        await Assert.That(outcome.IsSuccess).IsTrue();
        var correct = Definition(outcome.Value);
        RoleAdministrationEffects.ValidateInventory(new(ObservedCall.Accepted,
            Definitions: new([outcome.Value], complete: true, null)), Measurement([], [correct]), 10);
        var changed = correct with { Permissions = [correct.Permissions[0], new(Actions: ["write"], NotActions: [], DataActions: [], NotDataActions: [])] };
        await Assert.That(() => RoleAdministrationEffects.ValidateInventory(new(ObservedCall.Accepted,
            Definitions: new([outcome.Value], complete: true, null)), Measurement([], [changed]), 10))
            .Throws<NativeCaseFailureException>();
    }

    private static async Task<RoleAdministrationEffects.Assignment[]> MeasureAsync(VaultAdministration observer)
    {
        var result = await observer.Roles.GetRoleAssignmentAsync(Scope());
        if (result.Error?.Category == SecretErrorCategory.Absent) return [];
        await Assert.That(result.IsSuccess).IsTrue();
        return [Assignment(result.Value)];
    }

    private static RoleAdministrationEffects.Assignment Assignment(RoleAssignmentObservation value) =>
        new(value.Scope.AssignmentId, RoleAdministrationEffects.ParentId(value.Scope.Parent), value.Definition.DefinitionId,
            value.PrincipalId, value.PrincipalType, value.Description, value.Condition, value.ConditionVersion);
    private static RoleAdministrationEffects.Definition Definition(RoleDefinitionObservation value) =>
        new(value.Scope.DefinitionId, value.Name, value.Description, value.RoleType, value.AssignableScopes.ToArray(),
            value.Permissions.Select(p => new RoleAdministrationEffects.Permission(Actions: p.Actions.ToArray(), NotActions: p.NotActions.ToArray(),
                DataActions: p.DataActions.ToArray(), NotDataActions: p.NotDataActions.ToArray())).ToArray());
    private static RoleAdministrationEffects.Measurement Measurement(RoleAdministrationEffects.Assignment[] assignments,
        RoleAdministrationEffects.Definition[] definitions)
    {
        Guid nonce = Guid.NewGuid();
        var observedAt = new DateTimeOffset(year: 2026, month: 10, day: 14, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        return new(LeaseId: Guid.NewGuid(), nonce, new(nonce, Scope: "scope", Operation: "operation", Variant: "variant", Case: "case"),
            "observer", StartedAt: observedAt, observedAt,
            Guid.NewGuid(), 1, RoleAdministrationCollector.Phase.After,
            new(VaultResourceId: Vault().ExportResourceId(), TargetParentResourceId: Vault().ExportResourceId(), AssignmentId, DefinitionId, SecretName: "canary", SecretVersion: new string('1', 32)),
            assignments, definitions, Intended: new(ObservedCall.Accepted, Sha256: new string('0', 64), NativeRequestId: "intended-native", Complete: true),
            Denied: new(ObservedCall.Rejected(SecretErrorCategory.Denied), null, NativeRequestId: "denied-native", Complete: true),
            Observer: new(ObservedCall.Accepted, Sha256: new string('0', 64), NativeRequestId: "observer-native", Complete: true),
            TargetPresent: assignments.Any(a => a.Id == AssignmentId), AssignmentsComplete: true, DefinitionsComplete: true);
    }
    private static string AssignmentJson(Guid id, string description = "baseline") =>
        $$$"""{"id":"{{{Vault().ExportResourceId()}}}/providers/Microsoft.Authorization/roleAssignments/{{{id:D}}}","name":"{{{id:D}}}","type":"Microsoft.Authorization/roleAssignments","properties":{"scope":"{{{Vault().ExportResourceId()}}}","roleDefinitionId":"/subscriptions/{{{Subscription:D}}}/providers/Microsoft.Authorization/roleDefinitions/{{{DefinitionId:D}}}","principalId":"{{{PrincipalId:D}}}","principalType":"ServicePrincipal","description":"{{{description}}}"}}""";
    private static string DefinitionJson(Guid id, string permissions = """{"actions":["read"],"notActions":[],"dataActions":[],"notDataActions":[]}""") =>
        $$$"""{"id":"/subscriptions/{{{Subscription:D}}}/providers/Microsoft.Authorization/roleDefinitions/{{{id:D}}}","name":"{{{id:D}}}","type":"Microsoft.Authorization/roleDefinitions","properties":{"roleName":"owned-role","description":"baseline","type":"CustomRole","assignableScopes":["/subscriptions/{{{Subscription:D}}}"],"permissions":[{{{permissions}}}]}}""";
    private static string Error(string code) => $$$"""{"error":{"code":"{{{code}}}","message":"withheld"}}""";
    private static HttpResponseMessage Json(int status, string body) =>
        new((HttpStatusCode)status) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };
    private sealed class Backend(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
    private sealed class Credential(string token = "observer") : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.MaxValue);
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(context, cancellationToken));
    }
}
