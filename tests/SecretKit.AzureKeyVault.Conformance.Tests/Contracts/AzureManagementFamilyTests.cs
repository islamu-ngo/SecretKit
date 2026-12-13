using System.Net;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using SecretKit.TestFixtures;
using Notification = SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management.NotificationAdministrationEffects;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureManagementFamilyTests
{
    [Test]
    [Arguments("vault")]
    [Arguments("notification")]
    [Arguments("attribute")]
    public async Task MissingBaselineMetadataCannotBecomeDefaultObservedValues(string kind)
    {
        await Assert.That(() =>
        {
            _ = kind switch
            {
                "vault" => (object?)JsonSerializer.Deserialize<VaultAdministrationEffects.Configuration>(
                    """{"location":"westus","tenantId":"11111111-1111-1111-1111-111111111111","sku":"Standard","purgeProtection":false,"retentionDays":7,"publicNetworkAccess":true,"policies":[]}""",
                    ManagementAdmission.Json),
                "notification" => JsonSerializer.Deserialize<NotificationAdministrationEffects.Configuration>(
                    """{"endpointUrl":"https://owned.invalid","events":[]}""", ManagementAdmission.Json),
                _ => JsonSerializer.Deserialize<NotificationAdministrationEffects.Attribute>(
                    """{"name":"owned","kind":"Static","value":"owned"}""", ManagementAdmission.Json)
            };
        }).Throws<JsonException>();
    }

    private const string Subscription = "11111111-1111-1111-1111-111111111111";
    private const string Tenant = "22222222-2222-2222-2222-222222222222";
    private static VaultScope Vault() => new(new(new(Guid.Parse(Subscription)), "owned-group"), "owned-vault");
    private static string VaultJson(bool rbac) =>
        $$$"""{"id":"{{{Vault().ExportResourceId()}}}","name":"owned-vault","type":"Microsoft.KeyVault/vaults","location":"eastus","properties":{"tenantId":"{{{Tenant}}}","sku":{"family":"A","name":"standard"},"accessPolicies":[],"enableRbacAuthorization":{{{(rbac ? "true" : "false")}}},"enablePurgeProtection":false,"softDeleteRetentionInDays":7,"provisioningState":"Succeeded"}}""";

    [Test]
    public async Task ExactInventoryRegistersAllManagementCasesButMissingInputsNeverPass()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllBytesAsync(
            Path.Combine(root, "docs/internal/releases/admission/azure-key-vault.json")));
        var definitions = new List<NativeCaseDefinition>();
        foreach (JsonElement operation in inventory.RootElement.GetProperty("operations").EnumerateArray())
        {
            string id = operation.GetProperty("id").GetString()!;
            if (!id.StartsWith("a.management.", StringComparison.Ordinal)) continue;
            foreach (JsonElement variant in operation.GetProperty("variants").EnumerateArray())
                foreach (JsonElement @case in operation.GetProperty("requiredCases").EnumerateArray())
                    definitions.Add(new(new()
                    {
                        Provider = "AzureKeyVault",
                        Operation = id,
                        Variant = variant.GetString()!,
                        Scope = "offline-scope",
                        Case = @case.GetString()!
                    },
                        operation.GetProperty("member").GetString()!));
        }
        using JsonDocument settings = JsonDocument.Parse("""
            {"vaultUri":"https://owned-vault.vault.azure.net",
             "setup":{"token":"setup-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "runtime":{"token":"runtime-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "denied":{"token":"denied-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "administrative":{"token":"administrative-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "observer":{"token":"observer-offline","expiresAt":"2099-01-01T00:00:00Z"},"families":{}}
            """);
        using OwnedAzureEnvironment env = OwnedAzureEnvironment.Create(settings.RootElement);
        var registry = new NativeCaseRegistry();
        AzureManagementFamilies.Register(registry, env, definitions);
        await Assert.That(definitions.Select(d => d.Key.Operation).Distinct().Count()).IsEqualTo(34);
        await Assert.That(definitions.Count).IsEqualTo(773);
        foreach (var operation in definitions.GroupBy(d => d.Key.Operation))
        {
            int missing = operation.Count(d => registry.Find(d.Key) is null);
            if (missing != 0)
                throw new InvalidOperationException($"Unregistered management cases: {operation.Key} ({missing}).");
        }
        IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, definitions, CancellationToken.None);
        // Registered rows without an enrolled producer must refuse before
        // consulting fixture input. Other rows still diagnose missing input.
        var notificationOperations = Notification.Members.Select(member => member.Operation).ToHashSet(StringComparer.Ordinal);
        foreach (var group in results.Where(r => r.Passed || r.EffectObserved || r.ReasonCode !=
            (notificationOperations.Contains(r.Operation) ||
             r.Operation.StartsWith("a.management.AuditDiagnostics.", StringComparison.Ordinal) &&
                (r.Variant.EndsWith(".us-government", StringComparison.Ordinal) ||
                    r.Variant.EndsWith(".china", StringComparison.Ordinal)) ? "missing-prerequisite" : "missing-input"))
            .GroupBy(r => (r.Operation, r.ReasonCode)))
            throw new InvalidOperationException($"Unexpected no-input result: {group.Key.Operation} ({group.Key.ReasonCode}, {group.Count()}).");
    }

    [Test]
    public async Task MismatchedMemberAndUnknownVariantAreRejectedBeforeExecution()
    {
        var expected = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.management.ManagementOperation.CheckStatusAsync",
            Variant = "status.Succeeded",
            Scope = "offline",
            Case = "selected-contract"
        }, "wrong-member");
        await Assert.That(() => ManagementAdmission.Register(new(), null!, [expected], ManagementOperationEffects.Members,
            (_, _, _) => throw new InvalidOperationException())).Throws<InvalidOperationException>();
        expected = expected with
        {
            Member = ManagementOperationEffects.Members[0].Member,
            Key = expected.Key with { Variant = "status.fabricated" }
        };
        await Assert.That(() => ManagementAdmission.Register(new(), null!, [expected], ManagementOperationEffects.Members,
            (_, _, _) => throw new InvalidOperationException())).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("lost-response-no-replay")]
    [Arguments("cancellation-boundary")]
    public async Task ResponseBoundaryRetainsUncertaintyAndIndependentSdkState(string @case)
    {
        bool rbac = false;
        using var backend = new Backend(async (request, token) =>
        {
            if (request.Method == HttpMethod.Patch)
            {
                if (rbac) throw new InvalidOperationException("offline-mutation-replayed");
                using var payload = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
                rbac = payload.RootElement.GetProperty("properties").GetProperty("enableRbacAuthorization").GetBoolean();
            }
            return Json(200, VaultJson(rbac));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        using var cancellation = new CancellationTokenSource();
        var boundary = new ManagementBoundaryTransport(transport, @case, cancellation);
        Task subscribed = boundary.ResponseReceived;
        var client = new VaultAdministration(new OfflineCredential(), boundary);
        VaultScope scope = Vault();
        ManagementReceipt receipt = client.PrepareReceipt(scope, ManagementMutation.UpdateVault);
        SecretOutcome<VaultObservation>? outcome = null;
        bool canceled = false;
        try { outcome = await client.Vaults.UpdateSettingsAsync(scope, new(authorization: VaultAuthorization.Rbac), receipt, cancellation.Token); }
        catch (OperationCanceledException) { canceled = true; }
        await subscribed.WaitAsync(TimeSpan.FromSeconds(5));
        if (@case == "lost-response-no-replay")
            await Assert.That(outcome!.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        else
            await Assert.That(canceled).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        var observer = new VaultAdministration(new OfflineCredential(), transport);
        SecretOutcome<VaultObservation> measured = await observer.Vaults.GetVaultAsync(Vault());
        await Assert.That(measured.IsSuccess).IsTrue();
        await Assert.That(measured.Value.EnableRbacAuthorization).IsTrue();
        await Assert.That((await client.Vaults.UpdateSettingsAsync(scope, new(authorization: VaultAuthorization.Rbac), receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task DeniedMutationCannotChangeIndependentState()
    {
        bool rbac = false;
        using var backend = new Backend((request, _) =>
        {
            if (request.Headers.Authorization?.Parameter == "denied")
                return Task.FromResult(Json(403, """{"error":{"code":"Forbidden","message":"withheld"}}"""));
            return Task.FromResult(Json(200, VaultJson(rbac)));
        });
        using var http = new HttpClient(backend);
        var transport = new HttpClientTransport(http);
        var client = new VaultAdministration(new OfflineCredential("denied"), transport);
        VaultScope scope = Vault();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.UpdateVault);
        var result = await client.Vaults.UpdateSettingsAsync(scope, new(authorization: VaultAuthorization.Rbac), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        var observed = await new VaultAdministration(new OfflineCredential(), transport).Vaults.GetVaultAsync(Vault());
        await Assert.That(observed.Value.EnableRbacAuthorization).IsFalse();
    }

    [Test]
    public async Task VaultAudienceCannotBeSilentlyUsedForArm()
    {
        var token = new AudienceToken("offline", DateTimeOffset.MaxValue, "https://vault.azure.net/.default");
        await Assert.That(() => SelectedAudienceCredential.ForArm(token)).Throws<NativeCaseFailureException>();
        using var credential = new SelectedAudienceCredential(token);
        await Assert.That(() => credential.GetToken(new TokenRequestContext(["https://management.azure.com/.default"]),
            CancellationToken.None)).Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task EmptyCollectionsAndSubstitutedPoliciesCannotProveEffects()
    {
        await Assert.That(() => VaultAdministrationEffects.MatchCollection(selected: [], observed: ["owned"], 10, complete: true))
            .Throws<NativeCaseFailureException>();
        var selected = new VaultAdministrationEffects.Policy(TenantId: Guid.Parse(Tenant), PrincipalId: Guid.Parse(Subscription),
            [SecretPermission.Get], null);
        var substituted = selected with { Permissions = [SecretPermission.Set] };
        await Assert.That(VaultAdministrationEffects.SamePolicies(a: [selected], b: [substituted])).IsFalse();
        await Assert.That(() => VaultAdministrationEffects.Patch("purgeProtection.false.rejected"))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ActualAuditSdkScopeAndPartialRowsRemainExplicit(bool partial)
    {
        DateTimeOffset start = new(year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        string error = partial ? ""","error":{"code":"PartialError","message":"withheld","details":[{"code":"LimitsExceeded","message":"withheld"}]}""" : "";
        string body = $$$"""{"tables":[{"name":"PrimaryResult","columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"OperationName","type":"string"},{"name":"ResultType","type":"string"},{"name":"_ResourceId","type":"string"},{"name":"Category","type":"string"}],"rows":[["2026-01-01T00:00:00Z","SecretGet","Success","{{{Vault().ExportResourceId()}}}","AuditEvent"]]}]{{{error}}}}""";
        using var backend = new Backend((_, _) => Task.FromResult(Json(200, body)));
        using var http = new HttpClient(backend);
        using var credential = new SelectedAudienceCredential(new("offline-monitoring", DateTimeOffset.MaxValue,
            AuditDiagnosticsEffects.PublicMonitoringScope));
        var result = await new AuditDiagnostics(credential, new HttpClientTransport(http))
            .QueryAsync(new(Vault(), start, end: start.AddHours(1)));
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Events.Count).IsEqualTo(1);
        AuditDiagnosticsEffects.ValidateResult(result, partial ? "result.partial-failure" : "result.complete");
        await Assert.That(() => AuditDiagnosticsEffects.ValidateResult(result,
            partial ? "result.complete" : "result.partial-failure")).Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task RoleSdkMetadataMustMatchIndependentPrincipalAndScope()
    {
        Guid assignmentId = Guid.Parse("33333333-3333-3333-3333-333333333333");
        Guid definitionId = Guid.Parse("44444444-4444-4444-4444-444444444444");
        Guid principalId = Guid.Parse("55555555-5555-5555-5555-555555555555");
        string id = Vault().ExportResourceId();
        string body = $$$"""{"id":"{{{id}}}/providers/Microsoft.Authorization/roleAssignments/{{{assignmentId:D}}}","name":"{{{assignmentId:D}}}","type":"Microsoft.Authorization/roleAssignments","properties":{"scope":"{{{id}}}","roleDefinitionId":"/subscriptions/{{{Subscription}}}/providers/Microsoft.Authorization/roleDefinitions/{{{definitionId:D}}}","principalId":"{{{principalId:D}}}","principalType":"ServicePrincipal"}}""";
        using var backend = new Backend((_, _) => Task.FromResult(Json(200, body)));
        using var http = new HttpClient(backend);
        var client = new VaultAdministration(new OfflineCredential(), new HttpClientTransport(http));
        var result = await client.Roles.GetRoleAssignmentAsync(new(Vault(), assignmentId));
        await Assert.That(result.IsSuccess).IsTrue();
        var observed = new RoleAdministrationEffects.Assignment(assignmentId, id, definitionId, principalId,
            PrincipalType: "ServicePrincipal", Description: null, Condition: null, ConditionVersion: null);
        RoleAdministrationEffects.MatchAssignment(result.Value, [observed]);
        await Assert.That(() => RoleAdministrationEffects.MatchAssignment(result.Value,
            [observed with { PrincipalId = Guid.Parse(Tenant) }])).Throws<NativeCaseFailureException>();
        await Assert.That(() => RoleAdministrationEffects.MatchAssignment(result.Value,
            [observed with { ParentResourceId = "/subscriptions/" + Subscription }])).Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task WebhookAcknowledgementsCannotReplaceCorrelatedDelivery()
    {
        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2025-02-15", DateTimeOffset.UtcNow, [Vault().ExportResourceId()]);
        var configuration = new NotificationAdministrationEffects.Configuration("https://observer.invalid/hook",
            [VaultNotificationEvent.SecretNewVersionCreated], []);
        var lease = new NotificationAdministrationEffects.Lease(facts, VaultName: "owned-vault", NotificationName: "owned-notification",
            configuration, NotificationDestinationKind.WebHook, EventCorrelation: "selected", WrongEventCorrelation: "wrong", RuntimeSecretName: "owned-secret");
        var measured = new NotificationAdministrationEffects.Measurement(facts.LeaseId, facts.Nonce, SubscriptionId: Guid.NewGuid(),
            "observer", ObservedAt: facts.PreparedAt, FilterWindowClosedAt: facts.PreparedAt, [], [], [], RejectedCorrelations: ["wrong"], NativeTriggerRequestIds: ["selected-native", "wrong-native"], [],
            [new(EventId: "excluded-event", Correlation: "wrong", SubscriptionName: "owned-notification", VaultResourceId: Vault().ExportResourceId(),
                VaultNotificationEvent.SecretExpired, "wrong-native", facts.PreparedAt,
                NotificationAdministrationEffects.ExclusionKind.FilterNotMatched)]);
        var attempts = new Dictionary<string, NotificationAdministrationEffects.TriggerAttempt>(StringComparer.Ordinal)
        {
            ["wrong-native"] = new(NativeRequestId: "wrong-native", Correlation: "wrong", VaultNotificationEvent.SecretExpired),
            ["selected-native"] = new(NativeRequestId: "selected-native", Correlation: "selected", VaultNotificationEvent.SecretNewVersionCreated)
        };
        await Assert.That(() => NotificationAdministrationEffects.ValidateDeliveries(measured, lease, Vault(),
            configuration, attempts, facts.PreparedAt, null, deleted: false)).Throws<NativeCaseFailureException>();
        var wrong = new NotificationAdministrationEffects.Delivery(EventId: "native-event", Correlation: "foreign", SubscriptionName: "owned-notification", VaultResourceId: Vault().ExportResourceId(),
            VaultNotificationEvent.SecretNewVersionCreated, facts.PreparedAt, []);
        await Assert.That(() => NotificationAdministrationEffects.ValidateDeliveries(measured with { Deliveries = [wrong] },
            lease, Vault(), configuration, attempts, facts.PreparedAt, null, deleted: false)).Throws<NativeCaseFailureException>();
        NotificationAdministrationEffects.ValidateDeliveries(measured with { Deliveries = [wrong with { Correlation = "selected" }] },
            lease, Vault(), configuration, attempts, facts.PreparedAt, null, deleted: false);
    }

    [Test]
    [Arguments("distinct", true)]
    [Arguments("retry", true)]
    [Arguments("conflicting-types", false)]
    public async Task WebhookEvidenceCannotReuseAnEventIdForDifferentTypes(string identity, bool accepted)
    {
        var vault = Vault();
        string vaultId = vault.ExportResourceId();
        var armed = new DateTimeOffset(year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2025-02-15", armed, [vaultId]);
        var configuration = new Notification.Configuration("https://observer.invalid/hook",
            [VaultNotificationEvent.SecretNewVersionCreated, VaultNotificationEvent.SecretNearExpiry], []);
        var lease = new Notification.Lease(facts, VaultName: "owned-vault", NotificationName: "owned-notification",
            configuration, NotificationDestinationKind.WebHook, EventCorrelation: "selected", WrongEventCorrelation: "wrong", RuntimeSecretName: "owned-secret");
        var attempts = new Dictionary<string, Notification.TriggerAttempt>(StringComparer.Ordinal)
        {
            ["create-native"] = new(NativeRequestId: "create-native", Correlation: "selected", VaultNotificationEvent.SecretNewVersionCreated),
            ["expiry-native"] = new(NativeRequestId: "expiry-native", Correlation: "selected", VaultNotificationEvent.SecretNearExpiry),
            ["wrong-native"] = new(NativeRequestId: "wrong-native", Correlation: "wrong", VaultNotificationEvent.SecretExpired)
        };
        var created = new Notification.Delivery(EventId: "created", Correlation: "selected", SubscriptionName: lease.NotificationName, VaultResourceId: vaultId,
            VaultNotificationEvent.SecretNewVersionCreated, armed.AddSeconds(1), []);
        var expiry = new Notification.Delivery(EventId: identity == "conflicting-types" ? created.EventId : "near-expiry",
            Correlation: "selected", SubscriptionName: lease.NotificationName, VaultResourceId: vaultId, VaultNotificationEvent.SecretNearExpiry, armed.AddSeconds(2), []);
        Notification.Delivery[] deliveries = identity == "retry"
            ? [created, created with { ReceivedAt = armed.AddSeconds(3) }, expiry]
            : [created, expiry];
        var measured = new Notification.Measurement(facts.LeaseId, facts.Nonce, SubscriptionId: Guid.NewGuid(), "observer",
            ObservedAt: armed.AddSeconds(4), FilterWindowClosedAt: armed.AddSeconds(4), [], [], deliveries, RejectedCorrelations: ["wrong"], NativeTriggerRequestIds: [.. attempts.Keys], [],
            [new(EventId: "filtered", Correlation: "wrong", SubscriptionName: lease.NotificationName, VaultResourceId: vaultId,
                VaultNotificationEvent.SecretExpired, "wrong-native", armed.AddSeconds(1),
                Notification.ExclusionKind.FilterNotMatched)]);

        if (accepted)
            Validate();
        else
        {
            var rejection = await Assert.That(Validate).Throws<NativeCaseFailureException>();
            await Assert.That(rejection!.Message).IsEqualTo("effect-mismatch");
        }

        void Validate() =>
            Notification.ValidateDeliveries(measured, lease, vault, configuration, attempts, armed, null, deleted: false);
    }

    [Test]
    public async Task RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent()
    {
        var vault = Vault();
        var now = DateTimeOffset.UtcNow;
        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2025-02-15", now, [vault.ExportResourceId()]);
        var configuration = new NotificationAdministrationEffects.Configuration("https://observer.invalid/hook",
            [VaultNotificationEvent.SecretNewVersionCreated, VaultNotificationEvent.SecretNearExpiry], []);
        var lease = new NotificationAdministrationEffects.Lease(facts, VaultName: "owned-vault", NotificationName: "owned-notification",
            configuration, NotificationDestinationKind.WebHook, EventCorrelation: "selected", WrongEventCorrelation: "wrong", RuntimeSecretName: "owned-secret");
        var attempts = new Dictionary<string, NotificationAdministrationEffects.TriggerAttempt>(StringComparer.Ordinal)
        {
            ["wrong-native"] = new(NativeRequestId: "wrong-native", Correlation: "wrong", VaultNotificationEvent.SecretExpired),
            ["create-native"] = new(NativeRequestId: "create-native", Correlation: "selected", VaultNotificationEvent.SecretNewVersionCreated),
            ["expiry-native"] = new(NativeRequestId: "expiry-native", Correlation: "selected", VaultNotificationEvent.SecretNearExpiry)
        };
        var firstRemoval = Exclusion(id: "created", requestId: "create-native", NotificationAdministrationEffects.ExclusionKind.SubscriptionRemoved);
        var secondRemoval = Exclusion(id: "expiry", requestId: "expiry-native", NotificationAdministrationEffects.ExclusionKind.SubscriptionRemoved);
        var measured = new NotificationAdministrationEffects.Measurement(facts.LeaseId, facts.Nonce, SubscriptionId: Guid.NewGuid(),
            "observer", ObservedAt: now, FilterWindowClosedAt: now, [], [], [], RejectedCorrelations: ["wrong", "selected"], NativeTriggerRequestIds: [.. attempts.Keys], [],
            [Exclusion(id: "filtered", requestId: "wrong-native", NotificationAdministrationEffects.ExclusionKind.FilterNotMatched), firstRemoval]);

        await Assert.That(() => Validate(measured)).Throws<NativeCaseFailureException>();
        Validate(measured with { Exclusions = [.. measured.Exclusions, secondRemoval] });

        void Validate(NotificationAdministrationEffects.Measurement value) =>
            NotificationAdministrationEffects.ValidateDeliveries(value, lease, vault, configuration, attempts, now, null, deleted: true);

        NotificationAdministrationEffects.ExcludedDelivery Exclusion(string id, string requestId, NotificationAdministrationEffects.ExclusionKind kind)
        {
            var attempt = attempts[requestId];
            return new(EventId: id, attempt.Correlation, SubscriptionName: lease.NotificationName, VaultResourceId: vault.ExportResourceId(), attempt.EventType, requestId, now, kind);
        }
    }

    [Test]
    public async Task CleanupRequiresEveryOwnedResourceIndependentlyAbsent()
    {
        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2026-02-01", DateTimeOffset.UtcNow, [Vault().ExportResourceId()]);
        var measurement = new CleanupMeasurement(facts.LeaseId, facts.Nonce, facts.PreparedAt,
            facts.ObserverIdentity, AbsentResourceIds: [], RemainingResourceIds: facts.OwnedResourceIds);
        using var backend = new Backend((_, _) => Task.FromResult(Json(200,
            JsonSerializer.Serialize(measurement, ManagementAdmission.Json))));
        using var observer = new OwnedManagementObserver(new(new("https://observer.invalid/"), "offline",
            TimeSpan.FromSeconds(5)), backend);
        var probe = new NativeCaseProbe();
        probe.Contract(matched: true, NativeFailure.ContractMismatch);
        probe.Effect(NativeObservation.Matched);
        await Assert.That(async () => await observer.CleanupAsync(facts, probe)).Throws<NativeCaseFailureException>();
        await Assert.That(probe.Result(new()
        {
            Provider = "AzureKeyVault",
            Operation = "operation",
            Variant = "variant",
            Scope = "offline",
            Case = "independent-effect"
        }).ReasonCode)
            .IsEqualTo("cleanup-incomplete");
    }

    [Test]
    [Arguments(SecretErrorCategory.Denied)]
    [Arguments(null)]
    public async Task FailedPermissionReadAssertionStillDisposesReturnedMaterial(SecretErrorCategory? expectedCategory)
    {
        using var material = SecretMaterial.FromText("owned-offline-material");
        var reference = new SecretReference(new SecretAuthority(), new AzureSecretAddress("owned"));
        var read = new SecretRead(material, new(reference, null, DateTimeOffset.UtcNow, SecretValidity.Valid));
        var outcome = SecretOutcome<SecretRead>.Success(read);
        await Assert.That(() => RoleAdministrationEffects.CheckReadOutcome(outcome, new string('0', 64), expectedCategory is { } category ? ObservedCall.Rejected(category) : ObservedCall.Accepted))
            .Throws<NativeCaseFailureException>();
        await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments("revision")]
    [Arguments("resources")]
    [Arguments("timestamp")]
    [Arguments("origin")]
    public async Task ClaimedLeaseCanBeReleasedAfterFullContractValidationFails(string mode)
    {
        var selector = new FixtureSelector(Guid.NewGuid(), Scope: "offline", Operation: "operation", Variant: "variant", Case: "selected-contract");
        var facts = new LeaseFacts(selector.Nonce, LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2026-02-01", DateTimeOffset.UtcNow, [Vault().ExportResourceId()]);
        facts = mode switch
        {
            "revision" => facts with { ApiRevision = "wrong" },
            "resources" => facts with { OwnedResourceIds = [Vault().ExportResourceId(), Vault().ExportResourceId()] },
            "timestamp" => facts with { PreparedAt = DateTimeOffset.UnixEpoch },
            _ => facts with { Origin = "https://wrong.invalid" }
        };
        bool released = false;
        using var backend = new Backend(async (request, token) =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
            await Assert.That(body.RootElement.GetProperty("leaseId").GetGuid()).IsEqualTo(facts.LeaseId);
            await Assert.That(body.RootElement.GetProperty("nonce").GetGuid()).IsEqualTo(selector.Nonce);
            released = true;
            return Json(200, JsonSerializer.Serialize(new CleanupMeasurement(facts.LeaseId, facts.Nonce,
                DateTimeOffset.UtcNow, facts.ObserverIdentity, AbsentResourceIds: facts.OwnedResourceIds, RemainingResourceIds: []), ManagementAdmission.Json));
        });
        using var observer = new OwnedManagementObserver(new(new("https://observer.invalid/"), "offline",
            TimeSpan.FromSeconds(5)), backend);
        facts.Claim(selector);
        await Assert.That(() => facts.Validate(selector, "2026-02-01")).Throws<NativeCaseFailureException>();
        await observer.CleanupAsync(facts, new());
        await Assert.That(released).IsTrue();
        await Assert.That(() => facts.Claim(selector)).Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task UnboundLeaseCannotAcquireCleanupAuthority()
    {
        var selector = new FixtureSelector(Guid.NewGuid(), Scope: "offline", Operation: "operation", Variant: "variant", Case: "selected-contract");
        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2026-02-01", DateTimeOffset.UtcNow, [Vault().ExportResourceId()]);
        await Assert.That(() => facts.Claim(selector)).Throws<NativeCaseFailureException>();
        await Assert.That(() => (facts with { Nonce = selector.Nonce, LeaseId = Guid.Empty }).Claim(selector))
            .Throws<NativeCaseFailureException>();
    }

    private static HttpResponseMessage Json(int status, string body) =>
        new((HttpStatusCode)status) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };
    private sealed class Backend(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
    private sealed class OfflineCredential(string token = "observer") : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.MaxValue);
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(context, cancellationToken));
    }
}
