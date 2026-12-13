using System.Text.Json;
using Azure.ResourceManager.EventGrid;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class NotificationAdministrationTests
{
    [Test]
    public async Task MetadataReadDoesNotAuthorizeDeliveryDetails()
    {
        int denied = 0;
        var backend = new WireBackend((request, _) =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path == Path) return Task.FromResult(WireBackend.Json(200, Resource()));
            if (request.Method != HttpMethod.Post || (path != Path + "/getFullUrl" && path != Path + "/getDeliveryAttributes"))
                throw new InvalidOperationException();
            denied++;
            return Task.FromResult(WireBackend.Json(403, """{"error":{"code":"Forbidden","message":"delivery-canary"}}"""));
        });
        var api = new VaultAdministration(new Credential(), backend).Notifications;
        var target = Scope();
        await Assert.That((await api.GetNotificationAsync(target)).IsSuccess).IsTrue();
        var url = await api.GetNotificationFullUrlAsync(target);
        var attributes = await api.GetNotificationDeliveryAttributesAsync(target, new CollectionLimits());
        await Assert.That(url.Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(attributes.Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(attributes.Complete).IsFalse();
        await Assert.That(attributes.Items.Count).IsEqualTo(0);
        await Assert.That(denied).IsEqualTo(2);
        await Assert.That((url.ToString() + attributes).Contains("delivery-canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments("original")]
    [Arguments("identifier")]
    [Arguments("case")]
    public async Task PollingCannotEnrollAnOperationUrlAbsentFromTheOriginalResponse(string substitution)
    {
        string first = "https://management.azure.com" + ScopeInputs.Id.Split("/providers/")[0] +
            "/providers/Microsoft.EventGrid/locations/eastus/operationResults/55555555-5555-5555-5555-555555555555/Spring/default?api-version=2025-02-15";
        string other = substitution == "case"
            ? first.Replace(oldValue: "Spring", newValue: "spring", StringComparison.Ordinal)
            : first.Replace(oldValue: "55555555-5555-5555-5555-555555555555",
                newValue: "66666666-6666-6666-6666-666666666666", StringComparison.Ordinal);
        var observed = new List<string>();
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Delete)
            {
                var initial = WireBackend.Json(202, "{}");
                initial.Headers.TryAddWithoutValidation(name: "Location", value: first);
                return Task.FromResult(initial);
            }
            observed.Add(request.RequestUri!.AbsoluteUri);
            if (observed.Count != 1) return Task.FromResult(WireBackend.Json(204, ""));
            var pending = WireBackend.Json(202, """{"status":"InProgress"}""");
            pending.Headers.TryAddWithoutValidation(name: "Location", value: substitution == "original" ? first : other);
            return Task.FromResult(pending);
        });
        var client = new VaultAdministration(new Credential(), backend);
        var target = Scope();
        var receipt = client.PrepareReceipt(target, ManagementMutation.DeleteNotification);
        var started = await client.Notifications.DeleteNotificationAsync(target, receipt);
        using var handle = started.Value;

        var firstCheck = await started.Value.CheckStatusAsync();
        var secondCheck = await started.Value.CheckStatusAsync();

        if (substitution == "original") await Assert.That(firstCheck.Value).IsEqualTo(NativeProvisioningState.Pending);
        else await Assert.That(firstCheck.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((secondCheck).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(started.Value.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(observed.SequenceEqual(new[] { first, first })).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
    }

    [Test]
    public async Task DirectSdkPatchResponseContract()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(201, Resource())));
        var options = new Azure.ResourceManager.ArmClientOptions { Transport = backend };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        options.SetApiVersion("Microsoft.EventGrid/eventSubscriptions", "2025-02-15");
        var client = new Azure.ResourceManager.ArmClient(new Credential(), null, options);
        var operation = await client.GetEventSubscriptionResource(new Azure.Core.ResourceIdentifier(Path))
            .UpdateAsync(Azure.WaitUntil.Started, new Azure.ResourceManager.EventGrid.Models.EventGridSubscriptionPatch());
        await Assert.That(operation.HasCompleted).IsFalse();
    }
    private static NotificationScope Scope() => new(ScopeInputs.Scope(), "notification-canary");
    private static string Path => ScopeInputs.Id + "/providers/Microsoft.EventGrid/eventSubscriptions/notification-canary";
    private const string Endpoint = "https://delivery.example.test/events?key=protected-canary";
    private static string Resource(string? id = null, string state = "Succeeded", string? topic = null) =>
        JsonSerializer.Serialize(new
        {
            id = id ?? Path,
            name = "notification-canary",
            type = "Microsoft.EventGrid/eventSubscriptions",
            properties = new
            {
                topic = topic ?? ScopeInputs.Id,
                provisioningState = state,
                destination = new { endpointType = "WebHook", properties = new { endpointUrl = Endpoint } }
            }
        });
    private static NotificationConfiguration Configuration() =>
        new(Endpoint, [VaultNotificationEvent.SecretNewVersionCreated]);

    [Test]
    public async Task SevenNativeRoutesChangeStateAndProtectMaterial()
    {
        bool exists = false;
        string? deliveredEndpoint = null;
        var credential = new Credential();
        var backend = new WireBackend(async (request, token) =>
        {
            var uri = request.RequestUri!;
            if (uri.Host != "management.azure.com" || uri.Query != "?api-version=2025-02-15" ||
                request.Headers.Authorization is null)
                throw new InvalidOperationException("Incorrect notification authority.");
            if (request.Method == HttpMethod.Put || request.Method == HttpMethod.Patch)
            {
                if (uri.AbsolutePath != Path) throw new InvalidOperationException("Incorrect selected resource.");
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                // Native PATCH uses the properties object directly; PUT wraps it in properties.
                var properties = request.Method == HttpMethod.Patch ? body.RootElement :
                    body.RootElement.GetProperty("properties");
                deliveredEndpoint = properties.GetProperty("destination").GetProperty("properties").GetProperty("endpointUrl").GetString();
                if (properties.GetProperty("filter").GetProperty("includedEventTypes")[0].GetString() !=
                    "Microsoft.KeyVault.SecretNewVersionCreated") throw new InvalidOperationException("Wrong event filter.");
                exists = true;
                return WireBackend.Json(201, Resource());
            }
            if (request.Method == HttpMethod.Delete && uri.AbsolutePath == Path)
            {
                exists = false;
                return WireBackend.Json(204, "");
            }
            if (request.Method == HttpMethod.Post && uri.AbsolutePath == Path + "/getFullUrl")
                return WireBackend.Json(200, JsonSerializer.Serialize(new { endpointUrl = Endpoint }));
            if (request.Method == HttpMethod.Post && uri.AbsolutePath == Path + "/getDeliveryAttributes")
                return WireBackend.Json(200, """{"value":[{"name":"Authorization","type":"Static","properties":{"value":"credential-canary","isSecret":true}},{"name":"x-event","type":"Dynamic","properties":{"sourceField":"eventType"}}]}""");
            if (request.Method == HttpMethod.Get && uri.AbsolutePath == Path)
                return WireBackend.Json(exists ? 200 : 404, exists ? Resource() : "{}");
            if (request.Method == HttpMethod.Get && uri.AbsolutePath == ScopeInputs.Id + "/providers/Microsoft.EventGrid/eventSubscriptions")
                return WireBackend.Json(200, "{\"value\":[" + Resource() + "]}");
            throw new InvalidOperationException("Unexpected notification route.");
        });
        var client = new VaultAdministration(credential, backend);
        var scope = Scope();
        using var configuration = Configuration();
        var create = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        var created = await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, create);
        using var createdHandle = created.Value;
        await Assert.That(created.IsSuccess).IsTrue();
        await Assert.That(created.Value.State).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(create.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(exists).IsTrue();
        await Assert.That(deliveredEndpoint).IsEqualTo(Endpoint);
        await Assert.That((await created.Value.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(created.Value.State).IsEqualTo(NativeProvisioningState.Succeeded);
        var update = await client.Notifications.UpdateNotificationAsync(scope, configuration,
            client.PrepareReceipt(scope, ManagementMutation.UpdateNotification));
        using var updatedHandle = update.Value;
        await Assert.That(update.IsSuccess).IsTrue();
        var get = await client.Notifications.GetNotificationAsync(scope);
        await Assert.That(get.IsSuccess).IsTrue();
        await Assert.That(JsonSerializer.Serialize(get.Value).Contains("canary", StringComparison.Ordinal)).IsFalse();
        var list = await client.Notifications.ListNotificationsAsync(scope.Vault, new CollectionLimits());
        await Assert.That(list.Complete).IsTrue();
        await Assert.That(list.Items.Count).IsEqualTo(1);
        var full = await client.Notifications.GetNotificationFullUrlAsync(scope);
        await Assert.That(full.IsSuccess).IsTrue();
        using var url = full.Value;
        await Assert.That(url.Endpoint.Reveal()).IsEqualTo(Endpoint);
        await Assert.That(JsonSerializer.Serialize(url)).IsEqualTo("{}");
        var attributes = await client.Notifications.GetNotificationDeliveryAttributesAsync(scope, new CollectionLimits());
        await Assert.That(attributes.Complete).IsTrue();
        await Assert.That(attributes.Items.Count).IsEqualTo(2);
        using var first = attributes.Items[0];
        using var second = attributes.Items[1];
        await Assert.That(first.Value.Reveal()).IsEqualTo("credential-canary");
        await Assert.That(first.IsSecret).IsTrue();
        await Assert.That(JsonSerializer.Serialize(first).Contains("canary", StringComparison.Ordinal)).IsFalse();
        var delete = client.PrepareReceipt(scope, ManagementMutation.DeleteNotification);
        var deleted = await client.Notifications.DeleteNotificationAsync(scope, delete);
        using var deletedHandle = deleted.Value;
        await Assert.That(deleted.IsSuccess).IsTrue();
        await Assert.That(delete.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(exists).IsFalse();
        await Assert.That((await client.Notifications.GetNotificationAsync(scope)).Error?.Category).IsEqualTo(SecretErrorCategory.Absent);
        await Assert.That(credential.Audiences.All(a => a == Azure.ResourceManager.ArmEnvironment.AzurePublicCloud.DefaultScope)).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SubstitutedReturnedCoordinatesFailClosed(bool wrongTopic)
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            wrongTopic ? Resource(topic: ScopeInputs.Id.Replace(oldValue: "vault-canary", newValue: "other-vault")) :
                Resource(id: Path.Replace(oldValue: "notification-canary", newValue: "other-name")))));
        var result = await new VaultAdministration(new Credential(), backend).Notifications.GetNotificationAsync(Scope());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task LostCommittedResponseDoesNotReplayOrEraseReceipt()
    {
        bool exists = false;
        var backend = new WireBackend((_, _) =>
        {
            if (exists) throw new InvalidOperationException("Mutation was replayed.");
            exists = true;
            throw new IOException("protected-provider-error");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        using var configuration = Configuration();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        var result = await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(exists).IsTrue();
        await Assert.That((await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task ReceiptBindsClientExactScopeAndOperationBeforeAuthentication()
    {
        var credential = new Credential();
        var backend = new WireBackend((_, _) => throw new InvalidOperationException("Unselected mutation."));
        var client = new VaultAdministration(credential, backend);
        var scope = Scope();
        using var configuration = Configuration();
        var foreign = new VaultAdministration(credential, backend).PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        await Assert.That((await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, foreign)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        await Assert.That((await client.Notifications.CreateOrUpdateNotificationAsync(Scope(), configuration, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await client.Notifications.UpdateNotificationAsync(scope, configuration, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
    }

    [Test]
    public async Task PendingCreationUsesOnlyExplicitSelectedResourceStatusReads()
    {
        bool completed = false;
        bool allowStatus = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.RequestUri!.AbsolutePath != Path) throw new InvalidOperationException("Status escaped selection.");
            if (request.Method == HttpMethod.Put)
                return Task.FromResult(WireBackend.Json(201, Resource(state: "Creating")));
            if (!allowStatus || request.Method != HttpMethod.Get)
                throw new InvalidOperationException("Hidden polling.");
            completed = true;
            return Task.FromResult(WireBackend.Json(200, Resource()));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        using var configuration = Configuration();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        var result = await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        using var handle = result.Value;
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(completed).IsFalse();
        allowStatus = true;
        await Assert.That((await handle.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(completed).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Succeeded);
    }

    [Test]
    [Arguments(200)]
    [Arguments(202)]
    [Arguments(204)]
    public async Task DeleteDistinguishesPendingFromCompletedWithoutHiddenReads(int status)
    {
        bool deleted = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method != HttpMethod.Delete) throw new InvalidOperationException("Hidden status check.");
            deleted = status != 202;
            var response = WireBackend.Json(status, "");
            if (status == 202) response.Headers.TryAddWithoutValidation(name: "Location",
                value: "https://management.azure.com" + Path + "?api-version=2025-02-15");
            return Task.FromResult(response);
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteNotification);
        var result = await client.Notifications.DeleteNotificationAsync(scope, receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        using var handle = result.Value;
        await Assert.That(result.Value.State).IsEqualTo(status == 202 ? NativeProvisioningState.Pending : NativeProvisioningState.Succeeded);
        await Assert.That(deleted).IsEqualTo(status != 202);
        await Assert.That(receipt.Evidence).IsEqualTo(status == 202 ? DispatchEvidence.Pending : DispatchEvidence.Applied);
    }

    [Test]
    [Arguments("Winter2", true)]
    [Arguments("bad.segment", false)]
    [Arguments("%57inter", false)]
    [Arguments("a/b", false)]
    public async Task DeleteAdmitsOnlyAnIssuedBoundedResultSegment(string segment, bool accepted)
    {
        var scope = Scope();
        string url = "https://management.azure.com" + ScopeInputs.Id.Split("/providers/")[0] +
            "/providers/Microsoft.EventGrid/locations/eastus/operationResults/55555555-5555-5555-5555-555555555555/" +
            segment + "/default?api-version=2025-02-15";
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Get && request.RequestUri!.AbsoluteUri == url)
                return Task.FromResult(WireBackend.Json(204, ""));
            if (request.Method != HttpMethod.Delete) throw new InvalidOperationException("Unexpected observation.");
            var response = WireBackend.Json(202, "");
            response.Headers.TryAddWithoutValidation(name: "Location", value: url);
            return Task.FromResult(response);
        });
        var client = new VaultAdministration(new Credential(), backend);
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteNotification);
        var result = await client.Notifications.DeleteNotificationAsync(scope, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(accepted ? null : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(accepted ? DispatchEvidence.Pending : DispatchEvidence.PossiblyDispatched);
        if (accepted)
        {
            using var handle = result.Value;
            await Assert.That((await handle.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        }
    }

    [Test]
    [Arguments("https://attacker.example.test/status?api-version=2025-02-15")]
    [Arguments("https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.EventGrid/operations/55555555-5555-5555-5555-555555555555?api-version=2025-02-15")]
    public async Task UnestablishedStatusUrlsRetainPossibleDispatchWithoutFollowing(string url)
    {
        bool requested = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method != HttpMethod.Delete) throw new InvalidOperationException("Forged status followed.");
            requested = true;
            var response = WireBackend.Json(202, "");
            response.Headers.TryAddWithoutValidation(name: "Location", value: url);
            return Task.FromResult(response);
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteNotification);
        await Assert.That((await client.Notifications.DeleteNotificationAsync(scope, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(requested).IsTrue();
    }

    [Test]
    public async Task ListBudgetAndForgedContinuationAreObservable()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            "{\"value\":[" + Resource() + "," + Resource() + "]}")));
        var client = new VaultAdministration(new Credential(), backend);
        var inventory = await client.Notifications.ListNotificationsAsync(Scope().Vault, new CollectionLimits(maximumItems: 1));
        await Assert.That(inventory.Items.Count).IsEqualTo(1);
        await Assert.That(inventory.Complete).IsFalse();
        var forged = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            "{\"value\":[" + Resource() + "],\"nextLink\":\"https://attacker.example.test/list?api-version=2025-02-15\"}")));
        var rejected = await new VaultAdministration(new Credential(), forged).Notifications.ListNotificationsAsync(Scope().Vault, new CollectionLimits());
        await Assert.That(rejected.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(rejected.Items.Count).IsEqualTo(0);
    }

    [Test]
    public async Task AttributeOverflowIsBoundedAndProtectedValuesHaveIndependentOwners()
    {
        using var header = new NotificationDeliveryAttribute("Authorization", NotificationAttributeKind.Static, "credential-canary");
        using var configuration = new NotificationConfiguration(Endpoint, [VaultNotificationEvent.SecretExpired], [header]);
        header.Dispose();
        await Assert.That(configuration.DeliveryAttributes[0].Value.Reveal()).IsEqualTo("credential-canary");
        await Assert.That(JsonSerializer.Serialize(configuration)).IsEqualTo("{}");
        await Assert.That(configuration.ToString()).IsEqualTo("[NotificationConfiguration]");
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            """{"value":[{"name":"x-one","type":"Static","properties":{"value":"credential-canary","isSecret":true}},{"name":"x-two","type":"Dynamic","properties":{"sourceField":"eventType"}}]}""")));
        var inventory = await new VaultAdministration(new Credential(), backend)
            .Notifications.GetNotificationDeliveryAttributesAsync(Scope(), new CollectionLimits(maximumItems: 1));
        await Assert.That(inventory.IsSuccess).IsTrue();
        await Assert.That(inventory.Items.Count).IsEqualTo(1);
        await Assert.That(inventory.Complete).IsFalse();
        inventory.Items[0].Dispose();
    }

    [Test]
    public async Task ResponseByteBudgetPreventsProtectedUrlPublication()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            JsonSerializer.Serialize(new { endpointUrl = "https://delivery.example.test/" + new string('x', 2000) }))));
        var result = await new VaultAdministration(new Credential(), backend, maximumResponseBytes: 1024)
            .Notifications.GetNotificationFullUrlAsync(Scope());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task CancellationAtAuthenticatedSendKeepsUncertainCommittedState()
    {
        using var cancellation = new CancellationTokenSource();
        bool committed = false;
        ManagementReceipt? receipt = null;
        DispatchEvidence atSend = DispatchEvidence.NotDispatched;
        var backend = new WireBackend((_, token) =>
        {
            atSend = receipt!.Evidence;
            committed = true;
            cancellation.Cancel();
            token.ThrowIfCancellationRequested();
            throw new InvalidOperationException("Cancellation did not propagate.");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        using var configuration = Configuration();
        bool canceled = false;
        try { await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, receipt, cancellation.Token); }
        catch (OperationCanceledException) { canceled = true; }
        await Assert.That(canceled).IsTrue();
        await Assert.That(committed).IsTrue();
        await Assert.That(atSend).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    [Arguments("Failed")]
    [Arguments("Unrecognized")]
    public async Task InitialNativeFailureStateCannotBecomeApplied(string state)
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(201, Resource(state: state))));
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        using var configuration = Configuration();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateNotification);
        var result = await client.Notifications.CreateOrUpdateNotificationAsync(scope, configuration, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task PreSendCancellationAndCredentialFailureNeverAdvanceReceipts()
    {
        var credential = new Credential();
        var backend = new WireBackend((_, _) => throw new InvalidOperationException("Unexpected authenticated send."));
        var client = new VaultAdministration(credential, backend);
        var scope = Scope();
        using var configuration = Configuration();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.UpdateNotification);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        bool canceled = false;
        try { await client.Notifications.UpdateNotificationAsync(scope, configuration, receipt, cancellation.Token); }
        catch (OperationCanceledException) { canceled = true; }
        await Assert.That(canceled).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
        var failing = new VaultAdministration(new Credential { Fail = true }, backend);
        var failingReceipt = failing.PrepareReceipt(scope, ManagementMutation.UpdateNotification);
        await Assert.That((await failing.Notifications.UpdateNotificationAsync(scope, configuration, failingReceipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(failingReceipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task ValidNativeContinuationStopsAtPageBudget()
    {
        bool secondPage = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.RequestUri!.Query.Contains("skiptoken", StringComparison.Ordinal))
            {
                secondPage = true;
                return Task.FromResult(WireBackend.Json(200, """{"value":[]}"""));
            }
            var next = "https://management.azure.com" + ScopeInputs.Id +
                "/providers/Microsoft.EventGrid/eventSubscriptions?api-version=2025-02-15&$skiptoken=next";
            return Task.FromResult(WireBackend.Json(200, "{\"value\":[" + Resource() + "],\"nextLink\":" +
                JsonSerializer.Serialize(next) + "}"));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var bounded = await client.Notifications.ListNotificationsAsync(Scope().Vault, new CollectionLimits(maximumPages: 1));
        await Assert.That(bounded.Items.Count).IsEqualTo(1);
        await Assert.That(bounded.Complete).IsFalse();
        await Assert.That(secondPage).IsFalse();
        var complete = await client.Notifications.ListNotificationsAsync(Scope().Vault, new CollectionLimits(maximumPages: 2));
        await Assert.That(complete.IsSuccess).IsTrue();
        await Assert.That(complete.Complete).IsTrue();
        await Assert.That(secondPage).IsTrue();
    }

    [Test]
    public async Task UnknownDeliveryMappingCannotBecomeAnUnprotectedEscape()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            """{"value":[{"name":"Authorization","type":"Unknown","properties":{"value":"credential-canary"}}]}""")));
        var result = await new VaultAdministration(new Credential(), backend)
            .Notifications.GetNotificationDeliveryAttributesAsync(Scope(), new CollectionLimits());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Items.Count).IsEqualTo(0);
    }

    [Test]
    [Arguments("https://127.0.0.1/events")]
    [Arguments("https://localhost/events")]
    [Arguments("https://[::1]/events")]
    [Arguments("https://169.254.169.254/events")]
    [Arguments("https://[fe80::1]/events")]
    [Arguments("https://10.0.0.1/events")]
    [Arguments("https://172.16.0.1/events")]
    [Arguments("https://192.168.1.1/events")]
    [Arguments("https://[fc00::1]/events")]
    [Arguments("https://0.0.0.0/events")]
    [Arguments("https://[::]/events")]
    [Arguments("https://[::ffff:127.0.0.1]/events")]
    [Arguments("https://delivery.example.test:8443/events")]
    public async Task PublicWebhookCannotTargetPrivateOrNondefaultEndpoints(string endpoint)
    {
        await Assert.That(() => new NotificationConfiguration(endpoint,
            [VaultNotificationEvent.SecretNewVersionCreated])).Throws<ArgumentException>();
    }

    [Test]
    public async Task NotificationConfigurationCopiesAttributesWithoutLeavingOrphanedMaterial()
    {
        using var first = new NotificationDeliveryAttribute("x-first", NotificationAttributeKind.Static, "first-secret");
        var disposedSecond = new NotificationDeliveryAttribute("x-second", NotificationAttributeKind.Static, "second-secret");
        disposedSecond.Dispose();

        await Assert.That(() => new NotificationConfiguration(Endpoint,
            [VaultNotificationEvent.SecretNewVersionCreated], [first, disposedSecond])).Throws<ObjectDisposedException>();

        // Original intact attribute remains usable; successful construction owns independent copies.
        using var third = new NotificationDeliveryAttribute("x-dynamic", NotificationAttributeKind.Dynamic, "data.ObjectName");
        using var config = new NotificationConfiguration(Endpoint,
            [VaultNotificationEvent.SecretNewVersionCreated], [first, third]);
        first.Dispose();
        third.Dispose();

        await Assert.That(config.DeliveryAttributes.Count).IsEqualTo(2);
        await Assert.That(config.DeliveryAttributes[0].Value.Use(chars => new string(chars))).IsEqualTo("first-secret");
        await Assert.That(config.DeliveryAttributes[1].Value.Use(chars => new string(chars))).IsEqualTo("data.ObjectName");
        config.Dispose();
        await Assert.That(() => config.DeliveryAttributes[0].Value.Use(_ => { })).Throws<ObjectDisposedException>();
    }
}
