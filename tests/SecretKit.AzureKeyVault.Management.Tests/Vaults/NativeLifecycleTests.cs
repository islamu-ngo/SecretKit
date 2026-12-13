using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class NativeLifecycleTests
{
    [Test]
    public async Task PrivateDeleteRejectsForeignParentAndNeverReplaysAfterLostResponse()
    {
        var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int sends = 0, present = 1;
        var backend = new WireBackend(async (request, token) =>
        {
            Interlocked.Increment(ref sends);
            if (request.Method != HttpMethod.Delete || request.RequestUri!.AbsolutePath != ConnectionId ||
                request.Headers.Authorization is null) throw new InvalidOperationException();
            if (Interlocked.Exchange(location1: ref present, value: 0) != 1) throw new InvalidOperationException();
            changed.SetResult();
            await release.Task.WaitAsync(token);
            throw new HttpRequestException("controlled-lost-reply");
        });
        var credential = new Credential();
        var owner = new VaultAdministration(credential, backend);
        var target = Connection();
        var receipt = owner.PrepareReceipt(target, ManagementMutation.DeletePrivateConnection);
        var other = new PrivateConnectionScope(new VaultScope(Scope().ResourceGroup, "another-vault"), "connection-canary");
        var api = owner.PrivateConnections;
        await Assert.That((await api.DeletePrivateConnectionAsync(other, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
        await Assert.That(sends).IsEqualTo(0);
        var winner = api.DeletePrivateConnectionAsync(target, receipt).AsTask();
        try
        {
            await changed.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.That((await api.DeletePrivateConnectionAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        }
        finally { release.SetResult(); }
        await Assert.That((await winner).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That((await api.DeletePrivateConnectionAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(sends).IsEqualTo(1);
        await Assert.That(present).IsEqualTo(0);
    }

    [Test]
    public async Task ClosingHandleDrainsAdmittedChecksAndPreservesQueuedCancellation()
    {
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new WireBackend(async (request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                var response = WireBackend.Json(202, "");
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                response.Headers.TryAddWithoutValidation(name: "Location", value: url);
                return response;
            }
            if (request.RequestUri!.AbsoluteUri != url) throw new InvalidOperationException("Foreign status target.");
            if (entered.TrySetResult())
            {
                await release.Task;
                return WireBackend.Json(200, """{"status":"InProgress"}""");
            }
            return WireBackend.Json(200, """{"status":"Succeeded"}""");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var result = await client.Vaults.PurgeDeletedVaultAsync(scope,
            client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault));
        using var handle = result.Value;
        var active = handle.CheckStatusAsync().AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        using var canceled = new CancellationTokenSource();
        var queued = handle.CheckStatusAsync(canceled.Token).AsTask();
        var completing = handle.CheckStatusAsync().AsTask();
        try
        {
            await Task.Run(handle.Dispose).WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(async () => await handle.CheckStatusAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)))
                .Throws<ObjectDisposedException>();
            canceled.Cancel();
            await Assert.That(async () => await queued).Throws<OperationCanceledException>();
            handle.Dispose();
        }
        finally
        {
            release.SetResult();
        }
        await Assert.That((await active).Value).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That((await completing).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(async () => await handle.CheckStatusAsync()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments(403)]
    [Arguments(404)]
    [Arguments(429)]
    [Arguments(503)]
    [Arguments(200)]
    [Arguments(0)]
    [Arguments(-1)]
    [Arguments(-2)]
    public async Task FailedObservationDoesNotPoisonOriginalPurgeHandle(int failure)
    {
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        int phase = 0;
        int mutations = 0;
        var fatal = new OutOfMemoryException("synthetic-fatal");
        using var cancellation = new CancellationTokenSource();
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                mutations++;
                var response = WireBackend.Json(202, "");
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                response.Headers.TryAddWithoutValidation(name: "Location", value: url);
                return Task.FromResult(response);
            }
            if (request.RequestUri!.AbsoluteUri != url)
                throw new InvalidOperationException("Replacement observation target.");
            if (phase == 1 && failure == 0)
            {
                cancellation.Cancel();
                throw new OperationCanceledException(cancellation.Token);
            }
            if (phase == 1 && failure == -1) throw fatal;
            if (phase == 1 && failure == -2) throw new IOException("Status read failed.",
                new AggregateException(new FormatException(), fatal));
            return Task.FromResult(phase switch
            {
                0 => WireBackend.Json(200, """{"status":"InProgress"}"""),
                1 => WireBackend.Json(failure, failure == 200 ? "{" : """{"error":{"code":"Denied"}}"""),
                _ => WireBackend.Json(200, """{"status":"Succeeded"}""")
            });
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        var result = await client.Vaults.PurgeDeletedVaultAsync(scope, receipt);
        using var handle = result.Value;
        await Assert.That((await handle.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Pending);
        phase = 1;
        if (failure == 0)
            await Assert.That(async () => await handle.CheckStatusAsync(cancellation.Token)).Throws<OperationCanceledException>();
        else if (failure is -1 or -2)
        {
            var observed = await Assert.That(async () => await handle.CheckStatusAsync()).Throws<OutOfMemoryException>();
            await Assert.That(ReferenceEquals(observed, fatal)).IsTrue();
        }
        else
            await Assert.That((await handle.CheckStatusAsync()) is { IsSuccess: true, Value: NativeProvisioningState.Succeeded }).IsFalse();
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Pending);
        phase = 2;
        await Assert.That((await handle.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(mutations).IsEqualTo(1);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
    }

    private static VaultScope Scope() => ScopeInputs.Scope();
    private static DeletedVaultScope Deleted() => new(Scope().ResourceGroup.Subscription, location: "eastus", vaultName: "vault-canary");
    private static string DeletedId =>
        "/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/deletedVaults/vault-canary";
    private static string DeletedJson =>
        $$$"""{"id":"{{{DeletedId}}}","name":"vault-canary","type":"Microsoft.KeyVault/deletedVaults","properties":{"vaultId":"{{{ScopeInputs.Id}}}","location":"eastus","deletionDate":"2026-01-01T00:00:00Z","scheduledPurgeDate":"2026-01-08T00:00:00Z","purgeProtectionEnabled":true}}""";
    private static PrivateConnectionScope Connection() => new(Scope(), "connection-canary");
    private static string ConnectionId => ScopeInputs.Id + "/privateEndpointConnections/connection-canary";
    private static string ConnectionJson(string state = "Approved") =>
        $$$$"""{"id":"{{{{ConnectionId}}}}","name":"connection-canary","type":"Microsoft.KeyVault/vaults/privateEndpointConnections","properties":{"privateLinkServiceConnectionState":{"status":"{{{{state}}}}"},"provisioningState":"Succeeded","privateEndpoint":{"id":"/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/group-canary/providers/Microsoft.Network/privateEndpoints/endpoint-canary"}}}""";

    [Test]
    public async Task InitiallyCompletedVaultRetainsValidatedValueWithoutStatusRead()
    {
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method != HttpMethod.Put) throw new InvalidOperationException("Unexpected status read.");
            return Task.FromResult(WireBackend.Json(200, ScopeInputs.VaultJson(ScopeInputs.Id)));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateVault);
        var configuration = new VaultConfiguration("eastus",
            Guid.Parse("22222222-2222-2222-2222-222222222222"), VaultSku.Standard,
            VaultAuthorization.Rbac, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled);
        var result = await client.Vaults.CreateOrUpdateVaultAsync(scope, configuration, receipt);
        using var handle = result.Value;
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That((await result.Value.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(result.Value.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
    }

    [Test]
    [Arguments(403)]
    [Arguments(200)]
    public async Task TerminalStatusWithInvalidFinalResourceCannotPublishSuccess(int finalStatus)
    {
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        int reads = 0;
        bool validFinal = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Put)
            {
                var response = WireBackend.Json(201, ScopeInputs.VaultJson(ScopeInputs.Id, state: "Creating"));
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                return Task.FromResult(response);
            }
            reads++;
            return Task.FromResult(request.RequestUri!.AbsoluteUri == url
                ? WireBackend.Json(200, """{"status":"Succeeded"}""")
                : WireBackend.Json(validFinal ? 200 : finalStatus, validFinal
                    ? ScopeInputs.VaultJson(ScopeInputs.Id)
                    : finalStatus == 200
                    ? ScopeInputs.VaultJson(ScopeInputs.Id.Replace(oldValue: "group-canary", newValue: "foreign-group"))
                    : """{"error":{"code":"Denied"}}"""));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateVault);
        var configuration = new VaultConfiguration("eastus",
            Guid.Parse("22222222-2222-2222-2222-222222222222"), VaultSku.Standard,
            VaultAuthorization.Rbac, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled);
        var result = await client.Vaults.CreateOrUpdateVaultAsync(scope, configuration, receipt);
        using var handle = result.Value;
        await Assert.That((await result.Value.CheckStatusAsync()) is { IsSuccess: true, Value: NativeProvisioningState.Succeeded }).IsFalse();
        await Assert.That(result.Value.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(reads).IsEqualTo(2);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        if (finalStatus == 403)
        {
            validFinal = true;
            reads = 0;
            await Assert.That((await result.Value.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
            await Assert.That(reads <= 2).IsTrue();
        }
    }

    [Test]
    public async Task DeletedGetAndInventoryRetainRetentionNotSecretMaterial()
    {
        var backend = new WireBackend((request, _) => Task.FromResult(WireBackend.Json(200,
            request.RequestUri!.AbsolutePath.EndsWith("/deletedVaults", StringComparison.Ordinal)
                ? $$$"""{"value":[{{{DeletedJson}}}]}""" : DeletedJson)));
        var client = new VaultAdministration(new Credential(), backend);
        var result = await client.Vaults.GetDeletedVaultAsync(Deleted());
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.PurgeProtected).IsTrue();
        await Assert.That(result.Value.DeletedOn).IsNotNull();
        var listed = await client.Vaults.ListDeletedVaultsAsync(Scope().ResourceGroup.Subscription, new CollectionLimits());
        await Assert.That(listed.IsSuccess).IsTrue();
        await Assert.That(listed.Items.Count).IsEqualTo(1);
        await Assert.That(listed.Complete).IsTrue();
        await Assert.That(JsonSerializer.Serialize(result.Value).Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task SubscriptionInventoryCannotSubstituteSubscription()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            $$$"""{"value":[{{{ScopeInputs.VaultJson(ScopeInputs.Id.Replace(oldValue: "11111111", newValue: "99999999"))}}}]}""")));
        var result = await new VaultAdministration(new Credential(), backend)
            .Vaults.ListVaultsBySubscriptionAsync(Scope().ResourceGroup.Subscription, new CollectionLimits());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Items.Count).IsEqualTo(0);
    }

    [Test]
    public async Task NameAvailabilityIsNotAReservation()
    {
        string? selected = null;
        bool available = true;
        var backend = new WireBackend(async (request, token) =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            selected = body.RootElement.GetProperty("name").GetString();
            return WireBackend.Json(200, JsonSerializer.Serialize(new { nameAvailable = available }));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var result = await client.Vaults.CheckNameAvailabilityAsync(Scope().ResourceGroup.Subscription, Scope().VaultName);
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(selected).IsEqualTo("vault-canary");
        await Assert.That(result.Value.Available).IsTrue();
        available = false;
        var next = await client.Vaults.CheckNameAvailabilityAsync(Scope().ResourceGroup.Subscription, Scope().VaultName);
        await Assert.That(next.Value.Available).IsFalse();
        await Assert.That(result.Value.Available).IsTrue();
    }

    [Test]
    [Arguments(200)]
    [Arguments(204)]
    public async Task VaultDeleteUsesNativeDeleteWithoutPolling(int status)
    {
        bool exists = true;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method != HttpMethod.Delete)
            {
                throw new InvalidOperationException("Implicit status read.");
            }

            exists = false;
            return Task.FromResult(WireBackend.Json(status, status == 204 ? "" : "{}"));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteVault);
        var result = await client.Vaults.DeleteVaultAsync(scope, receipt);
        using var handle = result.Value;
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(exists).IsFalse();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task PendingPurgeNeedsExplicitBoundedStatusCheck()
    {
        bool purged = false;
        bool allowStatus = false;
        var operationUrl = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == DeletedId + "/purge")
            {
                var response = WireBackend.Json(202, "");
                response.Headers.TryAddWithoutValidation(name: "Location", value: operationUrl);
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: operationUrl);
                return Task.FromResult(response);
            }

            if (!allowStatus || request.RequestUri!.AbsoluteUri != operationUrl)
            {
                throw new InvalidOperationException("Unexpected implicit polling.");
            }

            purged = true;
            return Task.FromResult(WireBackend.Json(200, """{"status":"Succeeded"}"""));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        var result = await client.Vaults.PurgeDeletedVaultAsync(scope, receipt);
        using var handle = result.Value;
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.State).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(purged).IsFalse();
        allowStatus = true;
        await Assert.That((await result.Value.CheckStatusAsync()).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(purged).IsTrue();
        // A pending receipt remains historical initial evidence; checking cannot manufacture runtime delivery.
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
    }

    [Test]
    public async Task PendingPurgeCanUseTheSameHandleForOneLaterTerminalCheck()
    {
        const string target = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        var requests = new List<(HttpMethod Method, string Target)>();
        bool terminal = false;
        var backend = new WireBackend((request, _) =>
        {
            requests.Add((request.Method, request.RequestUri!.AbsoluteUri));
            if (request.Method == HttpMethod.Post)
            {
                var response = WireBackend.Json(202, """{"status":"InProgress"}""");
                response.Headers.TryAddWithoutValidation(name: "Location", value: target);
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: target);
                return Task.FromResult(response);
            }
            if (request.Method != HttpMethod.Get || request.RequestUri.AbsoluteUri != target)
                throw new InvalidOperationException("unexpected-purge-status-request");
            return Task.FromResult(WireBackend.Json(200, terminal
                ? """{"status":"Succeeded"}""" : """{"status":"InProgress"}"""));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        var start = client.Vaults.PurgeDeletedVaultAsync(scope, receipt).AsTask();
        var result = await start;
        await Assert.That(result.IsSuccess).IsTrue();
        using var handle = result.Value!;
        var pending = handle.CheckStatusAsync().AsTask();
        await Assert.That((await pending).Value).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Pending);
        await Assert.That(requests.Count(r => r.Method == HttpMethod.Get)).IsEqualTo(1);
        terminal = true;
        var completed = handle.CheckStatusAsync().AsTask();
        await Assert.That((await completed).Value).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(requests.Count(r => r.Method == HttpMethod.Post)).IsEqualTo(1);
        await Assert.That(requests.Count(r => r.Method == HttpMethod.Get)).IsEqualTo(3);
        await Assert.That(requests.Where(r => r.Method == HttpMethod.Get).All(r => r.Target == target)).IsTrue();
    }

    [Test]
    public async Task ForgedAsyncLocationNeverEscapesAndRetainsUncertainty()
    {
        bool requestedPurge = false;
        var backend = new WireBackend((request, _) =>
        {
            if (request.RequestUri!.Host != "management.azure.com" || request.Method != HttpMethod.Post)
            {
                throw new InvalidOperationException("Forged status URL escaped.");
            }

            requestedPurge = true;
            var response = WireBackend.Json(202, "");
            response.Headers.TryAddWithoutValidation(name: "Location", value: "https://evil.invalid/status?api-version=2026-02-01");
            return Task.FromResult(response);
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        var result = await client.Vaults.PurgeDeletedVaultAsync(scope, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(requestedPurge).IsTrue();
    }

    [Test]
    [Arguments("Canceled", NativeProvisioningState.Canceled)]
    [Arguments("Failed", NativeProvisioningState.Failed)]
    [Arguments("InProgress", NativeProvisioningState.Pending)]
    public async Task ExplicitStatusPreservesTerminalAndPendingStates(string state, NativeProvisioningState expected)
    {
        bool allowStatus = false;
        string statusUrl = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                var response = WireBackend.Json(202, "");
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: statusUrl);
                response.Headers.TryAddWithoutValidation(name: "Location", value: statusUrl);
                return Task.FromResult(response);
            }

            if (!allowStatus)
            {
                throw new InvalidOperationException("Implicit status polling.");
            }

            return Task.FromResult(WireBackend.Json(200,
                $$$"""{"status":"{{{state}}}","error":{"code":"failure-canary","message":"protected-canary"}}"""));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Deleted();
        var result = await client.Vaults.PurgeDeletedVaultAsync(scope,
            client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault));
        await Assert.That(result.IsSuccess).IsTrue();
        using var handle = result.Value;
        allowStatus = true;
        var observed = await result.Value.CheckStatusAsync();
        if (expected == NativeProvisioningState.Pending) await Assert.That(observed.Value).IsEqualTo(expected);
        else await Assert.That(observed.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Value.State).IsEqualTo(expected);
        await Assert.That(result.Value.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task PrivateConnectionsAndPrivateLinksStayWithinVault()
    {
        var backend = new WireBackend((request, _) => Task.FromResult(WireBackend.Json(200,
            request.RequestUri!.AbsolutePath.EndsWith("/privateEndpointConnections", StringComparison.Ordinal)
                ? $$$"""{"value":[{{{ConnectionJson()}}}]}""" :
            request.RequestUri.AbsolutePath.EndsWith("/privateLinkResources", StringComparison.Ordinal)
                ? $$$"""{"value":[{"id":"{{{ScopeInputs.Id}}}/privateLinkResources/vault","name":"vault","properties":{"groupId":"vault","requiredMembers":["default"],"requiredZoneNames":["privatelink.vaultcore.azure.net"]}}]}"""
                : ConnectionJson())));
        var client = new VaultAdministration(new Credential(), backend);
        var single = await client.PrivateConnections.GetPrivateConnectionAsync(Connection());
        await Assert.That(single.IsSuccess).IsTrue();
        await Assert.That(single.Value.State).IsEqualTo(PrivateConnectionState.Approved);
        var listed = await client.PrivateConnections.ListPrivateConnectionsAsync(Scope(), new CollectionLimits());
        await Assert.That(listed.Items.Count).IsEqualTo(1);
        await Assert.That(listed.Complete).IsTrue();
        var links = await client.PrivateConnections.ListPrivateLinkResourcesAsync(Scope(), new CollectionLimits());
        await Assert.That(links.IsSuccess).IsTrue();
        await Assert.That(links.Items.Count).IsEqualTo(1);
        await Assert.That(JsonSerializer.Serialize(links.Items[0])).IsEqualTo("{}");
    }

    [Test]
    public async Task PrivateConnectionUpdateAndDeleteChangeBackendState()
    {
        string state = "Pending";
        bool exists = true;
        var backend = new WireBackend(async (request, token) =>
        {
            if (request.Method == HttpMethod.Put)
            {
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                state = body.RootElement.GetProperty("properties").GetProperty("privateLinkServiceConnectionState")
                    .GetProperty("status").GetString()!;
                return WireBackend.Json(200, ConnectionJson(state));
            }

            if (request.Method == HttpMethod.Delete)
            {
                exists = false;
                return WireBackend.Json(204, "");
            }

            throw new InvalidOperationException("Implicit connection polling.");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Connection();
        var result = await client.PrivateConnections.UpdatePrivateConnectionAsync(scope, PrivateConnectionState.Approved,
            client.PrepareReceipt(scope, ManagementMutation.UpdatePrivateConnection));
        using var updatedHandle = result.Value;
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(state).IsEqualTo("Approved");
        var deleted = await client.PrivateConnections.DeletePrivateConnectionAsync(scope,
            client.PrepareReceipt(scope, ManagementMutation.DeletePrivateConnection));
        using var deletedHandle = deleted.Value;
        await Assert.That(deleted.IsSuccess).IsTrue();
        await Assert.That(exists).IsFalse();
    }

    [Test]
    public async Task AvailabilityInventoryCoversEveryAdmittedManagementFamily()
    {
        await Assert.That(OperationSupport.Inventory.Count).IsEqualTo(35);
        await Assert.That(OperationSupport.Inventory.Select(o => o.Operation).Distinct().Count()).IsEqualTo(35);
        await Assert.That(OperationSupport.Inventory.Count(o => o.Support == ManagementSupport.ProjectionNotImplemented))
            .IsEqualTo(0);
        await Assert.That(OperationSupport.Inventory.All(o => o.Support == ManagementSupport.BoundedNativeSubset)).IsTrue();
    }
}
