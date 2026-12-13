using Azure;
using Azure.Core;
using Azure.ResourceManager;
using Azure.ResourceManager.KeyVault;
using Azure.ResourceManager.KeyVault.Models;
using SecretKit.AzureKeyVault.Management.Internal;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Manages private endpoint connections and lists private link resources at a vault.</summary>
public sealed class PrivateConnectionAdministration
{
    private readonly AdministrationContext _context;

    internal PrivateConnectionAdministration(AdministrationContext context) => _context = context;

    /// <summary>Reads native private-connection state without establishing network reachability.</summary>
    /// <param name="scope">The exact connection record.</param>
    /// <param name="cancellationToken">Cancels the read and propagates caller cancellation.</param>
    /// <returns>Validated metadata, Absent for native no-content, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<SecretOutcome<PrivateConnectionObservation>> GetPrivateConnectionAsync(PrivateConnectionScope scope,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Read(ArmCallTarget.At(ArmMethodContracts.PrivateConnectionGet, scope), async (client, token) => ObserveConnection(scope,
            (await client.GetKeyVaultPrivateEndpointConnectionResource(new ResourceIdentifier(scope.ResourceId))
                .GetAsync(token).ConfigureAwait(false)).Value.Data), cancellationToken, [200, 204]);
    }

    /// <summary>Collects bounded private-connection metadata for one vault.</summary>
    /// <param name="scope">The owning vault.</param>
    /// <param name="limits">Local enumeration budgets.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Connection observations with explicit completeness; endpoint reachability is unverified.</returns>
    /// <exception cref="ArgumentNullException">The scope or limits is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<PrivateConnectionObservation>> ListPrivateConnectionsAsync(VaultScope scope,
        CollectionLimits limits, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Collect(ArmCallTarget.Below(ArmMethodContracts.PrivateConnectionList, scope), limits,
            (client, token) => client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                .GetKeyVaultPrivateEndpointConnections().GetAllAsync(token),
            resource => ObserveConnection(new PrivateConnectionScope(scope, resource.Id.Name), resource.Data),
            cancellationToken);
    }

    /// <summary>Collects bounded native private-link requirements without provisioning endpoints or DNS.</summary>
    /// <param name="scope">The selected vault.</param>
    /// <param name="limits">Local enumeration budgets.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Copied resource requirements and explicit completeness.</returns>
    /// <exception cref="ArgumentNullException">The scope or limits is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<PrivateLinkObservation>> ListPrivateLinkResourcesAsync(VaultScope scope,
        CollectionLimits limits, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var target = ArmCallTarget.Below(ArmMethodContracts.PrivateLinkList, scope);
        return _context.Collect(target, limits,
            (client, token) => client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                .GetPrivateLinkResourcesAsync(token),
            resource =>
            {
                if (!AdministrationContext.Same(resource.Id, $"{target.Path}/{resource.Name}"))
                {
                    throw new ControlledTransport.BoundaryException();
                }

                return new PrivateLinkObservation(resource.Name, resource.GroupId,
                    members: resource.RequiredMembers, zones: resource.RequiredZoneNames);
            }, cancellationToken);
    }

    /// <summary>Approves or rejects an existing connection. Does not provision a private endpoint.</summary>
    /// <param name="scope">The exact existing private-connection record.</param>
    /// <param name="state">Approved or Rejected; other states are not valid update instructions.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and UpdatePrivateConnection.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched state change.</param>
    /// <returns>A local operation handle, not proof of network reachability, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> UpdatePrivateConnectionAsync(PrivateConnectionScope scope,
        PrivateConnectionState state, ManagementReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (state is not (PrivateConnectionState.Approved or PrivateConnectionState.Rejected))
        {
            return ValueTask.FromResult(SecretOutcome<ManagementOperation>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }

        return _context.Mutate(scope, ManagementMutation.UpdatePrivateConnection, receipt, ArmCallTarget.At(ArmMethodContracts.PrivateConnectionUpdate, scope), RequestMethod.Put,
            [200], async (client, transport, token) =>
            {
                var data = new KeyVaultPrivateEndpointConnectionData
                {
                    ConnectionState = new KeyVaultPrivateLinkServiceConnectionState
                    {
                        Status = new KeyVaultPrivateEndpointServiceConnectionStatus(state.ToString())
                    }
                };
                var operation = await client.GetKeyVaultPrivateEndpointConnectionResource(
                    new ResourceIdentifier(scope.ResourceId)).UpdateAsync(WaitUntil.Started, data, token)
                    .ConfigureAwait(false);
                bool Validate() => operation.HasValue && AdministrationContext.Same(operation.Value.Id, scope.ResourceId);
                if (operation.HasValue && !Validate())
                {
                    throw new ControlledTransport.BoundaryException();
                }

                return ManagementOperation.From(operation, transport, _context.Timeout, _context.Time, Validate);
            }, cancellationToken);
    }

    /// <summary>Deletes a native private-connection record without provisioning or deleting the remote endpoint.</summary>
    /// <param name="scope">The exact connection record.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and DeletePrivateConnection.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched deletion.</param>
    /// <returns>A local operation handle, or a bounded failure without replay.</returns>
    /// <exception cref="ArgumentNullException">The scope or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> DeletePrivateConnectionAsync(PrivateConnectionScope scope,
        ManagementReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Mutate(scope, ManagementMutation.DeletePrivateConnection, receipt, ArmCallTarget.At(ArmMethodContracts.PrivateConnectionDelete, scope), RequestMethod.Delete,
            [200, 202, 204], async (client, transport, token) => ManagementOperation.From(
                await client.GetKeyVaultPrivateEndpointConnectionResource(new ResourceIdentifier(scope.ResourceId))
                    .DeleteAsync(WaitUntil.Started, token).ConfigureAwait(false), transport, _context.Timeout, _context.Time),
            cancellationToken);
    }

    private static PrivateConnectionObservation ObserveConnection(PrivateConnectionScope scope,
        KeyVaultPrivateEndpointConnectionData data)
    {
        if (!AdministrationContext.Same(data.Id, scope.ResourceId))
        {
            throw new ControlledTransport.BoundaryException();
        }

        var value = data.ConnectionState?.Status?.ToString();
        var state = Enum.TryParse<PrivateConnectionState>(value, ignoreCase: true, out var parsed) && Enum.IsDefined(parsed)
            ? parsed : PrivateConnectionState.Unknown;
        return new(scope, state, AdministrationContext.Provisioning(data.ProvisioningState?.ToString()));
    }
}
