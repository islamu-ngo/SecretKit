using Azure;
using Azure.Core;
using Azure.ResourceManager;
using Azure.ResourceManager.KeyVault;
using Azure.ResourceManager.KeyVault.Models;
using Azure.ResourceManager.Resources;
using SecretKit.AzureKeyVault.Management.Internal;
using SecretKit.AzureKeyVault.Management.Internal.Vaults;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Manages vault metadata, configuration, policies and lifecycle under the root identity.</summary>
public sealed class VaultOperations
{
    private readonly AdministrationContext _context;

    internal VaultOperations(AdministrationContext context) => _context = context;

    /// <summary>Reads selected vault control-plane metadata without acquiring secret values.</summary>
    /// <param name="scope">The exact vault coordinates.</param>
    /// <param name="cancellationToken">Cancels the read and propagates caller cancellation.</param>
    /// <returns>Validated metadata, not runtime delivery evidence, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<SecretOutcome<VaultObservation>> GetVaultAsync(VaultScope scope,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Read(ArmCallTarget.At(ArmMethodContracts.VaultGet, scope), async (client, token) => VaultProjection.Observe(scope,
            (await client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId)).GetAsync(token)
                .ConfigureAwait(false)).Value.Data), cancellationToken);
    }

    /// <summary>Reads native deleted-vault metadata without recovering or purging the vault.</summary>
    /// <param name="scope">The exact deleted-vault location and coordinates.</param>
    /// <param name="cancellationToken">Cancels the read and propagates caller cancellation.</param>
    /// <returns>Validated deletion/protection metadata, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<SecretOutcome<DeletedVaultObservation>> GetDeletedVaultAsync(DeletedVaultScope scope,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Read(ArmCallTarget.At(ArmMethodContracts.VaultGetDeleted, scope), async (client, token) => VaultProjection.ObserveDeleted(scope,
            (await client.GetDeletedKeyVaultResource(new ResourceIdentifier(scope.ResourceId)).GetAsync(token)
                .ConfigureAwait(false)).Value.Data), cancellationToken);
    }

    /// <summary>Observes native vault-name availability without reserving or creating a vault.</summary>
    /// <param name="subscription">The explicitly selected subscription.</param>
    /// <param name="vaultName">The validated native name to check.</param>
    /// <param name="cancellationToken">Cancels the check and propagates caller cancellation.</param>
    /// <returns>A nullable availability observation, or a bounded failure; availability may immediately change.</returns>
    /// <exception cref="ArgumentNullException">The subscription is null.</exception>
    /// <exception cref="ArgumentException">The vault name is invalid.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public async ValueTask<SecretOutcome<VaultNameAvailability>> CheckNameAvailabilityAsync(
        SubscriptionScope subscription, string vaultName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        VaultScope.ValidateName(vaultName);
        return await _context.Read(ArmCallTarget.Below(ArmMethodContracts.VaultCheckNameAvailability, subscription),
            async (client, token) =>
            {
                var response = await client.GetSubscriptionResource(new ResourceIdentifier(subscription.ResourceId))
                    .CheckKeyVaultNameAvailabilityAsync(new KeyVaultNameAvailabilityContent(vaultName), token)
                    .ConfigureAwait(false);
                return new VaultNameAvailability(response.Value.NameAvailable);
            }, cancellationToken, method: RequestMethod.Post, diagnostic: AzureDiagnosticOperation.NameAvailability)
            .ConfigureAwait(false);
    }

    /// <summary>Explicit create/update, not conditional create. Recover uses native createMode, not empty creation.</summary>
    /// <param name="scope">The vault to create or replace.</param>
    /// <param name="configuration">The complete supported configuration selection.</param>
    /// <param name="receipt">Unused evidence prepared by this client for this scope and CreateOrUpdateVault.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched effect.</param>
    /// <returns>An operation handle for explicit status checks, or a bounded failure; no automatic replay occurs.</returns>
    /// <exception cref="ArgumentNullException">The scope, configuration or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> CreateOrUpdateVaultAsync(VaultScope scope,
        VaultConfiguration configuration, ManagementReceipt receipt, CancellationToken cancellationToken = default) =>
        CreateVault(scope, configuration, receipt, recover: false, cancellationToken);

    /// <summary>Requests native vault recovery using the recovery create mode; it does not create an empty replacement.</summary>
    /// <param name="scope">The intended recovered vault coordinates.</param>
    /// <param name="configuration">The explicit supported native recovery configuration.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and RecoverVault.</param>
    /// <param name="cancellationToken">Cancels locally without undoing recovery.</param>
    /// <returns>An operation handle for explicit status checks, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope, configuration or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> RecoverVaultAsync(VaultScope scope,
        VaultConfiguration configuration, ManagementReceipt receipt, CancellationToken cancellationToken = default) =>
        CreateVault(scope, configuration, receipt, recover: true, cancellationToken);

    private ValueTask<SecretOutcome<ManagementOperation>> CreateVault(VaultScope scope,
        VaultConfiguration configuration, ManagementReceipt receipt, bool recover, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(configuration);
        return _context.Mutate(scope, recover ? ManagementMutation.RecoverVault : ManagementMutation.CreateOrUpdateVault,
            receipt, ArmCallTarget.At(ArmMethodContracts.VaultCreateOrUpdate, scope), RequestMethod.Put, [200, 201], async (client, transport, token) =>
            {
                var collection = client.GetResourceGroupResource(new ResourceIdentifier(scope.ResourceGroup.ResourceId))
                    .GetKeyVaults();
                var operation = await collection.CreateOrUpdateAsync(WaitUntil.Started, scope.VaultName,
                    configuration.ToNative(recover), token).ConfigureAwait(false);
                bool Validate() => operation.HasValue && AdministrationContext.Same(operation.Value.Data.Id, scope.ResourceId);
                if (operation.HasValue && !Validate())
                {
                    throw new ControlledTransport.BoundaryException();
                }

                return ManagementOperation.From(operation, transport, _context.Timeout, _context.Time, Validate);
            }, cancellationToken);
    }

    /// <summary>Patches selected vault settings; omitted fields are not reset and purge protection cannot be disabled.</summary>
    /// <param name="scope">The exact vault to update.</param>
    /// <param name="settings">The supported nonempty settings patch.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and UpdateVault.</param>
    /// <param name="cancellationToken">Cancels locally; a dispatched update may already be applied.</param>
    /// <returns>Validated native metadata, or a bounded failure without replay.</returns>
    /// <exception cref="ArgumentNullException">The scope, settings or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<VaultObservation>> UpdateSettingsAsync(VaultScope scope,
        VaultSettingsPatch settings, ManagementReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(settings);
        return _context.Mutate(scope, ManagementMutation.UpdateVault, receipt, ArmCallTarget.At(ArmMethodContracts.VaultUpdate, scope), RequestMethod.Patch,
            [200, 201], async (client, _, token) => VaultProjection.Observe(scope,
                (await client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                    .UpdateAsync(settings.ToNative(), token).ConfigureAwait(false)).Value.Data), cancellationToken);
    }

    /// <summary>Requests vault deletion subject to native retention policy; no background wait or replay is performed.</summary>
    /// <param name="scope">The exact vault to delete.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and DeleteVault.</param>
    /// <param name="cancellationToken">Cancels locally without proving deletion did not occur.</param>
    /// <returns>A local operation handle, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> DeleteVaultAsync(VaultScope scope,
        ManagementReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Mutate(scope, ManagementMutation.DeleteVault, receipt, ArmCallTarget.At(ArmMethodContracts.VaultDelete, scope), RequestMethod.Delete,
            [200, 204], async (client, transport, token) => ManagementOperation.From(
                await client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                    .DeleteAsync(WaitUntil.Started, token).ConfigureAwait(false), transport, _context.Timeout, _context.Time),
            cancellationToken);
    }

    /// <summary>Requests permanent removal of a deleted vault; native protection and permissions remain authoritative.</summary>
    /// <param name="scope">The exact deleted-vault coordinates.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and PurgeDeletedVault.</param>
    /// <param name="cancellationToken">Cancels locally without undoing an applied purge.</param>
    /// <returns>A local operation handle, not proof of immediate global disappearance, or a bounded failure.</returns>
    /// <exception cref="ArgumentNullException">The scope or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<ManagementOperation>> PurgeDeletedVaultAsync(DeletedVaultScope scope,
        ManagementReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Mutate(scope, ManagementMutation.PurgeDeletedVault, receipt, ArmCallTarget.Below(ArmMethodContracts.VaultPurgeDeleted, scope),
            RequestMethod.Post, [200, 202], async (client, transport, token) => ManagementOperation.From(
                await client.GetDeletedKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                    .PurgeDeletedAsync(WaitUntil.Started, token).ConfigureAwait(false),
                transport, _context.Timeout, _context.Time), cancellationToken);
    }

    /// <summary>Applies an explicit native secret-only policy change without proving effective runtime permissions.</summary>
    /// <param name="scope">The exact vault whose access policies are changed.</param>
    /// <param name="change">The native add, replace or remove operation.</param>
    /// <param name="policies">One to sixteen distinct policy entries copied before dispatch.</param>
    /// <param name="receipt">Unused client-prepared evidence for this scope and the matching policy mutation.</param>
    /// <param name="cancellationToken">Cancels locally without undoing a dispatched policy change.</param>
    /// <returns>Validated policy metadata, or a bounded failure without replay.</returns>
    /// <exception cref="ArgumentNullException">The scope, policies or receipt is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed; inspect retained receipt evidence.</exception>
    public ValueTask<SecretOutcome<AccessPolicyObservation>> ChangeAccessPoliciesAsync(VaultScope scope,
        AccessPolicyChange change, IReadOnlyList<SecretAccessPolicy> policies, ManagementReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(policies);
        var selected = policies.Take(17).ToArray();
        if (!Enum.IsDefined(change) || selected.Length is < 1 or > 16 || selected.Any(p => p is null) ||
            selected.Select(p => (p.TenantId, p.ObjectId, p.ApplicationId)).Distinct().Count() != selected.Length)
        {
            return ValueTask.FromResult(SecretOutcome<AccessPolicyObservation>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }

        var operation = change switch
        {
            AccessPolicyChange.Add => ManagementMutation.AddAccessPolicy,
            AccessPolicyChange.Replace => ManagementMutation.ReplaceAccessPolicy,
            _ => ManagementMutation.RemoveAccessPolicy
        };
        var kind = change switch
        {
            AccessPolicyChange.Add => AccessPolicyUpdateKind.Add,
            AccessPolicyChange.Replace => AccessPolicyUpdateKind.Replace,
            _ => AccessPolicyUpdateKind.Remove
        };
        return _context.Mutate(scope, operation, receipt, ArmCallTarget.Below(ArmMethodContracts.AccessPolicyUpdate, scope, kind), RequestMethod.Put,
            [200, 201], async (client, _, token) =>
            {
                var native = new KeyVaultAccessPolicyParameters(
                    new KeyVaultAccessPolicyProperties(selected.Select(p => p.ToNative())));
                var result = (await client.GetKeyVaultResource(new ResourceIdentifier(scope.ResourceId))
                    .UpdateAccessPolicyAsync(kind, native, token).ConfigureAwait(false)).Value;
                // This endpoint represents the parent vault, not an arbitrary policy resource.
                if (!AdministrationContext.Same(result.Id, scope.ResourceId))
                {
                    throw new ControlledTransport.BoundaryException();
                }

                var projected = result.AccessPolicies.Select(SecretAccessPolicy.FromNative).ToArray();
                return new AccessPolicyObservation(projected);
            }, cancellationToken);
    }

    /// <summary>Collects bounded vault metadata in one resource group, without testing secret access.</summary>
    /// <param name="scope">The selected resource group.</param>
    /// <param name="limits">The local page/item/time budgets.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Validated observations with explicit completeness and bounded failure status.</returns>
    /// <exception cref="ArgumentNullException">The scope or limits is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<VaultObservation>> ListVaultsByResourceGroupAsync(ResourceGroupScope scope,
        CollectionLimits limits, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Collect(ArmCallTarget.Below(ArmMethodContracts.VaultListByResourceGroup, scope), limits,
            (client, token) => client.GetResourceGroupResource(new ResourceIdentifier(scope.ResourceId))
                .GetKeyVaults().GetAllAsync(cancellationToken: token),
            resource => VaultProjection.Observe(VaultProjection.ParseVault(resource.Id, scope.Subscription, scope), resource.Data),
            cancellationToken);
    }

    /// <summary>Collects bounded vault metadata across one subscription, without a remote snapshot.</summary>
    /// <param name="scope">The selected subscription.</param>
    /// <param name="limits">The local page/item/time budgets.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Validated observations with explicit completeness and bounded failure status.</returns>
    /// <exception cref="ArgumentNullException">The scope or limits is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<VaultObservation>> ListVaultsBySubscriptionAsync(SubscriptionScope scope,
        CollectionLimits limits, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Collect(ArmCallTarget.Below(ArmMethodContracts.VaultListBySubscription, scope), limits,
            (client, token) => client.GetSubscriptionResource(new ResourceIdentifier(scope.ResourceId))
                .GetKeyVaultsAsync(cancellationToken: token),
            resource => VaultProjection.Observe(VaultProjection.ParseVault(resource.Id, scope), resource.Data), cancellationToken);
    }

    /// <summary>Collects bounded deleted-vault metadata in one subscription without recovery or purge.</summary>
    /// <param name="scope">The selected subscription.</param>
    /// <param name="limits">The local page/item/time budgets.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Validated deleted-vault observations with explicit completeness.</returns>
    /// <exception cref="ArgumentNullException">The scope or limits is null.</exception>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<DeletedVaultObservation>> ListDeletedVaultsAsync(SubscriptionScope scope,
        CollectionLimits limits, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _context.Collect(ArmCallTarget.Below(ArmMethodContracts.VaultListDeleted, scope), limits,
            (client, token) => client.GetSubscriptionResource(new ResourceIdentifier(scope.ResourceId))
                .GetDeletedKeyVaultsAsync(token),
            resource =>
            {
                var id = resource.Id;
                if (id.ResourceType != DeletedKeyVaultResource.ResourceType ||
                    id.Location is not { } location)
                {
                    throw new ControlledTransport.BoundaryException();
                }

                var candidate = new DeletedVaultScope(scope, location: location.Name, vaultName: id.Name);
                if (!AdministrationContext.Same(id, candidate.ResourceId)) throw new ControlledTransport.BoundaryException();
                return VaultProjection.ObserveDeleted(candidate, resource.Data);
            }, cancellationToken);
    }
}
