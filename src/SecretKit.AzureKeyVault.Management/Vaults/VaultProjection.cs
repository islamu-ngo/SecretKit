using Azure.Core;
using Azure.ResourceManager.KeyVault;

namespace SecretKit.AzureKeyVault.Management.Internal.Vaults;

internal static class VaultProjection
{
    internal static VaultScope ParseVault(ResourceIdentifier id, SubscriptionScope subscription, ResourceGroupScope? group = null)
    {
        if (id.ResourceType != KeyVaultResource.ResourceType || id.ResourceGroupName is not { } groupName)
            throw new ControlledTransport.BoundaryException();

        var candidate = new VaultScope(group ?? new ResourceGroupScope(subscription, groupName), id.Name);
        if (!AdministrationContext.Same(id, candidate.ResourceId)) throw new ControlledTransport.BoundaryException();
        return candidate;
    }

    internal static VaultObservation Observe(VaultScope scope, KeyVaultData data)
    {
        if (!AdministrationContext.Same(data.Id, scope.ResourceId))
        {
            throw new ControlledTransport.BoundaryException();
        }

        return new(scope, AdministrationContext.Provisioning(data.Properties.ProvisioningState?.ToString()), data.Properties);
    }

    internal static DeletedVaultObservation ObserveDeleted(DeletedVaultScope scope, DeletedKeyVaultData data)
    {
        if (!AdministrationContext.Same(data.Id, scope.ResourceId))
        {
            throw new ControlledTransport.BoundaryException();
        }

        return new(scope, data.Properties.DeletedOn, data.Properties.ScheduledPurgeOn,
            data.Properties.PurgeProtectionEnabled);
    }
}
