using SecretKit.AzureKeyVault.Management.Internal;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Lists subscriptions visible to the administrative identity.</summary>
public sealed class SubscriptionAdministration
{
    private readonly AdministrationContext _context;

    internal SubscriptionAdministration(AdministrationContext context) => _context = context;

    /// <summary>Collects subscription metadata under the selected administrative identity without testing secret access.</summary>
    /// <param name="limits">Local page, item and time budgets; null selects the default finite limits.</param>
    /// <param name="cancellationToken">Cancels enumeration and propagates caller cancellation.</param>
    /// <returns>Validated observations in provider page order with explicit completeness and bounded failure status.</returns>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    public ValueTask<ManagementInventory<SubscriptionObservation>> ListSubscriptionsAsync(
        CollectionLimits? limits = null, CancellationToken cancellationToken = default) =>
        _context.Collect(new ArmCallTarget(ArmMethodContracts.SubscriptionList.RequestPath, ArmMethodContracts.SubscriptionList), limits ?? new CollectionLimits(),
            (client, token) => client.GetSubscriptions().GetAllAsync(token),
            resource => new SubscriptionObservation(resource.Data), cancellationToken);
}
