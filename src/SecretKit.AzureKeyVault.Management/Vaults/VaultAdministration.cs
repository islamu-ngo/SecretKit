using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Management.Internal;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>
/// Azure public cloud only, Key Vault ARM 2026-02-01. Explicit administration identity,
/// host-owned transport, no data-plane access and no runtime delivery proof.
/// </summary>
public sealed class VaultAdministration
{
    private readonly AdministrationContext _context;

    /// <summary>Gets subscription inventory under this administrative identity.</summary>
    public SubscriptionAdministration Subscriptions { get; }

    /// <summary>Gets role definition and assignment operations.</summary>
    public RoleAdministration Roles { get; }

    /// <summary>Gets notification management and separately authorized delivery reads.</summary>
    public NotificationAdministration Notifications { get; }

    /// <summary>Gets private connection and private link operations.</summary>
    public PrivateConnectionAdministration PrivateConnections { get; }

    /// <summary>Gets vault inventory, configuration, policy and lifecycle operations.</summary>
    public VaultOperations Vaults { get; }

    /// <summary>Borrows an explicit administrative identity and transport without token acquisition or provider calls.</summary>
    /// <param name="administrativeCredential">Host-owned administrative credential; never used implicitly for runtime reads.</param>
    /// <param name="transport">Host-owned transport; its instrumentation and internal retries remain host responsibility.</param>
    /// <param name="maximumResponseBytes">The local response bound, from 1 KiB through 16 MiB.</param>
    /// <param name="timeout">A positive cooperative operation budget up to two minutes; null selects 30 seconds.</param>
    /// <param name="timeProvider">The deadline clock, or the system clock.</param>
    /// <exception cref="ArgumentNullException">The credential or transport is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A byte or time budget is invalid.</exception>
    public VaultAdministration(TokenCredential administrativeCredential, HttpPipelineTransport transport,
        int maximumResponseBytes = 1024 * 1024, TimeSpan? timeout = null, TimeProvider? timeProvider = null)
    {
        _context = new AdministrationContext(administrativeCredential, transport, maximumResponseBytes, timeout, timeProvider);
        Subscriptions = new(_context);
        Roles = new(_context);
        Notifications = new(_context);
        PrivateConnections = new(_context);
        Vaults = new(_context);
    }

    /// <summary>Creates read-only evidence bound to this client, exact scope instance and selected native mutation.</summary>
    /// <param name="scope">The native scope instance that will also be passed to the mutation.</param>
    /// <param name="operation">The mutation whose scope kind must match.</param>
    /// <returns>Unused local evidence; creation grants no permission and performs no provider call.</returns>
    /// <exception cref="ArgumentNullException">The scope is null.</exception>
    /// <exception cref="ArgumentException">The scope kind and mutation do not match.</exception>
    public ManagementReceipt PrepareReceipt(ManagementScope scope, ManagementMutation operation)
    {
        ArgumentNullException.ThrowIfNull(scope);
        bool valid = operation switch
        {
            ManagementMutation.CreateOrUpdateVault or ManagementMutation.RecoverVault or
            ManagementMutation.UpdateVault or ManagementMutation.DeleteVault or
            ManagementMutation.AddAccessPolicy or ManagementMutation.ReplaceAccessPolicy or
            ManagementMutation.RemoveAccessPolicy => scope is VaultScope,
            ManagementMutation.PurgeDeletedVault => scope is DeletedVaultScope,
            ManagementMutation.UpdatePrivateConnection or ManagementMutation.DeletePrivateConnection =>
                scope is PrivateConnectionScope,
            ManagementMutation.CreateRoleAssignment or ManagementMutation.DeleteRoleAssignment =>
                scope is RoleAssignmentScope { Parent: VaultScope },
            ManagementMutation.CreateOrUpdateNotification or ManagementMutation.UpdateNotification or
                ManagementMutation.DeleteNotification => scope is NotificationScope,
            _ => false
        };
        return valid ? _context.CreateReceipt(scope, operation) :
            throw new ArgumentException("Scope does not match the native operation.");
    }
}
