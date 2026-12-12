using System.Collections.ObjectModel;
using System.Text.Json.Serialization;
using Azure.ResourceManager.KeyVault.Models;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Explicit replacement/create settings. No credential, raw SDK model or arbitrary JSON.</summary>
public sealed class VaultConfiguration
{
    /// <summary>Validates a complete selected vault configuration and copies its secret access policies.</summary>
    /// <param name="location">The native Azure location segment.</param>
    /// <param name="tenantId">The nonempty tenant identifier governing the vault.</param>
    /// <param name="sku">The selected native service tier.</param>
    /// <param name="authorization">The requested vault authorization model.</param>
    /// <param name="purgeProtection">The requested native purge protection setting.</param>
    /// <param name="retentionDays">The requested soft-delete retention period, from 7 through 90 days.</param>
    /// <param name="publicNetworkAccess">Whether public network access is requested.</param>
    /// <param name="accessPolicies">Up to 16 unique policies in the selected tenant; null selects an empty list.</param>
    /// <exception cref="ArgumentException">A coordinate, setting or policy selection is invalid.</exception>
    public VaultConfiguration(string location, Guid tenantId, VaultSku sku, VaultAuthorization authorization,
        VaultPurgeProtection purgeProtection, int retentionDays, VaultPublicNetworkAccess publicNetworkAccess,
        IEnumerable<SecretAccessPolicy>? accessPolicies = null)
    {
        Location = ManagementScope.Segment(location, 50);
        TenantId = ManagementScope.Identifier(tenantId);
        if (!Enum.IsDefined(sku) || !Enum.IsDefined(authorization) || !Enum.IsDefined(purgeProtection) ||
            !Enum.IsDefined(publicNetworkAccess) || retentionDays is < 7 or > 90)
        {
            throw new ArgumentException("Invalid vault configuration.");
        }

        Sku = sku;
        EnableRbacAuthorization = authorization == VaultAuthorization.Rbac;
        EnablePurgeProtection = purgeProtection == VaultPurgeProtection.Enabled;
        RetentionDays = retentionDays;
        PublicNetworkAccess = publicNetworkAccess == VaultPublicNetworkAccess.Enabled;
        AccessPolicies = SelectPolicies(accessPolicies);
    }

    private ReadOnlyCollection<SecretAccessPolicy> SelectPolicies(
        IEnumerable<SecretAccessPolicy>? accessPolicies)
    {
        var policies = accessPolicies?.Take(17).ToArray() ?? [];
        if (policies.Length > 16 || policies.Any(p => p is null) ||
            policies.Any(p => p.TenantId != TenantId) ||
            policies.Select(p => (p.ObjectId, p.ApplicationId)).Distinct().Count() != policies.Length)
        {
            throw new ArgumentException("Invalid access-policy selection.");
        }

        return Array.AsReadOnly(policies);
    }

    /// <summary>Gets the protected native location.</summary>
    [JsonIgnore]
    public string Location { get; }
    /// <summary>Gets the protected tenant identifier.</summary>
    [JsonIgnore]
    public Guid TenantId { get; }
    /// <summary>Gets the requested native service tier.</summary>
    public VaultSku Sku { get; }
    /// <summary>Gets whether RBAC authorization is requested.</summary>
    public bool EnableRbacAuthorization { get; }
    /// <summary>Gets whether native purge protection is requested.</summary>
    public bool EnablePurgeProtection { get; }
    /// <summary>Gets the requested soft-delete retention days.</summary>
    public int RetentionDays { get; }
    /// <summary>Gets whether public network access is requested, not observed reachability.</summary>
    public bool PublicNetworkAccess { get; }
    /// <summary>Gets the copied policy selection; this does not prove effective runtime permissions.</summary>
    [JsonIgnore]
    public IReadOnlyList<SecretAccessPolicy> AccessPolicies { get; }
    internal KeyVaultCreateOrUpdateContent ToNative(bool recover)
    {
        var properties = new KeyVaultProperties(TenantId,
            new KeyVaultSku(KeyVaultSkuFamily.A,
                Sku == VaultSku.Standard ? KeyVaultSkuName.Standard : KeyVaultSkuName.Premium))
        {
            EnableRbacAuthorization = EnableRbacAuthorization,
            EnablePurgeProtection = EnablePurgeProtection,
            EnableSoftDelete = true,
            SoftDeleteRetentionInDays = RetentionDays,
            PublicNetworkAccess = PublicNetworkAccess ? "Enabled" : "Disabled",
            CreateMode = recover ? KeyVaultCreateMode.Recover : KeyVaultCreateMode.Default
        };
        foreach (var policy in AccessPolicies)
        {
            properties.AccessPolicies.Add(policy.ToNative());
        }

        return new KeyVaultCreateOrUpdateContent(Location, properties);
    }

    /// <summary>Returns a marker without tenant, location or policy contents.</summary>
    public override string ToString() => "[VaultConfiguration]";
}
