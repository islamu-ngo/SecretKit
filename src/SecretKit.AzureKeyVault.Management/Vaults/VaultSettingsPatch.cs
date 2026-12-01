using Azure.ResourceManager.KeyVault.Models;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Null means omitted, not reset. Purge protection cannot be disabled by this contract.</summary>
public sealed class VaultSettingsPatch
{
    /// <summary>Creates a nonempty patch of the supported vault settings.</summary>
    /// <param name="enableRbacAuthorization">The RBAC mode to set, or null to omit it.</param>
    /// <param name="enablePurgeProtection">True to enable protection, or null to omit it; false is rejected.</param>
    /// <param name="publicNetworkAccess">The public-network setting to set, or null to omit it.</param>
    /// <exception cref="ArgumentException">The patch is empty or attempts to disable purge protection.</exception>
    public VaultSettingsPatch(bool? enableRbacAuthorization = null, bool? enablePurgeProtection = null,
        bool? publicNetworkAccess = null)
    {
        if (enablePurgeProtection == false ||
            (enableRbacAuthorization is null && enablePurgeProtection is null && publicNetworkAccess is null))
        {
            throw new ArgumentException("An explicit supported settings change is required.");
        }

        EnableRbacAuthorization = enableRbacAuthorization;
        EnablePurgeProtection = enablePurgeProtection;
        PublicNetworkAccess = publicNetworkAccess;
    }

    /// <summary>Gets the requested RBAC mode, or null for omission.</summary>
    public bool? EnableRbacAuthorization { get; }
    /// <summary>Gets the requested enablement of purge protection, or null for omission.</summary>
    public bool? EnablePurgeProtection { get; }
    /// <summary>Gets the requested public-network mode, or null for omission.</summary>
    public bool? PublicNetworkAccess { get; }
    internal KeyVaultPatch ToNative() => new()
    {
        Properties = new KeyVaultPatchProperties
        {
            EnableRbacAuthorization = EnableRbacAuthorization,
            EnablePurgeProtection = EnablePurgeProtection,
            PublicNetworkAccess = PublicNetworkAccess is null ? null : PublicNetworkAccess.Value ? "Enabled" : "Disabled"
        }
    };

    /// <summary>Returns a marker without patch contents.</summary>
    public override string ToString() => "[VaultSettingsPatch]";
}
