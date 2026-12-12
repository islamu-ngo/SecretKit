using Azure.ResourceManager.KeyVault.Models;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Null means omitted, not reset. Purge protection cannot be disabled by this contract.</summary>
public sealed class VaultSettingsPatch
{
    /// <summary>Creates a nonempty patch of the supported vault settings.</summary>
    /// <param name="authorization">The authorization model to set, or null to omit it.</param>
    /// <param name="purgeProtection">Enable protection or omit the setting. Disabling protection is rejected.</param>
    /// <param name="publicNetworkAccess">The public-network setting to set, or null to omit it.</param>
    /// <exception cref="ArgumentException">The patch is empty, uses an unknown setting or attempts to disable purge protection.</exception>
    public VaultSettingsPatch(VaultAuthorization? authorization = null, VaultPurgeProtection? purgeProtection = null,
        VaultPublicNetworkAccess? publicNetworkAccess = null)
    {
        if (authorization is null && purgeProtection is null && publicNetworkAccess is null)
        {
            throw new ArgumentException("An explicit supported settings change is required.");
        }

        EnableRbacAuthorization = authorization switch
        {
            null => null,
            VaultAuthorization.Rbac => true,
            VaultAuthorization.AccessPolicies => false,
            _ => throw new ArgumentException("Invalid vault authorization model.", nameof(authorization))
        };
        EnablePurgeProtection = purgeProtection switch
        {
            null => null,
            VaultPurgeProtection.Enabled => true,
            _ => throw new ArgumentException("Only enabling protection is supported.", nameof(purgeProtection))
        };
        PublicNetworkAccess = publicNetworkAccess switch
        {
            null => null,
            VaultPublicNetworkAccess.Enabled => true,
            VaultPublicNetworkAccess.Disabled => false,
            _ => throw new ArgumentException("Invalid vault network access.", nameof(publicNetworkAccess))
        };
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
