using System.Text.Json.Serialization;
using Azure.ResourceManager.KeyVault.Models;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Selected vault control-plane metadata, not proof that an intended identity can obtain secrets.</summary>
public sealed class VaultObservation
{
    internal VaultObservation(VaultScope scope, NativeProvisioningState provisioningState, KeyVaultProperties properties)
    {
        Scope = scope;
        ProvisioningState = provisioningState;
        EnableRbacAuthorization = properties.EnableRbacAuthorization;
        EnablePurgeProtection = properties.EnablePurgeProtection;
        RetentionDays = properties.SoftDeleteRetentionInDays;
    }

    /// <summary>Gets the protected observed vault scope.</summary>
    [JsonIgnore]
    public VaultScope Scope { get; }
    /// <summary>Gets reported provisioning knowledge.</summary>
    public NativeProvisioningState ProvisioningState { get; }
    /// <summary>Gets the reported RBAC mode, if present.</summary>
    public bool? EnableRbacAuthorization { get; }
    /// <summary>Gets the reported purge protection, if present.</summary>
    public bool? EnablePurgeProtection { get; }
    /// <summary>Gets reported soft-delete retention days, if present.</summary>
    public int? RetentionDays { get; }
    /// <summary>Returns a marker without vault coordinates.</summary>
    public override string ToString() => "[VaultObservation]";
}
