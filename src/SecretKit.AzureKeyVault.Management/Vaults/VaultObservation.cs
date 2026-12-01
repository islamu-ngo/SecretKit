using System.Text.Json.Serialization;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Selected vault control-plane metadata, not proof that an intended identity can obtain secrets.</summary>
/// <param name="scope">The observed vault coordinates.</param>
/// <param name="provisioningState">The bounded native provisioning state.</param>
/// <param name="enableRbacAuthorization">Reported RBAC mode, or null when absent.</param>
/// <param name="enablePurgeProtection">Reported purge protection, or null when absent.</param>
/// <param name="retentionDays">Reported retention days, or null when absent.</param>
public sealed class VaultObservation(VaultScope scope, NativeProvisioningState provisioningState,
    bool? enableRbacAuthorization, bool? enablePurgeProtection, int? retentionDays)
{
    /// <summary>Gets the protected observed vault scope.</summary>
    [JsonIgnore]
    public VaultScope Scope { get; } = scope;
    /// <summary>Gets reported provisioning knowledge.</summary>
    public NativeProvisioningState ProvisioningState { get; } = provisioningState;
    /// <summary>Gets the reported RBAC mode, if present.</summary>
    public bool? EnableRbacAuthorization { get; } = enableRbacAuthorization;
    /// <summary>Gets the reported purge protection, if present.</summary>
    public bool? EnablePurgeProtection { get; } = enablePurgeProtection;
    /// <summary>Gets reported soft-delete retention days, if present.</summary>
    public int? RetentionDays { get; } = retentionDays;
    /// <summary>Returns a marker without vault coordinates.</summary>
    public override string ToString() => "[VaultObservation]";
}
