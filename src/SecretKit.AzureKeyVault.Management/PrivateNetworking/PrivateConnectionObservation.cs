using System.Text.Json.Serialization;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Control-plane private-connection state, not a connectivity test.</summary>
/// <param name="scope">The observed connection coordinates.</param>
/// <param name="state">The native approval state.</param>
/// <param name="provisioningState">The native provisioning state.</param>
public sealed class PrivateConnectionObservation(PrivateConnectionScope scope, PrivateConnectionState state,
    NativeProvisioningState provisioningState)
{
    /// <summary>Gets the protected private-connection scope.</summary>
    [JsonIgnore]
    public PrivateConnectionScope Scope { get; } = scope;
    /// <summary>Gets the reported approval state.</summary>
    public PrivateConnectionState State { get; } = state;
    /// <summary>Gets the reported provisioning state.</summary>
    public NativeProvisioningState ProvisioningState { get; } = provisioningState;
    /// <summary>Returns a marker without connection coordinates.</summary>
    public override string ToString() => "[PrivateConnectionObservation]";
}
