namespace SecretKit.AzureKeyVault.Management;

/// <summary>Bounded native provisioning knowledge; success does not prove runtime access.</summary>
public enum NativeProvisioningState
{
    /// <summary>No recognized authoritative provisioning state was obtained.</summary>
    Unknown,
    /// <summary>The service reported completion.</summary>
    Succeeded,
    /// <summary>The service reported failure.</summary>
    Failed,
    /// <summary>The service reported cancellation, distinct from cancellation of local waiting.</summary>
    Canceled,
    /// <summary>The native operation has not established completion.</summary>
    Pending
}
