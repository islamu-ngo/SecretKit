namespace SecretKit.AzureKeyVault.Management;

/// <summary>The provider-reported private-endpoint connection approval state.</summary>
public enum PrivateConnectionState
{
    /// <summary>No recognized state was reported.</summary>
    Unknown,
    /// <summary>Approval has not been established.</summary>
    Pending,
    /// <summary>The connection record is approved, without proof of network reachability.</summary>
    Approved,
    /// <summary>The connection record is rejected.</summary>
    Rejected,
    /// <summary>The provider reports the connection as disconnected.</summary>
    Disconnected
}
