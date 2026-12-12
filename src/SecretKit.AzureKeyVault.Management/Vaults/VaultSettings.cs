namespace SecretKit.AzureKeyVault.Management;

/// <summary>Requested vault data-plane authorization model.</summary>
public enum VaultAuthorization
{
    /// <summary>Use Azure role-based access control.</summary>
    Rbac,
    /// <summary>Use explicit vault access policies.</summary>
    AccessPolicies
}

/// <summary>Requested protection against permanent removal during the retention period.</summary>
public enum VaultPurgeProtection
{
    /// <summary>Enable purge protection.</summary>
    Enabled,
    /// <summary>Leave protection off at creation. A settings patch cannot disable it.</summary>
    Disabled
}

/// <summary>Requested native public network access, independent of effective reachability.</summary>
public enum VaultPublicNetworkAccess
{
    /// <summary>Disable public network access.</summary>
    Disabled,
    /// <summary>Enable public network access subject to Azure network policy.</summary>
    Enabled
}
