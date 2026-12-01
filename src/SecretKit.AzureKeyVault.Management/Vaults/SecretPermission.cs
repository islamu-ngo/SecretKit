namespace SecretKit.AzureKeyVault.Management;

/// <summary>Native secret-only access-policy permissions; these do not include key or certificate access.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711", Justification = "Permission names the native access-policy concept, not a legacy code-access-security permission class.")]
public enum SecretPermission
{
    /// <summary>Read a secret value.</summary>
    Get,
    /// <summary>Enumerate secret metadata.</summary>
    List,
    /// <summary>Create a secret version.</summary>
    Set,
    /// <summary>Delete a secret.</summary>
    Delete,
    /// <summary>Recover a soft-deleted secret.</summary>
    Recover,
    /// <summary>Acquire a native encrypted backup.</summary>
    Backup,
    /// <summary>Restore a native backup.</summary>
    Restore,
    /// <summary>Permanently remove a deleted secret, subject to provider protections.</summary>
    Purge
}
