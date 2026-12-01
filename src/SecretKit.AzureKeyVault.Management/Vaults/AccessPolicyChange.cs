namespace SecretKit.AzureKeyVault.Management;

/// <summary>The native operation applied to selected secret access policies.</summary>
public enum AccessPolicyChange
{
    /// <summary>Add the supplied policy entries.</summary>
    Add,
    /// <summary>Replace policies using the supplied entries.</summary>
    Replace,
    /// <summary>Remove the supplied policy entries.</summary>
    Remove
}
