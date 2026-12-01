namespace SecretKit.AzureKeyVault.Management;

/// <summary>The native vault service tier requested by configuration.</summary>
public enum VaultSku
{
    /// <summary>Select the Standard service tier.</summary>
    Standard,
    /// <summary>Select the Premium service tier.</summary>
    Premium
}
