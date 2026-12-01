namespace SecretKit.AzureKeyVault.Management;

/// <summary>A native name-availability observation that does not reserve the name.</summary>
/// <param name="available">The provider's availability value, or null when not established.</param>
public sealed class VaultNameAvailability(bool? available)
{
    /// <summary>Gets reported availability, which may change immediately after observation.</summary>
    public bool? Available { get; } = available;
    /// <summary>Returns a marker without the requested name.</summary>
    public override string ToString() => "[VaultNameAvailability]";
}
