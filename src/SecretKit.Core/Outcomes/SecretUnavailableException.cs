namespace SecretKit.Core;

/// <summary>A failed secret operation described only by closed failure evidence.</summary>
/// <remarks>No provider exception, material or coordinates are retained. Retry timing does not authorize replay.</remarks>
public sealed class SecretUnavailableException : SecretKitException
{
    /// <summary>Creates an exception retaining the supplied closed error without disclosing correlation.</summary>
    public SecretUnavailableException(SecretError error) : base(error) { }
}
