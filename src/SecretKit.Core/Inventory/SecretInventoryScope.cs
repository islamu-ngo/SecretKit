namespace SecretKit.Core;

/// <summary>Provider-owned inventory coordinates bound to one authority.</summary>
public abstract class SecretInventoryScope
{
    private readonly SecretAuthority _authority;

    /// <summary>Binds a provider-specific inventory selection to an authority instance.</summary>
    /// <param name="authority">The identity the inspecting adapter must own.</param>
    /// <exception cref="ArgumentNullException"><paramref name="authority"/> is null.</exception>
    protected SecretInventoryScope(SecretAuthority authority)
    {
        ArgumentNullException.ThrowIfNull(authority);
        _authority = authority;
    }

    /// <summary>Checks whether this selection belongs to the exact authority instance.</summary>
    /// <param name="authority">The provider-instance identity to compare.</param>
    /// <returns>True only for the authority retained at construction.</returns>
    public bool BelongsTo(SecretAuthority authority) => ReferenceEquals(_authority, authority);

    /// <summary>Returns a fixed marker without inventory coordinates.</summary>
    public sealed override string ToString() => "[SecretInventoryScope]";
}
