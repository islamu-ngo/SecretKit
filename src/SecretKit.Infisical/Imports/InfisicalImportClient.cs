using SecretKit.Core;

namespace SecretKit.Infisical;

/// <summary>Manages native imports and observes delivery through an explicit intended reader.</summary>
public sealed partial class InfisicalImportClient
{
    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalImportClient(InfisicalConnection connection) =>
        Connection = connection ?? throw new ArgumentNullException(nameof(connection));

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority => Connection.Authority;
}
