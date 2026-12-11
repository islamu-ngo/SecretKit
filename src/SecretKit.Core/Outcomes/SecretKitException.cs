using System.Text.Json.Serialization;

namespace SecretKit.Core;

/// <summary>Base for SDK-defined exceptions carrying bounded failure evidence.</summary>
/// <remarks>Use <see cref="Error"/> as the safe JSON projection. Correlation is excluded from that projection
/// and from default exception formatting. No provider exception, material or coordinates are retained.</remarks>
public abstract class SecretKitException : Exception
{
    private protected SecretKitException(SecretError error)
        : base($"Secret operation did not succeed (Code: {(error ?? throw new ArgumentNullException(nameof(error))).Code}).")
    {
        Error = error;
    }

    /// <summary>Gets the same closed error that caused the failure, including its code.</summary>
    public SecretError Error { get; }

    /// <summary>Gets the protected correlation evidence from the closed error.</summary>
    [JsonIgnore]
    public SecretCorrelationId? CorrelationId => Error.CorrelationId;
}
