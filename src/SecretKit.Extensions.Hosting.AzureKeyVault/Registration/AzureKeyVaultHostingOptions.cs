using System.Text.Json.Serialization;
using Azure.Core;
using Azure.Core.Pipeline;
using Microsoft.Extensions.Options;
using SecretKit.AzureKeyVault;

namespace SecretKit.Extensions.Hosting.AzureKeyVault;

/// <summary>Host selections for one Azure Key Vault data-plane client.</summary>
/// <remarks>Options are captured once. The host retains ownership of its credential and transport.</remarks>
public sealed class AzureKeyVaultHostingOptions
{
    /// <summary>The required fixed HTTPS vault origin admitted by <see cref="AzureKeyVaultClient"/>.</summary>
    [JsonIgnore]
    public Uri? VaultUri { get; set; }

    /// <summary>The required host-selected credential. No default or fallback identity is created.</summary>
    [JsonIgnore]
    public TokenCredential? Credential { get; set; }

    /// <summary>An optional borrowed transport, or null to use the native client's transport.</summary>
    [JsonIgnore]
    public HttpPipelineTransport? Transport { get; set; }

    /// <summary>The clock for native observations and deadlines; null selects the system clock.</summary>
    [JsonIgnore]
    public TimeProvider? TimeProvider { get; set; }

    /// <summary>The native response byte limit (1 KiB through 16 MiB, default 1 MiB).</summary>
    public int MaximumResponseBytes { get; set; } = 1024 * 1024;

    /// <summary>Optional cooperative deadline per operation; positive and at most one minute when set.</summary>
    public TimeSpan? OperationTimeout { get; set; }

    /// <summary>Returns a fixed label without vault coordinates or host-selected objects.</summary>
    public override string ToString() => "[AzureKeyVaultHostingOptions]";

    internal static Func<AzureKeyVaultClient> CaptureFactory(Action<AzureKeyVaultHostingOptions> configure, string name)
    {
        var options = new AzureKeyVaultHostingOptions();
        configure(options);
        // Copy the selections, not the borrowed objects. No caller can mutate this copy.
        var selected = (AzureKeyVaultHostingOptions)options.MemberwiseClone();
        return () => selected.CreateClient(name);
    }

    private AzureKeyVaultClient CreateClient(string name)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(VaultUri);
            ArgumentNullException.ThrowIfNull(Credential);
            return new(VaultUri, Credential, Transport, TimeProvider, MaximumResponseBytes, OperationTimeout);
        }
        catch (ArgumentException)
        {
            throw new OptionsValidationException(name, typeof(AzureKeyVaultHostingOptions),
                ["A valid vault origin, explicit credential and supported native budgets are required."]);
        }
    }
}
