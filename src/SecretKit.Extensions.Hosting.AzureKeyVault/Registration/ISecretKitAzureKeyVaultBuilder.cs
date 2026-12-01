using Microsoft.Extensions.DependencyInjection;

namespace SecretKit.Extensions.Hosting.AzureKeyVault;

/// <summary>Optional host integration for one explicitly selected vault and credential.</summary>
public interface ISecretKitAzureKeyVaultBuilder
{
    /// <summary>The collection receiving this registration.</summary>
    IServiceCollection Services { get; }

    /// <summary>Adds a local configuration check without testing authentication, permissions or delivery.</summary>
    /// <returns>This builder. Repeated calls register only one check.</returns>
    ISecretKitAzureKeyVaultBuilder WithHealthChecks();
}
