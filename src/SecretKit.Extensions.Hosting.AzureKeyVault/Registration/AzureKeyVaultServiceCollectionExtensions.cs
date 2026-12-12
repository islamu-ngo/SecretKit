using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using SecretKit.AzureKeyVault;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.AzureKeyVault;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers the native Azure Key Vault data-plane client without acquiring credentials or reading secrets.</summary>
public static class AzureKeyVaultServiceCollectionExtensions
{
    private const string RegistrationName = "secretkit-azure-keyvault";

    /// <summary>Registers an unkeyed singleton client and its reader and inventory aliases.</summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="configureOptions">Selects the vault, credential and native client settings once.</param>
    /// <returns>The builder for this registration.</returns>
    /// <exception cref="InvalidOperationException">An unkeyed Azure client is already registered.</exception>
    public static ISecretKitAzureKeyVaultBuilder AddSecretKitAzureKeyVault(this IServiceCollection services,
        Action<AzureKeyVaultHostingOptions> configureOptions) => Register(services, null, configureOptions);

    /// <summary>Registers an independently bound singleton client and its aliases under one key.</summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="serviceKey">An explicit, non-null key, never the wildcard key.</param>
    /// <param name="configureOptions">Selects the vault, credential and native client settings once.</param>
    /// <returns>The builder for this registration.</returns>
    /// <exception cref="ArgumentException">The key is null or is a wildcard.</exception>
    /// <exception cref="InvalidOperationException">A client, reader or inventory already occupies this key.</exception>
    public static ISecretKitAzureKeyVaultBuilder AddKeyedSecretKitAzureKeyVault(this IServiceCollection services,
        object serviceKey, Action<AzureKeyVaultHostingOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(serviceKey);
        if (ReferenceEquals(serviceKey, KeyedService.AnyKey))
            throw new ArgumentException("A specific service key is required.", nameof(serviceKey));
        return Register(services, serviceKey, configureOptions);
    }

    private static Builder Register(IServiceCollection services, object? key, Action<AzureKeyVaultHostingOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (services.Any(d => Equals(d.ServiceKey, key) && (d.ServiceType == typeof(AzureKeyVaultClient) ||
            (key is not null && (d.ServiceType == typeof(ISecretReader) || d.ServiceType == typeof(ISecretInventory))))))
            throw new InvalidOperationException("An Azure Key Vault runtime contract is already registered for this key.");

        string name = key is null ? RegistrationName : FormattableString.Invariant(
            $"{RegistrationName}-{1 + services.Count(d => d.IsKeyedService && d.ServiceType == typeof(AzureKeyVaultClient))}");
        var create = AzureKeyVaultHostingOptions.CaptureFactory(configure, name);
        AzureKeyVaultClient Resolve(IServiceProvider provider) => key is null
            ? provider.GetRequiredService<AzureKeyVaultClient>()
            : provider.GetRequiredKeyedService<AzureKeyVaultClient>(key);
        if (key is null)
        {
            services.AddSingleton(_ => create());
            services.AddSingleton<ISecretReader>(Resolve);
            services.AddSingleton<ISecretInventory>(Resolve);
        }
        else
        {
            services.AddKeyedSingleton<AzureKeyVaultClient>(key, (_, _) => create());
            services.AddKeyedSingleton<ISecretReader>(key, (provider, _) => Resolve(provider));
            services.AddKeyedSingleton<ISecretInventory>(key, (provider, _) => Resolve(provider));
        }
        return new Builder(services, name, Resolve);
    }

    private sealed class Builder(IServiceCollection services, string name, Func<IServiceProvider, AzureKeyVaultClient> resolve)
        : ISecretKitAzureKeyVaultBuilder
    {
        private bool _healthRegistered;
        public IServiceCollection Services => services;

        public ISecretKitAzureKeyVaultBuilder WithHealthChecks()
        {
            if (_healthRegistered) return this;
            Services.AddHealthChecks().Add(new HealthCheckRegistration(name,
                provider => new ConfigurationHealthCheck(() => resolve(provider)), failureStatus: null, tags: null));
            _healthRegistered = true;
            return this;
        }
    }

    private sealed class ConfigurationHealthCheck(Func<AzureKeyVaultClient> resolve) : IHealthCheck
    {
        public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                _ = resolve();
                return Task.FromResult(HealthCheckResult.Healthy("Local client configuration valid; authentication, permissions and delivery not tested."));
            }
            catch (OptionsValidationException)
            {
                return Task.FromResult(HealthCheckResult.Unhealthy("Local client configuration invalid."));
            }
        }
    }
}
