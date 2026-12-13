using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical.Internal.Options;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal static class InfisicalRuntimeRegistration
{
    internal const string RegistrationName = "secretkit-infisical";

    private static bool SharedContract(Type type) => type == typeof(ISecretReader) || type == typeof(ISecretInventory);

    internal static ISecretKitInfisicalBuilder AddOwned(IServiceCollection services, object? key,
        Action<InfisicalHostingOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);
        string name = ValidateAndName(services, key);
        var configured = new InfisicalHostingOptions();
        configureOptions(configured);
        var selected = configured.Runtime;
        var bootstrap = configured.ClientSecret;
        bool retry = configured.RetryReads;
        bool factory = configured.UseHttpClientFactory || retry;
        ValidateTransport(selected, factory);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<InfisicalHostingOptions>, InfisicalHostingOptionsValidator>());
        services.AddOptions<InfisicalHostingOptions>(name).Configure(options =>
        {
            options.Runtime = selected;
            options.ClientSecret = bootstrap;
            options.RetryReads = retry;
            options.UseHttpClientFactory = factory;
        }).ValidateOnStart();
        RegisterAliases(services, key, Create);
        return new InfisicalRuntimeBuilder(services, key, name, selected?.TimeProvider ?? TimeProvider.System);

        InfisicalRuntimeSession Create(IServiceProvider provider)
        {
            var options = provider.GetRequiredService<IOptionsMonitor<InfisicalHostingOptions>>().Get(name);
            if (!ReferenceEquals(options.Runtime, selected) || !ReferenceEquals(options.ClientSecret, bootstrap) ||
                options.RetryReads != retry || options.UseHttpClientFactory != factory)
                throw new InvalidOperationException("The registered runtime and transport selection cannot be replaced.");
            if (!factory) return InfisicalRuntimeSession.CreateDeferred(selected!, bootstrap!);
            var pipeline = new InfisicalHttpPipeline(name, selected!, retry);
            try { return InfisicalRuntimeSession.CreateDeferred(pipeline.Bind(), bootstrap!, pipeline); }
            catch
            {
                // The runtime only takes ownership after deferred construction succeeds.
                pipeline.Dispose();
                throw;
            }
        }
    }

    private static string ValidateAndName(IServiceCollection services, object? key)
    {
        Type[] contracts = [typeof(InfisicalRuntimeSession), typeof(InfisicalConnection), typeof(ISecretReader),
            typeof(ISecretInventory), typeof(InfisicalSecretClient), typeof(InfisicalInventoryClient),
            typeof(InfisicalImportClient), typeof(InfisicalPolicyClient), typeof(InfisicalSecretScope)];
        int keyedRuntimeCount = 0;
        foreach (ServiceDescriptor descriptor in services)
        {
            if (descriptor.IsKeyedService && descriptor.ServiceType == typeof(InfisicalRuntimeSession))
                keyedRuntimeCount++;
            if (contracts.Contains(descriptor.ServiceType) && Equals(descriptor.ServiceKey, key) &&
                (key is not null || !SharedContract(descriptor.ServiceType)))
                throw new InvalidOperationException("An Infisical runtime contract is already registered for this key.");
        }
        return key is null ? RegistrationName : FormattableString.Invariant($"{RegistrationName}-{1 + keyedRuntimeCount}");
    }

    private static void ValidateTransport(InfisicalRuntimeOptions? selected, bool factory)
    {
        if (selected?.Network is { Transport.IsHostControlled: true } network && (factory || network.Proxy is not null))
            throw new InvalidOperationException("Host-controlled transport cannot select SDK proxy or read resilience.");
    }

    private static void RegisterAliases(IServiceCollection services, object? key,
        Func<IServiceProvider, InfisicalRuntimeSession> create)
    {
        if (key is null)
        {
            services.AddSingleton(create);
            services.AddSingleton(provider => provider.GetRequiredService<InfisicalRuntimeSession>().Connection);
            services.AddSingleton(provider => new InfisicalSecretClient(provider.GetRequiredService<InfisicalConnection>()));
            services.AddSingleton(provider => new InfisicalInventoryClient(provider.GetRequiredService<InfisicalConnection>()));
            services.AddSingleton(provider => new InfisicalImportClient(provider.GetRequiredService<InfisicalConnection>()));
            services.AddSingleton(provider => new InfisicalPolicyClient(provider.GetRequiredService<InfisicalConnection>()));
            services.AddSingleton<ISecretReader>(provider => provider.GetRequiredService<InfisicalSecretClient>());
            services.AddSingleton<ISecretInventory>(provider => provider.GetRequiredService<InfisicalInventoryClient>());
        }
        else
        {
            services.AddKeyedSingleton<InfisicalRuntimeSession>(key, (provider, _) => create(provider));
            services.AddKeyedSingleton<InfisicalConnection>(key, (provider, _) => provider.GetRequiredKeyedService<InfisicalRuntimeSession>(key).Connection);
            services.AddKeyedSingleton<InfisicalSecretClient>(key, (provider, _) => new(provider.GetRequiredKeyedService<InfisicalConnection>(key)));
            services.AddKeyedSingleton<InfisicalInventoryClient>(key, (provider, _) => new(provider.GetRequiredKeyedService<InfisicalConnection>(key)));
            services.AddKeyedSingleton<InfisicalImportClient>(key, (provider, _) => new(provider.GetRequiredKeyedService<InfisicalConnection>(key)));
            services.AddKeyedSingleton<InfisicalPolicyClient>(key, (provider, _) => new(provider.GetRequiredKeyedService<InfisicalConnection>(key)));
            services.AddKeyedSingleton<ISecretReader>(key, (provider, _) => provider.GetRequiredKeyedService<InfisicalSecretClient>(key));
            services.AddKeyedSingleton<ISecretInventory>(key, (provider, _) => provider.GetRequiredKeyedService<InfisicalInventoryClient>(key));
        }
    }

    internal static IServiceCollection AddBorrowed(IServiceCollection services, InfisicalRuntimeSession runtime)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(runtime);
        PrepareBorrowed(services, runtime).Apply(services);
        return services;
    }

    internal static BorrowedAliases PrepareBorrowed(IServiceCollection services, InfisicalRuntimeSession runtime,
        Action<ServiceDescriptor>? inspectMaintenance = null)
    {
        var aliases = new BorrowedAliases(runtime);
        foreach (ServiceDescriptor descriptor in services)
        {
            inspectMaintenance?.Invoke(descriptor);
            aliases.Observe(descriptor);
        }
        return aliases;
    }
}
