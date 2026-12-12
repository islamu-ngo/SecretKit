using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SecretKit.Extensions.Hosting.Infisical.Internal.Lifecycle;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal sealed class InfisicalRuntimeBuilder(IServiceCollection services, object? key, string optionsName, TimeProvider runtimeClock)
    : ISecretKitInfisicalBuilder
{
    private bool _scope;
    private bool _admission;
    private bool _health;
    public IServiceCollection Services => services;
    private InfisicalRuntimeSession Runtime(IServiceProvider provider) => key is null
        ? provider.GetRequiredService<InfisicalRuntimeSession>()
        : provider.GetRequiredKeyedService<InfisicalRuntimeSession>(key);

    public ISecretKitInfisicalBuilder WithDefaultScope(string projectId, string environment, string folder = "/")
    {
        _ = new InfisicalSecretAddress(projectId, environment, folder, key: "validation");
        if (_scope) throw new InvalidOperationException("A default scope is already selected.");
        _scope = true;
        if (key is null)
            services.AddSingleton(provider => Runtime(provider).Connection.CreateScope(projectId, environment, folder));
        else
            services.AddKeyedSingleton<InfisicalSecretScope>(key,
                (provider, _) => Runtime(provider).Connection.CreateScope(projectId, environment, folder));
        return this;
    }

    public ISecretKitInfisicalBuilder WithStartupAdmission()
    {
        if (_admission) return this;
        _admission = true;
        services.AddSingleton<IHostedService>(provider => new InfisicalStartupAdmissionService(Runtime(provider),
            provider.GetService<TimeProvider>() ?? runtimeClock,
            provider.GetService<ILoggerFactory>()?.CreateLogger(InfisicalStartupAdmissionService.LogCategory) ?? NullLogger.Instance));
        return this;
    }

    public ISecretKitInfisicalBuilder WithHealthChecks()
    {
        if (_health) return this;
        _health = true;
        InfisicalHealthRegistration.AddRuntime(services, optionsName, Runtime);
        return this;
    }
}
