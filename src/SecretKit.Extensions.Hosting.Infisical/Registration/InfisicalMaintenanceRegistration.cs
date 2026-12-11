using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal static class InfisicalMaintenanceRegistration
{
    internal static IServiceCollection Add(IServiceCollection services,
        InfisicalRuntimeSession runtime, TimeSpan shutdownTimeout)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(runtime);
        if (shutdownTimeout <= TimeSpan.Zero || shutdownTimeout > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(shutdownTimeout));
        var selection = new SelectionProbe();
        var aliases = InfisicalRuntimeRegistration.PrepareBorrowed(services, runtime, selection.Observe);
        bool addHelper = selection.RequiresHelper(runtime, shutdownTimeout);
        aliases.Apply(services);
        if (!addHelper) return services;

        // The helper alone is container-owned; resolve the explicitly selected session only here.
        var helper = ServiceDescriptor.Singleton<InfisicalAuthenticationMaintenance>(
            _ => new InfisicalAuthenticationMaintenance(runtime.TokenSession, shutdownTimeout));
        services.AddSingleton(new MaintenanceSelection(runtime, shutdownTimeout, helper));
        services.Add(helper);
        services.AddSingleton<IHostedService>(provider =>
            provider.GetRequiredService<InfisicalAuthenticationMaintenance>());
        InfisicalHealthRegistration.AddMaintenance(services);
        return services;
    }

    private sealed record MaintenanceSelection(InfisicalRuntimeSession Runtime, TimeSpan ShutdownTimeout,
        ServiceDescriptor Helper);

    private sealed class SelectionProbe
    {
        private MaintenanceSelection? _selection;
        private ServiceDescriptor? _helper;

        internal void Observe(ServiceDescriptor descriptor)
        {
            if (descriptor.ServiceType == typeof(MaintenanceSelection))
            {
                if (_selection is not null || descriptor.IsKeyedService ||
                    descriptor.ImplementationInstance is not MaintenanceSelection selected)
                    throw new InvalidOperationException("A different Infisical maintenance selection is already registered.");
                _selection = selected;
            }
            if (descriptor.ServiceType == typeof(InfisicalAuthenticationMaintenance))
            {
                if (_helper is not null)
                    throw new InvalidOperationException("Infisical maintenance is already registered independently.");
                _helper = descriptor;
            }
        }

        internal bool RequiresHelper(InfisicalRuntimeSession runtime, TimeSpan timeout)
        {
            if (_selection is { } selected &&
                (!ReferenceEquals(selected.Runtime, runtime) || selected.ShutdownTimeout != timeout))
                throw new InvalidOperationException("A different Infisical maintenance selection is already registered.");
            if (!ReferenceEquals(_helper, _selection?.Helper))
                throw new InvalidOperationException("Infisical maintenance is already registered independently.");
            return _selection is null;
        }
    }
}
