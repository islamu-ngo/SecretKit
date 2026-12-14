using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SecretKit.Infisical;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal static class InfisicalHealthRegistration
{
    internal static void AddRuntime(IServiceCollection services, string name,
        Func<IServiceProvider, InfisicalRuntimeSession> resolveRuntime) =>
        services.AddHealthChecks().Add(new HealthCheckRegistration(name,
            provider => new RuntimeHealthCheck(resolveRuntime(provider)), failureStatus: null, tags: null));

    internal static void AddMaintenance(IServiceCollection services) =>
        services.AddHealthChecks().Add(new HealthCheckRegistration(InfisicalRuntimeRegistration.RegistrationName,
            provider => provider.GetRequiredService<InfisicalAuthenticationMaintenance>(), failureStatus: null, tags: null));

    private sealed class RuntimeHealthCheck(InfisicalRuntimeSession runtime) : IHealthCheck
    {
        public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!runtime.IsAuthenticated) return Task.FromResult(HealthCheckResult.Unhealthy());
            InfisicalTokenSessionState state;
            try { state = runtime.TokenSession.State; }
            catch (Exception error) when (FatalException.Find(error) is null)
            {
                // HealthCheckService otherwise publishes exceptions from the host clock.
                return Task.FromResult(HealthCheckResult.Unhealthy());
            }
            return Task.FromResult(state switch
            {
                InfisicalTokenSessionState.Ready => HealthCheckResult.Healthy(),
                InfisicalTokenSessionState.RenewalDue or InfisicalTokenSessionState.Renewing => HealthCheckResult.Degraded(),
                _ => HealthCheckResult.Unhealthy()
            });
        }
    }
}
