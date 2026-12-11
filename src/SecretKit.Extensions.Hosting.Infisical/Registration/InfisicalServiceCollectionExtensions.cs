using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Extensions.Hosting.Infisical.Internal.Registration;
using SecretKit.Infisical;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Explicit composition of already opened Infisical resources, without acquisition or background startup.</summary>
public static class InfisicalServiceCollectionExtensions
{
    /// <summary>Registers one owned, deferred runtime using explicit host options; registration performs no I/O.</summary>
    /// <remarks>The host owns and disposes the runtime. Authentication is lazy on first read or explicit admission.
    /// Configuration is frozen at registration; options reload never replaces a principal.</remarks>
    public static ISecretKitInfisicalBuilder AddSecretKitInfisical(this IServiceCollection services,
        Action<InfisicalHostingOptions> configureOptions) => InfisicalRuntimeRegistration.AddOwned(services, null, configureOptions);

    /// <summary>Registers an independently owned runtime under an explicit non-null service key.</summary>
    /// <remarks>Each key retains independent options, authority, bootstrap attempt and token lifecycle.</remarks>
    /// <exception cref="ArgumentException">The wildcard key would permit fallback credentials.</exception>
    public static ISecretKitInfisicalBuilder AddKeyedSecretKitInfisical(this IServiceCollection services,
        object serviceKey, Action<InfisicalHostingOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(serviceKey);
        if (ReferenceEquals(serviceKey, KeyedService.AnyKey))
            throw new ArgumentException("A specific service key is required; wildcard credentials are not permitted.", nameof(serviceKey));
        return InfisicalRuntimeRegistration.AddOwned(services, serviceKey, configureOptions);
    }

    /// <summary>Borrows the runtime and its narrow contracts without transferring disposal ownership.</summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="runtime">An application-owned runtime, which may be deferred.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>No token-session aliases are registered. Use the selected runtime's token session after authentication.</remarks>
    /// <exception cref="InvalidOperationException">A different owner already occupies an alias.</exception>
    public static IServiceCollection AddInfisicalRuntime(this IServiceCollection services,
        InfisicalRuntimeSession runtime) => InfisicalRuntimeRegistration.AddBorrowed(services, runtime);

    /// <summary>Explicitly opts into one host-started maintenance helper for the borrowed runtime.</summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="runtime">The application-owned runtime dedicated to this helper's session lifecycle.</param>
    /// <param name="shutdownTimeout">The helper's positive shutdown budget, at most one minute.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>The helper requires an authenticated runtime when resolved. It does not authenticate or start during registration.</remarks>
    /// <exception cref="InvalidOperationException">A different owner or maintenance selection is registered.</exception>
    public static IServiceCollection AddInfisicalAuthenticationMaintenance(this IServiceCollection services,
        InfisicalRuntimeSession runtime, TimeSpan shutdownTimeout) =>
        InfisicalMaintenanceRegistration.Add(services, runtime, shutdownTimeout);
}
