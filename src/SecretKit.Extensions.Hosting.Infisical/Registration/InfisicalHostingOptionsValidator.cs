using Microsoft.Extensions.Options;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Registration;

internal sealed class InfisicalHostingOptionsValidator : IValidateOptions<InfisicalHostingOptions>
{
    public ValidateOptionsResult Validate(string? name, InfisicalHostingOptions options)
    {
        if (options.Runtime is not { } runtime || options.ClientSecret is null)
            return ValidateOptionsResult.Fail("An explicit runtime and bootstrap material factory are required.");
        try { runtime.ValidateForBootstrap(); }
        catch (ArgumentException)
        {
            return ValidateOptionsResult.Fail("Runtime context or network selection is invalid.");
        }
        if (runtime.OriginalIssuedAt is not { } original || original > runtime.TimeProvider.GetUtcNow() ||
            runtime.Lifetime == InfisicalTokenLifetime.Finite && (runtime.Period is not null || runtime.AbsoluteLifetimeLimit is not null) ||
            runtime.Lifetime == InfisicalTokenLifetime.Periodic &&
                (runtime.Period is not { } period || period <= runtime.RenewBefore || period > TimeSpan.FromDays(36500) ||
                runtime.AbsoluteLifetimeLimit <= runtime.TimeProvider.GetUtcNow()) ||
            runtime.Lifetime is not (InfisicalTokenLifetime.Finite or InfisicalTokenLifetime.Periodic))
            return ValidateOptionsResult.Fail("Runtime lifetime requires independently established valid evidence.");
        return ValidateOptionsResult.Success;
    }
}
