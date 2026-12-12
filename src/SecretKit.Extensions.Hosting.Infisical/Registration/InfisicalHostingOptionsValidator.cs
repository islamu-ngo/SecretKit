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
        if (!HasLifetimeEvidence(runtime))
            return ValidateOptionsResult.Fail("Runtime lifetime requires independently established valid evidence.");
        return ValidateOptionsResult.Success;
    }

    private static bool HasLifetimeEvidence(InfisicalRuntimeOptions runtime)
    {
        if (runtime.OriginalIssuedAt is not { } original || original > runtime.TimeProvider.GetUtcNow())
            return false;
        return runtime.Lifetime switch
        {
            InfisicalTokenLifetime.Finite => runtime.Period is null && runtime.AbsoluteLifetimeLimit is null,
            InfisicalTokenLifetime.Periodic => HasPeriodicEvidence(runtime),
            _ => false
        };
    }

    private static bool HasPeriodicEvidence(InfisicalRuntimeOptions runtime)
    {
        if (runtime.Period is not { } period || period <= runtime.RenewBefore || period > TimeSpan.FromDays(36500))
            return false;
        // An optional ceiling, when present, must still be in the future.
        var now = runtime.TimeProvider.GetUtcNow();
        return runtime.AbsoluteLifetimeLimit is not { } ceiling || ceiling > now;
    }
}
