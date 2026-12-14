using Microsoft.Extensions.Options;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Options;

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
        if (!runtime.HasValidOpeningPolicy())
            return ValidateOptionsResult.Fail("Runtime lifetime requires independently established valid evidence.");
        return ValidateOptionsResult.Success;
    }
}
