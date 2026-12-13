namespace SecretKit.ProviderContract.Tests;

public enum ProviderCase
{
    Infisical,
    AzureKeyVault
}

internal static class ProviderCases
{
    internal static IProviderFixture Create(ProviderCase provider) => provider switch
    {
        ProviderCase.Infisical => new InfisicalFixture(),
        ProviderCase.AzureKeyVault => new AzureFixture(),
        _ => throw new ArgumentOutOfRangeException(nameof(provider))
    };
}
