using SecretKit.Core;

namespace SecretKit.ProviderContract.Tests;

public sealed class InventoryAuthorityTests
{
    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task InventoryExposesTheExactReaderAuthority(ProviderCase provider)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        await Assert.That(ReferenceEquals(fixture.Inventory.Authority, fixture.Reader.Authority)).IsTrue();
    }
}
