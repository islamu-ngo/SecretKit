using SecretKit.Core;

namespace SecretKit.ProviderContract.Tests;

public sealed class InventoryAuthorityTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task InventoryExposesTheExactReaderAuthority(bool azure)
    {
        await using IProviderFixture fixture = PortableReadTests.Create(azure);
        await Assert.That(ReferenceEquals(fixture.Inventory.Authority, fixture.Reader.Authority)).IsTrue();
    }
}
