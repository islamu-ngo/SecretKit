using SecretKit.Core;

namespace SecretKit.ProviderContract.Tests;

internal interface IProviderFixture : IAsyncDisposable
{
    ISecretReader Reader { get; }
    ISecretInventory Inventory { get; }
    SecretReference Reference { get; }
    SecretInventoryScope Scope(int maximumItems = 1000);
    FixtureHandler Wire { get; }
    bool RejectUse { get; set; }
    HttpResponseMessage ReadResponse(string material, bool wrongCoordinates = false);
    HttpResponseMessage InventoryResponse(string canary);
}
