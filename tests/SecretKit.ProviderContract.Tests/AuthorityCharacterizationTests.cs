using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.ProviderContract.Tests;

public sealed class AuthorityCharacterizationTests
{
    [Test]
    public async Task ScopeConstructionRejectsDistinctAuthorities()
    {
        var reader = new InertCapability();
        var inventory = new InertCapability();

        await Assert.That(() => new InfisicalSecretScope(reader.Authority, reader, inventory, new(projectId: "project", environment: "test")))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task ScopeConstructionAcceptsDistinctCapabilitiesSharingTheOwningAuthority()
    {
        var owner = new SecretAuthority();
        var reader = new InertCapability(owner);
        var inventory = new InertCapability(owner);
        await Assert.That(() => new InfisicalSecretScope(owner, reader, inventory, new(projectId: "project", environment: "test")))
            .ThrowsNothing();
        await Assert.That(() => new InfisicalSecretScope(new SecretAuthority(), reader, inventory, new(projectId: "project", environment: "test")))
            .Throws<ArgumentException>();
    }

    private sealed class InertCapability(SecretAuthority? authority = null) : ISecretReader, ISecretInventory
    {
        public SecretAuthority Authority { get; } = authority ?? new();

        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(
            SecretReference reference, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Construction must not read.");

        public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
            SecretInventoryScope scope, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Construction must not inspect inventory.");
    }
}
