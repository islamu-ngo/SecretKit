using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.ProviderContract.Tests;

public sealed class InventoryBoundaryTests
{
    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task InventoryReferenceCannotTransferAuthorityOrOverrideReadDenial(ProviderCase provider)
    {
        await using IProviderFixture owner = ProviderCases.Create(provider);
        await using IProviderFixture peer = ProviderCases.Create(provider);
        owner.Wire.Respond = (_, _) => Task.FromResult(owner.InventoryResponse("inventory-material-canary"));
        SecretInventory inventory = (await owner.Inventory.InspectAsync(owner.Scope(1))).Value;
        SecretReference selected = inventory.Items.Single().Reference;
        await Assert.That(selected.BelongsTo(owner.Reader.Authority)).IsTrue();
        await Assert.That(selected.BelongsTo(peer.Reader.Authority)).IsFalse();

        peer.RejectUse = true;
        SecretOutcome<SecretRead> foreign = await peer.Reader.ReadAsync(selected);
        using SecretRead? unexpectedForeign = foreign.IsSuccess ? foreign.Value : null;
        await Assert.That(foreign.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);

        owner.Wire.Respond = (_, _) => Task.FromResult(FixtureHandler.Json("{}", 403));
        SecretOutcome<SecretRead> denied = await owner.Reader.ReadAsync(selected);
        using SecretRead? unexpectedDenied = denied.IsSuccess ? denied.Value : null;
        await Assert.That(denied.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(() => denied.Value).Throws<InvalidOperationException>();

        owner.Wire.Respond = (_, _) => Task.FromResult(owner.ReadResponse("authorized-read-only"));
        using SecretRead allowed = (await owner.Reader.ReadAsync(selected)).Value;
        await Assert.That(allowed.Observation.Reference).IsSameReferenceAs(selected);
        await Assert.That(allowed.Material.UseUtf8(bytes => bytes.SequenceEqual("authorized-read-only"u8))).IsTrue();
    }

    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task EveryIncompleteInventoryEnvelopeRejectsEvenWhenTheFirstItemMeetsTheLimit(ProviderCase provider)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        using HttpResponseMessage response = fixture.InventoryResponse("inventory-material-canary");
        string document = await response.Content.ReadAsStringAsync();
        SecretInventoryScope scope = fixture.Scope(1);
        int length = 0;
        fixture.Wire.Respond = (_, _) => Task.FromResult(FixtureHandler.Json(document[..length]));

        for (; length < document.Length; length++)
        {
            SecretOutcome<SecretInventory> partial = await fixture.Inventory.InspectAsync(scope);
            await Assert.That(partial.IsSuccess).IsFalse()
                .Because($"the inventory envelope ended at character {length} of {document.Length}");
            await Assert.That(() => partial.Value).Throws<InvalidOperationException>();
            await Assert.That(JsonSerializer.Serialize(partial).Contains("inventory-material-canary", StringComparison.Ordinal))
                .IsFalse();
        }

        SecretInventory recovered = (await fixture.Inventory.InspectAsync(scope)).Value;
        await Assert.That(recovered.Items.Count).IsEqualTo(1);
        await Assert.That(recovered.IsComplete).IsFalse();
    }
}
