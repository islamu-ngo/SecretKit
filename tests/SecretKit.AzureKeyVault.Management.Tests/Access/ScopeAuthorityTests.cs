using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class ScopeAuthorityTests
{
    [Test]
    public async Task SubstitutedVaultCannotBecomeRequestedVaultEvidence()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(
            WireBackend.Json(200, ScopeInputs.VaultJson(ScopeInputs.Id.Replace(oldValue: "group-canary", newValue: "other-group")))));
        var client = new VaultAdministration(new Credential(), backend);
        var returned = await client.Vaults.GetVaultAsync(ScopeInputs.Scope());
        await Assert.That(returned.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }
}
