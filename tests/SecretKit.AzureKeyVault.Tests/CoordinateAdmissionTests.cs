using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class CoordinateAdmissionTests
{
    private static readonly Uri Vault = new("https://coordinate.vault.azure.net");
    private const string Version = "0123456789abcdef0123456789abcdef";

    [Test]
    [Arguments("/discard/..")]
    [Arguments("/discard/%2e%2e/")]
    public async Task VaultSelectionRequiresABareOriginBeforeUriNormalization(string path)
    {
        var uri = new Uri(Vault.GetLeftPart(UriPartial.Authority) + path);
        await Assert.That(() => new AzureKeyVaultClient(uri, new TestCredential())).Throws<ArgumentException>();
    }

    [Test]
    public async Task NormalizedCoordinatesCannotProveAReadOrWrite()
    {
        string json = JsonSerializer.Serialize(new
        {
            id = $"{Vault}other/../secrets/requested/{Version}",
            value = "synthetic-value",
            attributes = new { enabled = true }
        });
        var wire = new WireTransport((request, _) => Task.FromResult(request.Headers.Authorization is null
            ? WireTransport.Challenge()
            : WireTransport.Json(200, json)));
        using var client = new AzureKeyVaultClient(Vault, new TestCredential(), wire);
        var target = new SecretReference(client.Authority, new AzureSecretAddress("requested"));
        var read = await client.ReadAsync(target);
        if (read.IsSuccess) read.Value.Dispose();
        using var material = SecretMaterial.FromText("synthetic-value");
        var receipt = client.CreateReceipt(target);
        var write = await client.SetSecretAsync(new AzureSetSecretRequest(target, material), receipt);

        await Assert.That(read.Error?.Code).IsEqualTo(SecretErrorCode.InvalidResponse);
        await Assert.That(write.Error?.Code).IsEqualTo(SecretErrorCode.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task DuplicateLinkEndingInNullCannotProveInventoryCompleteness()
    {
        var wire = new WireTransport((request, _) => Task.FromResult(WireTransport.Json(200,
            $$"""{"value":[],"nextLink":"{{request.RequestUri!.AbsoluteUri}}","nextLink":null}""")));
        using var client = new AzureKeyVaultClient(Vault, new TestCredential(), wire);
        var result = await client.InspectAsync(new AzureInventoryScope(client.Authority, maximumPages: 1));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task InventoryRejectsAnAliasedContinuationEvenAtItsPageLimit()
    {
        var wire = new WireTransport((request, _) => Task.FromResult(WireTransport.Json(200,
            JsonSerializer.Serialize(new
            {
                value = Array.Empty<object>(),
                nextLink = $"{Vault}other/../secrets{request.RequestUri!.Query}"
            }))));
        using var client = new AzureKeyVaultClient(Vault, new TestCredential(), wire);
        var result = await client.InspectAsync(new AzureInventoryScope(client.Authority, maximumPages: 1));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }
}
