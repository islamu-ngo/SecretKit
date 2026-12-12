using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class MaterialDecodingTests
{
    [Test]
    [Arguments(false, @"\uD800", SecretErrorCategory.Invalid)]
    [Arguments(true, @"\uDC00", SecretErrorCategory.Invalid)]
    [Arguments(false, "direct", SecretErrorCategory.Invalid)]
    [Arguments(true, "direct", SecretErrorCategory.Invalid)]
    [Arguments(false, "oversize", SecretErrorCategory.Invalid)]
    [Arguments(true, "oversize", SecretErrorCategory.Invalid)]
    [Arguments(false, @"\uD83D\uDD11", null)]
    [Arguments(true, @"\uD83D\uDD11", null)]
    [Arguments(false, "transport", SecretErrorCategory.Unknown)]
    [Arguments(true, "transport", SecretErrorCategory.Unknown)]
    public async Task SelectedGetClassifiesOnlyItsMaterial(bool native, string input, SecretErrorCategory? expected)
    {
        var vault = new Uri("https://decode.vault.azure.net/");
        const string version = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        string value = input switch
        {
            "oversize" => new string('x', 1024 * 1024 + 1),
            "direct" => @"canary\uD800",
            _ => "canary" + input
        };
        var wire = new WireTransport((request, _) =>
        {
            if (input != "direct" && request.Headers.Authorization is null) return Task.FromResult(WireTransport.Challenge());
            if (input == "transport") throw new InvalidOperationException("canary transport failure");
            string json = $$"""{"attributes":{"enabled":true},"id":"{{vault}}secrets/one/{{version}}","value":"{{value}}"}""";
            return Task.FromResult(WireTransport.Json(200, json));
        });
        var client = new AzureKeyVaultClient(vault, new TestCredential(), wire, maximumResponseBytes: 2 * 1024 * 1024);
        var target = new SecretReference(client.Authority, new AzureSecretAddress(name: "one", version: native ? version : null));

        var result = native ? await client.GetSecretVersionAsync(target) : await client.ReadAsync(target);

        using var read = result.TryGetValue(out var returned) ? returned : null;
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
        await Assert.That(read?.Material.Reveal()).IsEqualTo(expected == null ? "canary🔑" : null);
        await Assert.That(JsonSerializer.Serialize(result).Contains("canary")).IsFalse();
    }
}
