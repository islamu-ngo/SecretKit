using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class MaterialDecodingTests
{
    [Test]
    [Arguments(false, @"\uD800", SecretStatus.Invalid)]
    [Arguments(true, @"\uDC00", SecretStatus.Invalid)]
    [Arguments(false, "direct", SecretStatus.Invalid)]
    [Arguments(true, "direct", SecretStatus.Invalid)]
    [Arguments(false, "oversize", SecretStatus.Invalid)]
    [Arguments(true, "oversize", SecretStatus.Invalid)]
    [Arguments(false, @"\uD83D\uDD11", SecretStatus.Success)]
    [Arguments(true, @"\uD83D\uDD11", SecretStatus.Success)]
    [Arguments(false, "transport", SecretStatus.Unknown)]
    [Arguments(true, "transport", SecretStatus.Unknown)]
    public async Task SelectedGetClassifiesOnlyItsMaterial(bool native, string input, SecretStatus expected)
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
        var target = new SecretReference(client.Authority, new AzureSecretAddress("one", native ? version : null));

        var result = native ? await client.GetSecretVersionAsync(target) : await client.ReadAsync(target);

        using var read = result.TryGetValue(out var returned) ? returned : null;
        await Assert.That(result.Status).IsEqualTo(expected);
        await Assert.That(read?.Material.Reveal()).IsEqualTo(expected == SecretStatus.Success ? "canary🔑" : null);
        await Assert.That(JsonSerializer.Serialize(result).Contains("canary")).IsFalse();
    }
}
