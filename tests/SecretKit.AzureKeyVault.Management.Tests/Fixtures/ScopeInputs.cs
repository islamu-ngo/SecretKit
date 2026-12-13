namespace SecretKit.AzureKeyVault.Management.Tests;

internal static class ScopeInputs
{
    internal const string Id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/group-canary/providers/Microsoft.KeyVault/vaults/vault-canary";
    internal static string VaultJson(string id, string state = "Succeeded") =>
        $$$"""{"id":"{{{id}}}","name":"vault-canary","type":"Microsoft.KeyVault/vaults","location":"eastus","properties":{"tenantId":"22222222-2222-2222-2222-222222222222","sku":{"family":"A","name":"standard"},"provisioningState":"{{{state}}}","vaultUri":"https://vault-canary.vault.azure.net/"}}""";

    internal static VaultScope Scope() => new(new ResourceGroupScope(
        new SubscriptionScope(Guid.Parse("11111111-1111-1111-1111-111111111111")), "group-canary"), "vault-canary");
}
