using Azure.Security.KeyVault.Secrets;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureBackupRestoreWitnessTests
{
    [Test]
    [Arguments("destination", true)]
    [Arguments("source-echo", false)]
    [Arguments("foreign", false)]
    [Arguments("wrong-name", false)]
    [Arguments("wrong-version", false)]
    [Arguments("wrong-tags", false)]
    public async Task RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata(string scenario, bool expected)
    {
        const string sourceHost = "source.vault.azure.net";
        const string destinationHost = "destination.vault.azure.net";
        const string version = "11111111111111111111111111111111";
        string actualHost = scenario switch
        {
            "source-echo" => sourceHost,
            "foreign" => "foreign.vault.azure.net",
            _ => destinationHost
        };
        string actualName = scenario == "wrong-name" ? "other" : "owned";
        string actualVersion = scenario == "wrong-version" ? "22222222222222222222222222222222" : version;
        var source = new SecretProperties(new Uri($"https://{sourceHost}/secrets/owned/{version}"))
        {
            Enabled = true,
            ContentType = "backup"
        };
        source.Tags.Add(key: "version", value: "first");
        var actual = new SecretProperties(new Uri($"https://{actualHost}/secrets/{actualName}/{actualVersion}"))
        {
            Enabled = true,
            ContentType = "backup"
        };
        actual.Tags.Add(key: "version", value: scenario == "wrong-tags" ? "other" : "first");

        await Assert.That(AzureNativeLifecycleEffects.MatchesRestoredVersion(
            actual, source, new Uri($"https://{destinationHost}/"))).IsEqualTo(expected);
    }
}
