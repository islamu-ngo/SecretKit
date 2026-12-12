using System.Text.Json;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class NativeInfrastructureTests
{
    [Test]
    public async Task MissingSelectedRoleFailsWithoutConstructingRemoteClients()
    {
        using JsonDocument settings = JsonDocument.Parse("""{"vaultUri":"https://fixture.vault.azure.net","families":{}}""");
        await Assert.That(() => OwnedAzureEnvironment.Create(settings.RootElement)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ExactInventoryRegistersEveryAzureCase()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(root,
            "docs/internal/releases/admission/azure-key-vault.json"));
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(bytes);
        NativeCaseDefinition[] expected = inventory.Operations.SelectMany(operation =>
            operation.Variants.SelectMany(variant => operation.RequiredCases.Select(requiredCase =>
                new NativeCaseDefinition(new()
                {
                    Provider = "AzureKeyVault",
                    Operation = operation.Id,
                    Variant = variant,
                    Scope = "offline",
                    Case = requiredCase
                },
                    operation.Member)))).ToArray();
        using JsonDocument settings = JsonDocument.Parse("""
            {
              "vaultUri":"https://fixture.invalid",
              "setup":{"token":"offline-setup","expiresAt":"9999-12-31T23:59:59Z"},
              "runtime":{"token":"offline-runtime","expiresAt":"9999-12-31T23:59:59Z"},
              "denied":{"token":"offline-denied","expiresAt":"9999-12-31T23:59:59Z"},
              "administrative":{"token":"offline-admin","expiresAt":"9999-12-31T23:59:59Z"},
              "observer":{"token":"offline-observer","expiresAt":"9999-12-31T23:59:59Z"},
              "families":{}
            }
            """);
        using OwnedAzureEnvironment environment = OwnedAzureEnvironment.Create(settings.RootElement);
        var registry = new NativeCaseRegistry();

        AzureNativeCases.Register(registry, environment, expected);

        registry.ValidateAgainst(expected);
        await Assert.That(expected.Length).IsGreaterThan(0);
        string[] missing = expected.Where(d => registry.Find(d.Key) is null)
            .GroupBy(d => d.Key.Operation).Select(rows => $"{rows.Key} ({rows.Count()})").ToArray();
        if (missing.Length != 0)
            throw new InvalidOperationException($"Unregistered Azure cases: {string.Join(", ", missing)}");
    }

    [Test]
    public async Task InstalledNativeCasesRequireOwnedGateInputs()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var report = await NativeConsumerLauncher.RunFromEnvironmentAsync(root, provider: "AzureKeyVault", CancellationToken.None);
        await Assert.That(report.Discovered).IsGreaterThan(0);
        await Assert.That(report.ExitCode).IsEqualTo(0).Because("Native gate failed; protected diagnostics withheld.");
        await Assert.That(report.Failed).IsEqualTo(0);
    }
}
