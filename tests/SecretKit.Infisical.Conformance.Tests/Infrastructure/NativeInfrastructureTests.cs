using System.Text.Json;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class NativeInfrastructureTests
{
    [Test]
    public async Task MissingSelectedRoleFailsWithoutConstructingRemoteClients()
    {
        using JsonDocument settings = JsonDocument.Parse("""{"origin":"https://fixture.infisical.invalid","families":{}}""");
        await Assert.That(() => NativeEnvironment.Create(settings.RootElement)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ExactInventoryRegistersEveryInfisicalCase()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(root,
            "docs/internal/releases/admission/infisical.json"));
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(bytes);
        NativeCaseDefinition[] expected = inventory.Operations.SelectMany(operation =>
            operation.Variants.SelectMany(variant => operation.RequiredCases.Select(requiredCase =>
                new NativeCaseDefinition(new()
                {
                    Provider = "Infisical",
                    Operation = operation.Id,
                    Variant = variant,
                    Scope = "offline",
                    Case = requiredCase
                },
                    operation.Member)))).ToArray();
        using JsonDocument settings = JsonDocument.Parse("""
            {"origin":"https://fixture.infisical.invalid","setup":"offline-setup","runtime":"offline-runtime",
             "denied":"offline-denied","administrative":"offline-admin","observer":"offline-observer","families":{}}
            """);
        using NativeEnvironment environment = NativeEnvironment.Create(settings.RootElement);
        var registry = new NativeCaseRegistry();

        InfisicalNativeCases.Register(registry, environment, expected);

        registry.ValidateAgainst(expected);
        await Assert.That(expected.Length).IsGreaterThan(0);
        string[] missing = expected.Where(d => registry.Find(d.Key) is null)
            .GroupBy(d => d.Key.Operation).Select(rows => $"{rows.Key} ({rows.Count()})").ToArray();
        if (missing.Length != 0)
            throw new InvalidOperationException($"Unregistered Infisical cases: {string.Join(", ", missing)}");
    }

    [Test]
    public async Task InstalledNativeCasesRequireOwnedGateInputs()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var report = await NativeConsumerLauncher.RunFromEnvironmentAsync(root, provider: "Infisical", CancellationToken.None);
        await Assert.That(report.Discovered).IsGreaterThan(0);
        await Assert.That(report.ExitCode).IsEqualTo(0).Because("Native gate failed; protected diagnostics withheld.");
        await Assert.That(report.Failed).IsEqualTo(0);
    }
}
