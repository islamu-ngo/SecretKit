using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using SecretKit.AzureKeyVault;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.AzureKeyVault;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class AzureHostingTests
{
    private sealed record TenantKey(int Id)
    {
        public override string ToString() => throw new InvalidOperationException("Keys must not be formatted.");
    }

    [Test]
    public async Task DefaultOptionsJsonExposesOnlyNativeBudgets()
    {
        using var wire = new AzureHostingWire("private-origin-canary");
        var options = new AzureKeyVaultHostingOptions
        {
            TimeProvider = TimeProvider.System,
            MaximumResponseBytes = 4096,
            OperationTimeout = TimeSpan.FromSeconds(7)
        };
        wire.Configure(options);

        var json = JsonSerializer.SerializeToElement(options);
        await Assert.That(json.GetRawText().Contains(wire.Origin.Host, StringComparison.Ordinal)).IsFalse();
        await Assert.That(json.EnumerateObject().Count()).IsEqualTo(2);
        await Assert.That(json.GetProperty("MaximumResponseBytes").GetInt32()).IsEqualTo(4096);
        await Assert.That(json.GetProperty("OperationTimeout").Deserialize<TimeSpan>()).IsEqualTo(TimeSpan.FromSeconds(7));
        await Assert.That(options.ToString()).IsEqualTo("[AzureKeyVaultHostingOptions]");
    }

    [Test]
    public async Task HealthNamesAreStableAndHealthDoesNotTestAuthenticationPermissionsOrDelivery()
    {
        using var wire = new AzureHostingWire("health");
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddKeyedSecretKitAzureKeyVault(new TenantKey(9), wire.Configure).WithHealthChecks();
        builder.Services.AddSecretKitAzureKeyVault(wire.Configure).WithHealthChecks().WithHealthChecks();
        builder.Services.AddKeyedSecretKitAzureKeyVault(new TenantKey(1), wire.Configure).WithHealthChecks();

        using var host = builder.Build();
        await host.StartAsync();
        var report = await host.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync();
        await Assert.That(report.Entries.Keys.Order().SequenceEqual(
            ["secretkit-azure-keyvault", "secretkit-azure-keyvault-1", "secretkit-azure-keyvault-2"])).IsTrue();
        await Assert.That(report.Status).IsEqualTo(HealthStatus.Healthy);
        await host.StopAsync();
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(wire.Credential.Acquisitions).IsEqualTo(0);
    }

    [Test]
    public async Task DuplicateEqualAndWildcardKeysCannotReplaceARegistration()
    {
        using var wire = new AzureHostingWire("keys");
        var services = new ServiceCollection();
        services.AddSecretKitAzureKeyVault(wire.Configure);
        services.AddKeyedSecretKitAzureKeyVault(new TenantKey(2), wire.Configure);
        await Assert.That(() => services.AddSecretKitAzureKeyVault(wire.Configure)).Throws<InvalidOperationException>();
        await Assert.That(() => services.AddKeyedSecretKitAzureKeyVault(new TenantKey(2), wire.Configure))
            .Throws<InvalidOperationException>();
        await Assert.That(() => services.AddKeyedSecretKitAzureKeyVault(KeyedService.AnyKey, wire.Configure))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments("origin")]
    [Arguments("credential")]
    [Arguments("limit")]
    [Arguments("deadline")]
    public async Task InvalidNativeSelectionFailsResolutionAndLocalHealthWithoutDispatch(string invalid)
    {
        using var wire = new AzureHostingWire("invalid");
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSecretKitAzureKeyVault(options =>
        {
            wire.Configure(options);
            switch (invalid)
            {
                case "origin": options.VaultUri = new("https://outside.invalid"); break;
                case "credential": options.Credential = null; break;
                case "limit": options.MaximumResponseBytes = 1; break;
                case "deadline": options.OperationTimeout = TimeSpan.Zero; break;
            }
        }).WithHealthChecks();
        using var provider = services.BuildServiceProvider();
        var report = await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync();
        await Assert.That(report.Entries["secretkit-azure-keyvault"].Status).IsEqualTo(HealthStatus.Unhealthy);
        await Assert.That(() => provider.GetRequiredService<ISecretReader>()).Throws<OptionsValidationException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(wire.Credential.Acquisitions).IsEqualTo(0);
    }

    [Test]
    public async Task KeyedReadsRetainFrozenOriginCredentialTransportClockAndIndependentAuthority()
    {
        using var west = new AzureHostingWire("hosting-west");
        using var east = new AzureHostingWire("hosting-east");
        var clock = new TokenMaintenanceTests.ManualTime(new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero));
        var services = new ServiceCollection();
        AzureKeyVaultHostingOptions? captured = null;
        services.AddKeyedSecretKitAzureKeyVault("west", options =>
        {
            west.Configure(options);
            options.TimeProvider = clock;
            captured = options;
        });
        services.AddKeyedSecretKitAzureKeyVault("east", east.Configure);
        east.Configure(captured!);
        captured!.TimeProvider = TimeProvider.System;
        captured.MaximumResponseBytes = 0;
        captured.OperationTimeout = TimeSpan.Zero;

        await using (var provider = services.BuildServiceProvider())
        {
            var westClient = provider.GetRequiredKeyedService<AzureKeyVaultClient>("west");
            var eastClient = provider.GetRequiredKeyedService<AzureKeyVaultClient>("east");
            var westReference = new SecretReference(westClient.Authority, new AzureSecretAddress("item"));
            var eastReader = provider.GetRequiredKeyedService<ISecretReader>("east");
            await Assert.That((await eastReader.ReadAsync(westReference)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            var inventory = provider.GetRequiredKeyedService<ISecretInventory>("east");
            await Assert.That((await inventory.InspectAsync(new AzureInventoryScope(westClient.Authority))).Error?.Category)
                .IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(east.Requests + west.Requests).IsEqualTo(0);
            foreach (var (key, client, wire) in new[] { ("west", westClient, west), ("east", eastClient, east), ("west", westClient, west) })
            {
                var reader = provider.GetRequiredKeyedService<ISecretReader>(key);
                await Assert.That(reader).IsSameReferenceAs(client);
                await Assert.That(provider.GetRequiredKeyedService<ISecretInventory>(key)).IsSameReferenceAs(client);
                using var read = (await reader.ReadAsync(new(client.Authority, new AzureSecretAddress("item")))).GetValueOrThrow();
                await Assert.That(read.Material.Reveal()).IsEqualTo(wire.Origin.Host);
                if (key == "west") await Assert.That(read.Observation.ObservedAt).IsEqualTo(clock.GetUtcNow());
            }
        }
        await Assert.That(west.Disposed || east.Disposed || west.Credential.Disposed || east.Credential.Disposed).IsFalse();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task UnkeyedProvidersCoexistButSharedKeyIsAmbiguous(bool azureFirst)
    {
        using var azure = new AzureHostingWire("mixed");
        using var infisical = new HostingOptionsTests.Wire(System.Net.HttpStatusCode.OK);
        var services = new ServiceCollection();
        void AddAzure() => services.AddSecretKitAzureKeyVault(azure.Configure);
        void AddInfisical() => services.AddSecretKitInfisical(options => HostingOptionsTests.Configure(options, infisical));
        if (azureFirst)
        {
            AddAzure();
            AddInfisical();
            services.AddKeyedSecretKitAzureKeyVault("both", azure.Configure);
            await Assert.That(() => services.AddKeyedSecretKitInfisical("both", _ => { })).Throws<InvalidOperationException>();
        }
        else
        {
            AddInfisical();
            AddAzure();
            services.AddKeyedSecretKitInfisical("both", options => HostingOptionsTests.Configure(options, infisical));
            await Assert.That(() => services.AddKeyedSecretKitAzureKeyVault("both", azure.Configure)).Throws<InvalidOperationException>();
        }
        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<AzureKeyVaultClient>();
        ISecretReader[] readers = [client, provider.GetRequiredService<InfisicalSecretClient>()];
        ISecretInventory[] inventories = [client, provider.GetRequiredService<InfisicalInventoryClient>()];
        await Assert.That(provider.GetServices<ISecretReader>().SequenceEqual(azureFirst ? readers : readers.Reverse())).IsTrue();
        await Assert.That(provider.GetServices<ISecretInventory>().SequenceEqual(azureFirst ? inventories : inventories.Reverse())).IsTrue();
    }
}
