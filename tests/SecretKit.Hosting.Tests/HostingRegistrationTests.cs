using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class HostingRegistrationTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ResolvedBorrowedAliasesSurviveContainerDisposal(bool asynchronous)
    {
        using var wire = new RegistrationWire();
        await using InfisicalRuntimeSession runtime = Runtime(wire);
        var services = new ServiceCollection();
        services.AddInfisicalRuntime(runtime);
        int count = services.Count;
        services.AddInfisicalRuntime(runtime);
        await Assert.That(services.Count).IsEqualTo(count);
        ServiceProvider provider = services.BuildServiceProvider();
        await Assert.That(provider.GetRequiredService<InfisicalRuntimeSession>()).IsSameReferenceAs(runtime);
        var secrets = provider.GetRequiredService<InfisicalSecretClient>();
        var inventory = provider.GetRequiredService<InfisicalInventoryClient>();
        await Assert.That(provider.GetRequiredService<InfisicalConnection>()).IsSameReferenceAs(runtime.Connection);
        await Assert.That(secrets.Connection).IsSameReferenceAs(runtime.Connection);
        await Assert.That(inventory.Connection).IsSameReferenceAs(runtime.Connection);
        await Assert.That(provider.GetRequiredService<InfisicalImportClient>().Connection).IsSameReferenceAs(runtime.Connection);
        await Assert.That(provider.GetRequiredService<InfisicalPolicyClient>().Connection).IsSameReferenceAs(runtime.Connection);
        await Assert.That(provider.GetRequiredService<ISecretReader>()).IsSameReferenceAs(secrets);
        await Assert.That(provider.GetRequiredService<ISecretInventory>()).IsSameReferenceAs(inventory);
        await Assert.That(provider.GetRequiredService<InfisicalPeriodicTokenSession>()).IsSameReferenceAs(runtime.TokenSession);
        await Assert.That(provider.GetRequiredService<IInfisicalTokenSource>()).IsSameReferenceAs(runtime.TokenSession);
        await Assert.That(provider.GetServices<IHostedService>().Any()).IsFalse();
        await Assert.That(wire.Requests).IsEqualTo(0);
        if (asynchronous)
            await provider.DisposeAsync();
        else
            provider.Dispose();
        var token = await runtime.TokenSession.GetTokenAsync(CancellationToken.None);
        await Assert.That(token.IsSuccess).IsTrue();
        using var owned = token.Value;
        await Assert.That(owned.Material.Reveal()).IsEqualTo("registration-token");
        var reference = new SecretReference(runtime.Connection.Authority,
            new InfisicalSecretAddress("selected-project", "test", "/", "key"));
        var read = await secrets.ReadAsync(reference);
        await Assert.That(read.IsSuccess).IsTrue();
        using SecretRead independent = read.Value;
        await Assert.That(independent.Material.Reveal()).IsEqualTo("registered-value");
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    public async Task DifferentOwnersAreRejectedByBothEntryPoints()
    {
        await using InfisicalRuntimeSession first = Runtime();
        await using InfisicalRuntimeSession second = Runtime();
        var services = new ServiceCollection();
        services.AddInfisicalRuntime(first);
        await Assert.That(() => services.AddInfisicalRuntime(second)).Throws<InvalidOperationException>();
        await Assert.That(() => services.AddInfisicalAuthenticationMaintenance(second, TimeSpan.FromSeconds(5)))
            .Throws<InvalidOperationException>();
        services.AddInfisicalAuthenticationMaintenance(first, TimeSpan.FromSeconds(5));
        int count = services.Count;
        services.AddInfisicalAuthenticationMaintenance(first, TimeSpan.FromSeconds(5));
        await Assert.That(services.Count).IsEqualTo(count);
        await Assert.That(() => services.AddInfisicalAuthenticationMaintenance(second, TimeSpan.FromSeconds(5)))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task BorrowedRegistrationRejectsForeignDomainViews()
    {
        await using InfisicalRuntimeSession first = Runtime();
        await using InfisicalRuntimeSession second = Runtime();
        var services = new ServiceCollection();
        services.AddSingleton(new InfisicalSecretClient(second.Connection));
        await Assert.That(() => services.AddInfisicalRuntime(first)).Throws<InvalidOperationException>();
        await Assert.That(services.Count).IsEqualTo(1);
    }

    [Test]
    public async Task MaintenanceIsExplicitAndEndsOnlyTheBorrowedSessionGeneration()
    {
        using var wire = new RegistrationWire();
        await using InfisicalRuntimeSession runtime = Runtime(wire);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddInfisicalAuthenticationMaintenance(runtime, TimeSpan.FromSeconds(5));
        await using ServiceProvider provider = services.BuildServiceProvider();
        InfisicalAuthenticationMaintenance helper = provider.GetRequiredService<InfisicalAuthenticationMaintenance>();
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.NotStarted);
        await Assert.That(provider.GetServices<IHostedService>().Contains(helper)).IsTrue();
        var checks = provider.GetRequiredService<HealthCheckService>();
        var registration = provider.GetRequiredService<Microsoft.Extensions.Options.IOptions<HealthCheckServiceOptions>>()
            .Value.Registrations.Single();
        await Assert.That(registration.Factory(provider)).IsSameReferenceAs(helper);
        await Assert.That((await checks.CheckHealthAsync()).Entries["secretkit-infisical"].Status).IsEqualTo(HealthStatus.Unhealthy);
        var token = await runtime.TokenSession.GetTokenAsync(CancellationToken.None);
        using InfisicalAccessToken independent = token.Value;
        await helper.StartAsync(CancellationToken.None);
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.Ready);
        await Assert.That((await checks.CheckHealthAsync()).Entries["secretkit-infisical"].Status).IsEqualTo(HealthStatus.Healthy);
        await Assert.That(wire.Requests).IsEqualTo(0);
        await helper.StopAsync(CancellationToken.None);
        await helper.StopAsync(CancellationToken.None);
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(independent.Material.Reveal()).IsEqualTo("registration-token");
        // Aggregate disposal is still the application's responsibility.
        await Assert.That(provider.GetRequiredService<InfisicalRuntimeSession>()).IsSameReferenceAs(runtime);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task UnrelatedUnkeyedReadersAndInventoriesCanCoexist(bool borrowed)
    {
        using var wire = new HostingOptionsTests.Wire(System.Net.HttpStatusCode.OK);
        await using var runtime = Runtime();
        var services = new ServiceCollection();
        var foreign = new ForeignProvider();
        services.AddSingleton<ISecretReader>(foreign);
        services.AddSingleton<ISecretInventory>(foreign);
        if (borrowed) services.AddInfisicalRuntime(runtime).AddInfisicalRuntime(runtime);
        else services.AddSecretKitInfisical(options => HostingOptionsTests.Configure(options, wire));
        await using var provider = services.BuildServiceProvider();
        await Assert.That(provider.GetServices<ISecretReader>().SequenceEqual([foreign, provider.GetRequiredService<InfisicalSecretClient>()])).IsTrue();
        await Assert.That(provider.GetServices<ISecretInventory>().SequenceEqual([foreign, provider.GetRequiredService<InfisicalInventoryClient>()])).IsTrue();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    private sealed class ForeignProvider : ISecretReader, ISecretInventory
    {
        public SecretAuthority Authority => throw new NotSupportedException();
        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public ValueTask<SecretOutcome<SecretInventory>> InspectAsync(SecretInventoryScope scope, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private static InfisicalRuntimeSession Runtime(HttpMessageHandler? transport = null)
    {
        using SecretMaterial token = SecretMaterial.FromText("registration-token");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var evidence = new InfisicalTokenLifetimeEvidence
        {
            OriginalIssuedAt = now.AddSeconds(-1),
            ExpiresAt = now.AddHours(1),
            Lifetime = InfisicalTokenLifetime.Finite,
            ReportedMaximumTtl = TimeSpan.FromHours(2)
        };
        var options = new InfisicalRuntimeOptions
        {
            Origin = new Uri("https://vault.invalid"),
            ProjectId = "selected-project",
            Lifetime = InfisicalTokenLifetime.Finite,
            RenewBefore = TimeSpan.FromSeconds(10),
            RequestTimeout = TimeSpan.FromSeconds(5),
            Network = new InfisicalNetworkOptions
            {
                Transport = transport is null ? InfisicalTransportOptions.SafeDefault :
                    InfisicalTransportOptions.HostControlled(transport)
            }
        };
        var result = InfisicalRuntimeSession.CreateFromToken(options, token, evidence);
        if (!result.IsSuccess)
            throw new InvalidOperationException("Controlled runtime was not admitted.");
        return result.Value;
    }

    private sealed class RegistrationWire : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal bool Disposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests++;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"secret":{"id":"resource","_id":"resource","workspace":"selected-project","environment":"test","secretPath":"/","type":"shared","version":1,"secretKey":"key","secretValueHidden":false,"secretValue":"registered-value","secretComment":"","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}}""")
            });
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
