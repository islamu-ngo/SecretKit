using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class HostingRegistrationTests
{
    [Test]
    [NotInParallel]
    [Arguments(false, 120)]
    [Arguments(true, 120)]
    [Arguments(false, 240)]
    public async Task KeyedReadsUseOnlyTheirSelectedIdentityAndProject(bool allowFirst, int maximum)
    {
        var spans = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "SecretKit.Infisical",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => spans.Enqueue(activity.DisplayName + string.Join(";", activity.TagObjects))
        };
        ActivitySource.AddActivityListener(listener);
        using var first = new ProjectWire("first", allowFirst, maximum);
        using var second = new ProjectWire("second", allowed: true, 120);
        var services = new ServiceCollection();
        services.AddLogging();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool admitting = false;
        first.Register(services, async token =>
        {
            entered.SetResult();
            if (!admitting) throw new InvalidOperationException("Unexpected credential acquisition.");
            await resume.Task.WaitAsync(token);
            return SecretMaterial.FromText("first-bootstrap");
        });
        second.Register(services, _ => ValueTask.FromResult(SecretMaterial.FromText("second-bootstrap")));
        await using var provider = services.BuildServiceProvider();
        var clientA = provider.GetRequiredKeyedService<InfisicalSecretClient>("first");
        var clientB = provider.GetRequiredKeyedService<InfisicalSecretClient>("second");
        var scopeA = provider.GetRequiredKeyedService<InfisicalSecretScope>("first");
        var scopeB = provider.GetRequiredKeyedService<InfisicalSecretScope>("second");
        var foreign = new SecretReference(clientB.Authority,
            new InfisicalSecretAddress(projectId: "second-project", environment: "test", folder: "/", key: "shared-key"));
        var refused = await clientA.ReadAsync(foreign);
        await Assert.That(refused.Error?.Code).IsEqualTo(SecretErrorCode.AuthorityMismatch);
        await Assert.That(entered.Task.IsCompleted).IsFalse();

        admitting = true;
        Task<SecretOutcome<SecretRead>> pending = scopeA.ReadAsync("shared-key").AsTask();
        try
        {
            await Assert.That(await Task.WhenAny(task1: entered.Task, task2: pending)).IsSameReferenceAs(entered.Task);
            first.Clock.Advance(TimeSpan.FromSeconds(1));
            using var readB = await scopeB.GetSecretAsync("shared-key");
            bool expected = readB.Material.UseUtf8(static value => value.SequenceEqual("second-canary"u8));
            await Assert.That(expected).IsTrue();
            await Assert.That(readB.Observation.Reference.BelongsTo(clientB.Authority)).IsTrue();
        }
        finally { resume.TrySetResult(); }

        var outcome = await pending;
        using var readA = outcome.TryGetValue(out var delivered) ? delivered : null;
        if (allowFirst)
        {
            bool expected = readA?.Material.UseUtf8(static value => value.SequenceEqual("first-canary"u8)) == true;
            await Assert.That(expected).IsTrue();
            await Assert.That(readA!.Observation.Reference.BelongsTo(clientA.Authority)).IsTrue();
        }
        else
        {
            await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Denied);
            await Assert.That(readA).IsNull();
        }
        await Assert.That(first.Selected && second.Selected).IsTrue();

        var runtimeA = provider.GetRequiredKeyedService<InfisicalRuntimeSession>("first");
        var checks = provider.GetRequiredService<HealthCheckService>();
        first.Clock.Advance(TimeSpan.FromSeconds(60));
        var due = await checks.CheckHealthAsync();
        await Assert.That(due.Entries["secretkit-infisical-1"].Status).IsEqualTo(HealthStatus.Degraded);
        await Assert.That(due.Entries["secretkit-infisical-2"].Status).IsEqualTo(HealthStatus.Healthy);
        await Assert.That((await runtimeA.EnsureAuthenticatedAsync()).IsSuccess).IsTrue();
        first.Clock.Advance(TimeSpan.FromSeconds(60));
        var health = await checks.CheckHealthAsync();
        await Assert.That(health.Entries["secretkit-infisical-1"].Status).IsEqualTo(HealthStatus.Unhealthy);
        await Assert.That(health.Entries["secretkit-infisical-2"].Status).IsEqualTo(HealthStatus.Healthy);
        await Assert.That((await runtimeA.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        await Assert.That(runtimeA.IsAuthenticated).IsFalse();
        await Assert.That((await scopeA.ReadAsync("shared-key")).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        using var stillUsable = await scopeB.GetSecretAsync("shared-key");
        bool unaffected = stillUsable.Material.UseUtf8(static value => value.SequenceEqual("second-canary"u8));
        await Assert.That(unaffected).IsTrue();
        await Assert.That(first.Reads).IsEqualTo(1);
        await Assert.That(second.Reads).IsEqualTo(2);
        await Assert.That(spans.IsEmpty).IsFalse();
        string[] markers = ["first-", "second-", "shared-key", "vault.invalid"];
        await Assert.That(spans.Any(span => markers.Any(marker => span.Contains(marker, StringComparison.Ordinal)))).IsFalse();
    }

    private sealed class ProjectWire(string id, bool allowed, int maximum) : HttpMessageHandler
    {
        internal TokenMaintenanceTests.ManualTime Clock { get; } = new(DateTimeOffset.UnixEpoch);
        internal bool Selected { get; private set; }
        internal int Reads { get; private set; }

        internal void Register(IServiceCollection services, Func<CancellationToken, ValueTask<SecretMaterial>> bootstrap)
        {
            services.AddKeyedSecretKitInfisical(id, options =>
            {
                options.ClientSecret = bootstrap;
                options.Runtime = new()
                {
                    Origin = new Uri("https://vault.invalid"),
                    ClientId = id + "-client",
                    TimeProvider = Clock,
                    Lifetime = InfisicalTokenLifetime.Finite,
                    Network = new() { Transport = InfisicalTransportOptions.HostControlled(this) }
                };
            }).WithDefaultScope(projectId: id + "-project", environment: "test").WithHealthChecks();
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/api/v1/auth/universal-auth/login")
            {
                using var body = System.Text.Json.JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
                if (body.RootElement.GetProperty("clientId").GetString() != id + "-client" ||
                    body.RootElement.GetProperty("clientSecret").GetString() != id + "-bootstrap")
                    return new(System.Net.HttpStatusCode.BadRequest);
                return new(System.Net.HttpStatusCode.OK)
                {
                    Content = new StringContent($$"""{"accessToken":"{{id}}-token","expiresIn":120,"accessTokenMaxTTL":{{maximum}},"tokenType":"Bearer"}""")
                };
            }
            Reads++;
            var uri = request.RequestUri!;
            var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
            Selected = request.Method == HttpMethod.Get && uri.AbsolutePath == "/api/v4/secrets/shared-key" &&
                request.Headers.Authorization?.Parameter == id + "-token" &&
                query["projectId"] == id + "-project" && query["environment"] == "test" && query["secretPath"] == "/";
            if (!Selected) return new(System.Net.HttpStatusCode.BadRequest);
            if (!allowed) return new(System.Net.HttpStatusCode.Forbidden);
            return new(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent($$$"""{"secret":{"id":"resource","_id":"resource","workspace":"{{{id}}}-project","environment":"test","secretPath":"/","type":"shared","version":1,"secretKey":"shared-key","secretValueHidden":false,"secretValue":"{{{id}}}-canary","secretComment":"","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}}""")
            };
        }
    }

    [Test]
    [Arguments(InfisicalTokenLifetime.Unknown, null, null, false)]
    [Arguments(InfisicalTokenLifetime.Finite, null, null, true)]
    [Arguments(InfisicalTokenLifetime.Finite, 61, null, false)]
    [Arguments(InfisicalTokenLifetime.Finite, null, 1, false)]
    [Arguments(InfisicalTokenLifetime.Periodic, null, null, false)]
    [Arguments(InfisicalTokenLifetime.Periodic, 60, null, false)]
    [Arguments(InfisicalTokenLifetime.Periodic, 61, 0, false)]
    [Arguments(InfisicalTokenLifetime.Periodic, 61, 1, true)]
    [Arguments(InfisicalTokenLifetime.Periodic, 61, null, true)]
    public async Task StartupChecksLifetimeEvidenceBeforeAcquiringCredentials(InfisicalTokenLifetime lifetime,
        int? periodSeconds, int? ceilingOffset, bool admitted)
    {
        var clock = new TokenMaintenanceTests.ManualTime(DateTimeOffset.UnixEpoch);
        using var wire = new HostingOptionsTests.Wire(System.Net.HttpStatusCode.OK);
        var builder = Host.CreateApplicationBuilder();
        int acquisitions = 0;
        builder.Services.AddSecretKitInfisical(options =>
        {
            options.Runtime = new()
            {
                Origin = new Uri("https://lifetime.invalid"),
                ClientId = "selected-client",
                Network = new() { Transport = InfisicalTransportOptions.HostControlled(wire) },
                TimeProvider = clock,
                Lifetime = lifetime,
                RenewBefore = TimeSpan.FromMinutes(1),
                Period = periodSeconds is { } period ? TimeSpan.FromSeconds(period) : null,
                AbsoluteLifetimeLimit = ceilingOffset is { } limit ? clock.GetUtcNow().AddSeconds(limit) : null
            };
            options.ClientSecret = _ =>
            {
                acquisitions++;
                throw new InvalidOperationException();
            };
        });

        using var host = builder.Build();
        if (admitted) await host.StartAsync();
        else await Assert.That(async () => await host.StartAsync()).Throws<OptionsValidationException>();
        await Assert.That(acquisitions).IsEqualTo(0);
        await Assert.That(wire.Requests).IsEqualTo(0);
        await host.StopAsync();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ResolvedBorrowedAliasesSurviveContainerDisposal(bool asynchronous)
    {
        using var wire = new RegistrationWire();
        await using InfisicalRuntimeSession runtime = Runtime(wire);
        var session = runtime.TokenSession;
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
        await Assert.That(provider.GetService<InfisicalPeriodicTokenSession>()).IsNull();
        await Assert.That(provider.GetService<IInfisicalTokenSource>()).IsNull();
        await Assert.That(provider.GetServices<IHostedService>().Any()).IsFalse();
        await Assert.That(wire.Requests).IsEqualTo(0);
        if (asynchronous)
            await provider.DisposeAsync();
        else
            provider.Dispose();
        await Assert.That(runtime.TokenSession).IsSameReferenceAs(session);
        var token = await session.GetTokenAsync(CancellationToken.None);
        await Assert.That(token.IsSuccess).IsTrue();
        using var owned = token.Value;
        await Assert.That(owned.Material.Reveal()).IsEqualTo("registration-token");
        var reference = new SecretReference(runtime.Connection.Authority,
            new InfisicalSecretAddress(projectId: "selected-project", environment: "test", folder: "/", key: "key"));
        var read = await secrets.ReadAsync(reference);
        await Assert.That(read.IsSuccess).IsTrue();
        using SecretRead independent = read.Value;
        await Assert.That(independent.Material.Reveal()).IsEqualTo("registered-value");
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DeferredBorrowedRuntimeRegistersWithoutTokenAliasesOrAcquisition(bool maintenance)
    {
        using var wire = new HostingOptionsTests.Wire(System.Net.HttpStatusCode.OK);
        var options = new InfisicalHostingOptions();
        HostingOptionsTests.Configure(options, wire);
        int acquisitions = 0;
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(options.Runtime!, cancellationToken =>
        {
            acquisitions++;
            return options.ClientSecret!(cancellationToken);
        });
        var services = new ServiceCollection();
        if (maintenance) services.AddInfisicalAuthenticationMaintenance(runtime, TimeSpan.FromSeconds(5));
        else services.AddInfisicalRuntime(runtime);

        await using var provider = services.BuildServiceProvider();
        await Assert.That(provider.GetRequiredService<InfisicalRuntimeSession>()).IsSameReferenceAs(runtime);
        await Assert.That(provider.GetRequiredService<InfisicalConnection>()).IsSameReferenceAs(runtime.Connection);
        await Assert.That(provider.GetRequiredService<InfisicalSecretClient>().Connection).IsSameReferenceAs(runtime.Connection);
        await Assert.That(provider.GetService<InfisicalPeriodicTokenSession>()).IsNull();
        await Assert.That(provider.GetService<IInfisicalTokenSource>()).IsNull();
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That(acquisitions).IsEqualTo(0);
        await Assert.That(wire.Requests).IsEqualTo(0);

        if (maintenance)
        {
            await Assert.That((await runtime.EnsureAuthenticatedAsync()).IsSuccess).IsTrue();
            var helper = provider.GetRequiredService<InfisicalAuthenticationMaintenance>();
            await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.NotStarted);
            await Assert.That(acquisitions).IsEqualTo(1);
            await Assert.That(wire.Requests).IsEqualTo(1);
        }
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
        await Assert.That(() => services.AddInfisicalAuthenticationMaintenance(first, TimeSpan.FromSeconds(6)))
            .Throws<InvalidOperationException>();
        await Assert.That(services.Count).IsEqualTo(count);
        await Assert.That(() => services.AddInfisicalAuthenticationMaintenance(second, TimeSpan.FromSeconds(5)))
            .Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ExternalKeyedContractRejectsRegistrationBeforeConfiguration(bool inventory)
    {
        const string protectedOption = "protected-option-canary";
        var key = new ProtectedKey();
        var services = new ServiceCollection();
        var foreign = new ForeignProvider();
        int factoryCalls = 0;
        ForeignProvider Resolve(IServiceProvider _, object? __)
        {
            factoryCalls++;
            return foreign;
        }
        if (inventory) services.AddKeyedSingleton<ISecretInventory>(key, Resolve);
        else services.AddKeyedSingleton<ISecretReader>(key, Resolve);
        var original = services.Single();
        bool configured = false;

        InvalidOperationException? conflict = null;
        try
        {
            services.AddKeyedSecretKitInfisical(key, options =>
            {
                configured = true;
                options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText(protectedOption));
            });
        }
        catch (InvalidOperationException failure) { conflict = failure; }

        await Assert.That(conflict).IsNotNull();
        await Assert.That(conflict!.ToString().Contains(protectedOption, StringComparison.Ordinal)).IsFalse();
        await Assert.That(conflict.ToString().Contains(ProtectedKey.Marker, StringComparison.Ordinal)).IsFalse();
        await Assert.That(key.FormatCalls).IsEqualTo(0);
        await Assert.That(configured).IsFalse();
        await Assert.That(factoryCalls).IsEqualTo(0);
        await Assert.That(services.Single()).IsSameReferenceAs(original);
    }

    private sealed class ProtectedKey
    {
        internal const string Marker = "protected-key-canary";
        internal int FormatCalls { get; private set; }
        public override string ToString()
        {
            FormatCalls++;
            return Marker;
        }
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
