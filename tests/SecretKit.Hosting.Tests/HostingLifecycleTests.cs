using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class HostingLifecycleTests
{
    [Test]
    public async Task FaultDuringHealthClassificationCannotEscapeIntoDiagnostics()
    {
        var clock = new FailingClock();
        using var wire = new HostingOptionsTests.Wire(HttpStatusCode.OK);
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddSecretKitInfisical(options => HostingOptionsTests.Configure(options, wire, clock: clock))
            .WithStartupAdmission().WithHealthChecks();
        using var host = builder.Build();
        await host.StartAsync();
        var checks = host.Services.GetRequiredService<HealthCheckService>();
        clock.ReadsLeft = 1;
        var report = await checks.CheckHealthAsync();
        clock.ReadsLeft = int.MaxValue;
        var entry = report.Entries.Single().Value;
        await Assert.That(entry.Status).IsEqualTo(HealthStatus.Unhealthy);
        await Assert.That(entry.Exception).IsNull();
        await Assert.That(entry.Description).IsNull();
        await Assert.That(wire.Requests).IsEqualTo(1);
        await host.StopAsync();
    }

    private sealed class FailingClock : TimeProvider
    {
        internal int ReadsLeft { get; set; } = int.MaxValue;
        public override DateTimeOffset GetUtcNow() => ReadsLeft-- > 0
            ? DateTimeOffset.UnixEpoch : throw new InvalidOperationException("clock-canary");
    }

    [Test]
    public async Task OptionAndHealthNamesAreStableWithoutFormattingKeys()
    {
        using var wire = new HostingOptionsTests.Wire(HttpStatusCode.OK);
        var builder = Host.CreateApplicationBuilder();
        object key = new OpaqueKey();
        void Configure(InfisicalHostingOptions options) => HostingOptionsTests.Configure(options, wire);
        builder.Services.AddSecretKitInfisical(Configure).WithHealthChecks();
        builder.Services.AddKeyedSecretKitInfisical(key, Configure).WithHealthChecks();
        builder.Services.AddKeyedSecretKitInfisical(new string('x', 1000), Configure).WithHealthChecks();
        await Assert.That(() => builder.Services.AddKeyedSecretKitInfisical(key, Configure)).Throws<InvalidOperationException>();
        using var host = builder.Build();
        var report = await host.Services.GetRequiredService<HealthCheckService>().CheckHealthAsync();
        string[] expected = ["secretkit-infisical", "secretkit-infisical-1", "secretkit-infisical-2"];
        await Assert.That(report.Entries.Keys.Order().SequenceEqual(expected)).IsTrue();
        var monitor = host.Services.GetRequiredService<IOptionsMonitor<InfisicalHostingOptions>>();
        foreach (string name in expected)
        {
            await Assert.That(monitor.Get(name).Runtime).IsNotNull();
            await Assert.That(report.Entries[name].Status).IsEqualTo(HealthStatus.Unhealthy);
        }
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    private sealed class OpaqueKey
    {
        public override string ToString() => throw new InvalidOperationException("Diagnostic names must not format keys.");
    }

    [Test]
    public async Task StartupCredentialsOutliveDependentStopAndRetireAtStopped()
    {
        using var wire = new HostingOptionsTests.Wire(HttpStatusCode.OK);
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddSingleton<IHostedService>(p => new Drain(p.GetRequiredService<InfisicalRuntimeSession>()));
        builder.Services.AddSecretKitInfisical(options => HostingOptionsTests.Configure(options, wire)).WithStartupAdmission();
        using var host = builder.Build();
        await host.StartAsync();
        var runtime = host.Services.GetRequiredService<InfisicalRuntimeSession>();
        await host.StopAsync();
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That(wire.Requests).IsEqualTo(1);
        await Assert.That(wire.Disposed).IsFalse();
    }

    private sealed class Drain(InfisicalRuntimeSession runtime) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public async Task StopAsync(CancellationToken cancellationToken)
        {
            using var copy = (await runtime.TokenSession.GetTokenAsync(cancellationToken)).GetValueOrThrow();
            await Assert.That(copy.Material.Reveal()).IsEqualTo("test-token");
        }
    }

    [Test]
    [Arguments(true, false)]
    [Arguments(true, true)]
    [Arguments(false, true)]
    [Arguments(false, false)]
    public async Task FailedAdmissionRetainsPrimaryFailureUnlessOnlyCleanupIsFatal(bool fatalAdmission, bool fatalCleanup)
    {
        var admission = new OutOfMemoryException("fixture admission");
        Exception cleanup = fatalCleanup ? new OutOfMemoryException("fixture cleanup") : new InvalidOperationException();
        var clock = new ShutdownFailureClock(cleanup);
        using var wire = new HostingOptionsTests.Wire(HttpStatusCode.Forbidden);
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddSecretKitInfisical(options =>
        {
            HostingOptionsTests.Configure(options, wire, clock: clock);
            if (fatalAdmission) options.ClientSecret = _ => throw admission;
        }).WithStartupAdmission();
        var host = builder.Build();
        var runtime = host.Services.GetRequiredService<InfisicalRuntimeSession>();
        clock.ShutdownTimeout = host.Services.GetRequiredService<IOptionsMonitor<InfisicalHostingOptions>>()
            .Get("secretkit-infisical").Runtime!.Network.ShutdownTimeout;
        Exception? observed = null;
        Exception? retired = null;
        try { await host.StartAsync(); }
        catch (Exception error) { observed = error; }
        finally
        {
            try { await ((IAsyncDisposable)host).DisposeAsync(); }
            catch (Exception error) { retired = error; }
        }
        if (fatalAdmission || fatalCleanup)
            await Assert.That(observed).IsSameReferenceAs(fatalAdmission ? admission : cleanup);
        else
            await Assert.That(observed).IsTypeOf<SecretUnavailableException>();
        await Assert.That(runtime.StopAsync().IsFaulted).IsTrue();
        await Assert.That(runtime.StopAsync().Exception!.InnerException).IsSameReferenceAs(retired);
        if (fatalCleanup) await Assert.That(retired).IsSameReferenceAs(cleanup);
        else await Assert.That(retired).IsTypeOf<InvalidOperationException>();
        await Assert.That(wire.Requests).IsEqualTo(fatalAdmission ? 0 : 1);
    }

    private sealed class ShutdownFailureClock(Exception error) : TimeProvider
    {
        internal TimeSpan ShutdownTimeout { get; set; }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            dueTime == ShutdownTimeout ? throw error : base.CreateTimer(callback, state, dueTime, period);
    }

    [Test]
    public async Task AbruptAdmissionDisposalJoinsTheStoppedPhaseRetirement()
    {
        using var wire = new HostingOptionsTests.Wire(HttpStatusCode.OK);
        var builder = Host.CreateApplicationBuilder();
        builder.Services.AddSecretKitInfisical(options => HostingOptionsTests.Configure(options, wire)).WithStartupAdmission();
        using var host = builder.Build();
        await host.StartAsync();
        var admission = host.Services.GetServices<IHostedService>().OfType<IHostedLifecycleService>().Single();
        var runtime = host.Services.GetRequiredService<InfisicalRuntimeSession>();
        await ((IAsyncDisposable)admission).DisposeAsync();
        await admission.StoppedAsync(default);
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That(wire.Disposed).IsFalse();
    }
}
