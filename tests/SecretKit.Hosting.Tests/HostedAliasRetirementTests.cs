using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class HostedAliasRetirementTests
{
    [Test]
    public async Task TimedOutConnectionAliasRetiresTheOwnedRuntimeWithoutTakingItsTransport()
    {
        var time = new TokenMaintenanceTests.ManualTime(DateTimeOffset.UnixEpoch);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new HeldRead(entered, release.Task);
        var services = new ServiceCollection();
        services.AddSecretKitInfisical(options =>
        {
            options.Runtime = new()
            {
                Origin = new Uri("https://selected.invalid"),
                ClientId = "client",
                ProjectId = "project",
                Lifetime = InfisicalTokenLifetime.Finite,
                OriginalIssuedAt = time.GetUtcNow(),
                TimeProvider = time,
                Network = new() { Transport = InfisicalTransportOptions.HostControlled(wire), ShutdownTimeout = TimeSpan.FromSeconds(2) }
            };
            options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText("fixture"));
        });
        var provider = services.BuildServiceProvider();
        var runtime = provider.GetRequiredService<InfisicalRuntimeSession>();
        var secrets = provider.GetRequiredService<InfisicalSecretClient>();
        var work = secrets.ReadAsync(new(runtime.Connection.Authority,
            new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"))).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var session = runtime.TokenSession;
        bool authenticated;
        InfisicalTokenSessionState sessionState;
        try
        {
            var closing = provider.DisposeAsync().AsTask();
            await time.WatchTimer(time.GetUtcNow().AddSeconds(2)).WaitAsync(TimeSpan.FromSeconds(5));
            time.Advance(TimeSpan.FromSeconds(2));
            await Assert.That(async () => await closing.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            await Assert.That(closing.IsFaulted).IsTrue();
            authenticated = runtime.IsAuthenticated;
            sessionState = session.State;
        }
        finally
        {
            release.TrySetResult();
            try { await work; } catch (OperationCanceledException) { }
        }
        // Assert the public deadline states before explicitly joining aggregate retirement.
        await Assert.That(authenticated).IsFalse();
        await Assert.That(sessionState).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(runtime.StopAsync().IsFaulted).IsTrue();
        await Assert.That(async () => await runtime.DisposeAsync()).Throws<TimeoutException>();
        await Assert.That(wire.Disposed).IsFalse();
    }

    private sealed class HeldRead(TaskCompletionSource entered, Task release) : HttpMessageHandler
    {
        internal bool Disposed { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
                return new(HttpStatusCode.OK) { Content = new StringContent("""{"accessToken":"fixture","expiresIn":3600,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}""") };
            entered.TrySetResult();
            await release;
            return new(HttpStatusCode.ServiceUnavailable);
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
    }
}
