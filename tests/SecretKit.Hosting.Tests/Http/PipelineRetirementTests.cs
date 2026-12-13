using System.Net;
using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Extensions.Hosting;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class PipelineRetirementTests
{
    [Test]
    public async Task RepeatedDisposalRetiresTransferredPrimaryOnce()
    {
        var primary = new Primary(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        var owner = new SecretKitHttpPipeline("owned", () => primary);
        using (var client = owner.CreateClient())
        using (var response = await client.GetAsync("https://selected.invalid/"))
            await Assert.That(response.IsSuccessStatusCode).IsTrue();
        owner.Dispose();
        owner.Dispose();
        await Assert.That(primary.Disposals).IsEqualTo(1);
        await Assert.That(() => owner.BorrowHandler()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments("fatal")]
    [Arguments("aggregate")]
    [Arguments("ordinary")]
    public async Task ReadRetainsFatalTransportFailureInsteadOfRetrying(string shape)
    {
        var fatal = new OutOfMemoryException("Fixture failure.");
        var inner = shape switch
        {
            "fatal" => new EndOfStreamException("Fixture stream.", fatal),
            "aggregate" => new EndOfStreamException("Fixture stream.", new AggregateException(new IOException(), fatal)),
            _ => new EndOfStreamException("Fixture stream.")
        };
        var original = new HttpRequestException(HttpRequestError.ConnectionError, "Fixture transport.", inner);
        int attempts = 0;
        using var owner = new SecretKitHttpPipeline("selected", () => new Primary(_ =>
            ++attempts == 1 ? Task.FromException<HttpResponseMessage>(original) :
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))), retryReads: true);
        using var client = owner.CreateClient();
        HttpRequestException? observed = null;
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://selected.invalid/");
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
        try
        {
            using var response = await client.SendAsync(request);
            await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        }
        catch (HttpRequestException error) { observed = error; }
        await Assert.That(attempts).IsEqualTo(shape == "ordinary" ? 2 : 1);
        if (shape == "ordinary") await Assert.That(observed).IsNull();
        else await Assert.That(observed).IsSameReferenceAs(original);
    }

    [Test]
    [Arguments("read", true)]
    [Arguments("login", true)]
    [Arguments("renew", true)]
    [Arguments("read", false)]
    public async Task HostDisposalDeadlineDoesNotRetireHeldPrimaryAndReleaseFinishesCleanup(string operation, bool owned)
    {
        var clock = new TokenMaintenanceTests.ManualTime(DateTimeOffset.UnixEpoch);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int sends = 0;
        var primary = new Primary(async _ =>
        {
            if (++sends == 1 && operation != "login")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"accessToken":"selected","expiresIn":3600,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}""")
                };
            entered.SetResult();
            await release.Task;
            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });
        var services = new ServiceCollection();
        SecretKitHttpPipeline? pipeline = null;
        services.AddSingleton(_ =>
        {
            pipeline = new SecretKitHttpPipeline("held", () => primary);
            return InfisicalRuntimeSession.CreateDeferred(new()
            {
                Origin = new Uri("https://selected.invalid"),
                ProjectId = "project",
                ClientId = "client",
                OriginalIssuedAt = clock.GetUtcNow(),
                Lifetime = InfisicalTokenLifetime.Finite,
                TimeProvider = clock,
                Network = new()
                {
                    Transport = InfisicalTransportOptions.HostControlled(pipeline.BorrowHandler()),
                    ShutdownTimeout = TimeSpan.FromSeconds(2)
                }
            }, _ => ValueTask.FromResult(SecretMaterial.FromText("fixture")), transportOwner: owned ? pipeline : null);
        });
        services.AddSingleton(provider => provider.GetRequiredService<InfisicalRuntimeSession>().Connection);
        var host = services.BuildServiceProvider();
        var runtime = host.GetRequiredService<InfisicalRuntimeSession>();
        if (operation != "login") await runtime.EnsureAuthenticatedAsync();
        // The owned connection alias may be the first disposable reached by DI.
        var connection = owned ? host.GetRequiredService<InfisicalConnection>() : runtime.Connection;
        Task work = operation switch
        {
            "read" => new InfisicalSecretClient(connection).ReadAsync(new(connection.Authority,
                new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"))).AsTask(),
            "login" => runtime.EnsureAuthenticatedAsync().AsTask(),
            _ => runtime.TokenSession.RenewAsync().AsTask()
        };
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var closing = host.DisposeAsync().AsTask();
            await clock.WatchTimer(clock.GetUtcNow().AddSeconds(2)).WaitAsync(TimeSpan.FromSeconds(5));
            clock.Advance(TimeSpan.FromSeconds(2));
            await Assert.That(async () => await closing.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            await Assert.That(closing.IsFaulted).IsTrue();
            var stop = runtime.StopAsync();
            await Assert.That(stop.IsFaulted).IsTrue();
            await Assert.That(runtime.StopAsync()).IsSameReferenceAs(stop);
            await Assert.That(primary.Disposals).IsEqualTo(0);
        }
        finally
        {
            release.TrySetResult();
            try { await work.WaitAsync(TimeSpan.FromSeconds(5)); } catch (OperationCanceledException) { }
        }
        if (!owned)
        {
            await Assert.That(primary.Disposals).IsEqualTo(0);
            pipeline!.Dispose();
        }
        await primary.Retired.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That(primary.Disposals).IsEqualTo(1);
    }

    [Test]
    public async Task RejectedConstructionLeavesTransportOwnershipWithCaller()
    {
        var primary = new Primary(_ => throw new InvalidOperationException());
        var pipeline = new SecretKitHttpPipeline("selected", () => primary);
        try
        {
            await Assert.That(() => InfisicalRuntimeSession.CreateDeferred(new()
            {
                Origin = new Uri("https://selected.invalid"),
                ProjectId = "project",
                ClientId = string.Empty,
                Network = new() { Transport = InfisicalTransportOptions.HostControlled(pipeline.BorrowHandler()) }
            }, _ => throw new InvalidOperationException(), pipeline)).Throws<ArgumentException>();
            await Assert.That(primary.Disposals).IsEqualTo(0);
        }
        finally { pipeline.Dispose(); }
        await Assert.That(primary.Disposals).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OpeningFatalCleanupKeepsFirstFatalAndRetiresOwnerOnce(bool fatalOpening)
    {
        var opening = new OutOfMemoryException("Fixture opening.");
        var cleanup = new OutOfMemoryException("Fixture cleanup.");
        var primary = new Primary(_ => throw new InvalidOperationException(), cleanup);
        var pipeline = new SecretKitHttpPipeline("failure", () => primary);
        var runtime = InfisicalRuntimeSession.CreateDeferred(new()
        {
            Origin = new Uri("https://selected.invalid"),
            ProjectId = "project",
            ClientId = "client",
            OriginalIssuedAt = DateTimeOffset.UtcNow.AddSeconds(-1),
            Lifetime = InfisicalTokenLifetime.Finite,
            Network = new() { Transport = InfisicalTransportOptions.HostControlled(pipeline.BorrowHandler()) }
        }, _ => throw opening, pipeline);
        if (fatalOpening)
        {
            Exception? actual = null;
            try { await runtime.EnsureAuthenticatedAsync(); }
            catch (OutOfMemoryException error) { actual = error; }
            await Assert.That(actual).IsSameReferenceAs(opening);
        }
        var stop = runtime.StopAsync();
        Exception? observed = null;
        try { await stop; }
        catch (OutOfMemoryException error) { observed = error; }
        await Assert.That(observed).IsSameReferenceAs(fatalOpening ? opening : cleanup);
        await Assert.That(runtime.DisposeAsync().AsTask()).IsSameReferenceAs(stop);
        await Assert.That(primary.Disposals).IsEqualTo(1);
    }

    private sealed class Primary(Func<CancellationToken, Task<HttpResponseMessage>> send, Exception? disposalFailure = null) : HttpMessageHandler
    {
        internal int Disposals;
        internal TaskCompletionSource Retired { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Interlocked.Increment(ref Disposals);
                Retired.TrySetResult();
                if (disposalFailure is not null) throw disposalFailure;
            }
            base.Dispose(disposing);
        }
    }
}
