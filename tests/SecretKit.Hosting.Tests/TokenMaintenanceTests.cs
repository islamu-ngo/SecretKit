using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Extensions.Hosting;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class TokenMaintenanceTests
{
    private static readonly DateTimeOffset Epoch = new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);

    [Test]
    public async Task StopTimerFailureSettlesAllWaitersAndClosesSessionAdmission()
    {
        var time = new ManualTime(Epoch);
        using var wire = new Wire((_, _) => throw new InvalidOperationException("No dispatch expected."));
        await using var session = Session(time, wire);
        var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        time.TimerFailure = new InvalidOperationException("protected-clock-canary");

        Task first = helper.StopAsync(CancellationToken.None);
        Task second = helper.StopAsync(CancellationToken.None);

        await Assert.That(second).IsSameReferenceAs(first);
        InvalidOperationException? failure = await Assert.That(async () =>
            await first.WaitAsync(TimeSpan.FromSeconds(5))).Throws<InvalidOperationException>();
        await Assert.That(failure!.ToString().Contains("protected-clock-canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(async () => await session.GetTokenAsync(CancellationToken.None)).Throws<ObjectDisposedException>();
        await Assert.That(async () => await helper.DisposeAsync()).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BlockedNotificationUsesOriginalDeadlineAndIndependentStopWaiters(bool hosted)
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var callbackEntered = Signal();
        var callbackRelease = Signal();
        var operationRelease = Signal();
        using var wire = new Wire(async (_, token) =>
        {
            using var registration = token.Register(() =>
            {
                callbackEntered.TrySetResult();
                callbackRelease.Task.GetAwaiter().GetResult();
            });
            entered.TrySetResult();
            await operationRelease.Task;
            return Json("must-not-publish");
        });
        var session = Session(time, wire);
        var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        using var independent = new CancellationTokenSource();
        Task<SecretOutcome<InfisicalTokenRenewal>> renewal = session.RenewAsync().AsTask();
        Task? stop = null;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Task armed = time.WatchTimer(Epoch.AddSeconds(5));
            stop = Task.Run(() => hosted ? helper.StopAsync(CancellationToken.None) : session.StopAsync());
            await callbackEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await armed.WaitAsync(TimeSpan.FromSeconds(5));
            Task concurrentStop = session.StopAsync();
            Task concurrentDispose = session.DisposeAsync().AsTask();
            await Assert.That(concurrentDispose).IsSameReferenceAs(concurrentStop);
            Task cancelledWait = hosted ? helper.StopAsync(independent.Token) : session.StopAsync().WaitAsync(independent.Token);
            independent.Cancel();
            await Assert.That(async () => await cancelledWait.WaitAsync(TimeSpan.FromSeconds(5)))
                .Throws<OperationCanceledException>();
            await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
            await Assert.That(async () => (await session.RenewAsync()).IsSuccess).Throws<ObjectDisposedException>();
            time.Advance(TimeSpan.FromSeconds(5));
            await Assert.That(async () => await stop.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            await Assert.That(stop.IsFaulted).IsTrue();
            await Assert.That(async () => await concurrentStop.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            await Assert.That(async () => await concurrentDispose.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            callbackRelease.TrySetResult();
            operationRelease.TrySetResult();
            await Assert.That(async () => await renewal.WaitAsync(TimeSpan.FromSeconds(5))).Throws<OperationCanceledException>();
            await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
            await Assert.That(async () => await session.GetTokenAsync(CancellationToken.None)).Throws<ObjectDisposedException>();
            await Assert.That(async () => await session.StopAsync()).Throws<TimeoutException>();
            await Assert.That(async () => await session.DisposeAsync()).Throws<TimeoutException>();
            if (hosted)
            {
                await Assert.That(async () => await helper.StopAsync(CancellationToken.None)).Throws<TimeoutException>();
                await Assert.That(async () => await helper.DisposeAsync()).Throws<TimeoutException>();
            }
            await Assert.That(wire.Disposed).IsFalse();
        }
        finally
        {
            callbackRelease.TrySetResult();
            operationRelease.TrySetResult();
            try { await renewal.WaitAsync(TimeSpan.FromSeconds(5)); } catch (OperationCanceledException) { }
            if (stop is not null)
                try { await stop.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            try { await session.DisposeAsync(); } catch (Exception) { }
        }
    }

    [Test]
    public async Task SynchronousRenewalPrefixDoesNotHoldSessionOrHelperGate()
    {
        var time = new ManualTime(Epoch.AddSeconds(50));
        var entered = Signal();
        var release = Signal();
        using var wire = new Wire((_, _) =>
        {
            entered.TrySetResult();
            release.Task.GetAwaiter().GetResult();
            return Task.FromResult(Json("late-prefix"));
        });
        var session = Session(time, wire);
        var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        Task start = Task.Run(() => helper.StartAsync(CancellationToken.None));
        Task? stop = null;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Task armed = time.WatchTimer(time.GetUtcNow().AddSeconds(5));
            stop = Task.Run(() => helper.StopAsync(CancellationToken.None));
            await armed.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.That(await Task.Run(() => helper.State).WaitAsync(TimeSpan.FromSeconds(5)))
                .IsEqualTo(AuthenticationMaintenanceState.Stopped);
            time.Advance(TimeSpan.FromSeconds(5));
            await Assert.That(async () => await stop.WaitAsync(TimeSpan.FromSeconds(5))).Throws<TimeoutException>();
            await Assert.That(stop.IsFaulted).IsTrue();
        }
        finally
        {
            release.TrySetResult();
            await start.WaitAsync(TimeSpan.FromSeconds(5));
            if (stop is not null)
                try { await stop.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            try { await session.DisposeAsync(); } catch (TimeoutException) { }
        }
    }

    [Test]
    public async Task ThrowingReentrantNotificationIsSanitizedAndCannotPublishLateToken()
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var callbackEntered = Signal();
        var release = Signal();
        Task? reentrant = null;
        InfisicalPeriodicTokenSession? session = null;
        using var wire = new Wire(async (_, token) =>
        {
            using var registration = token.Register(() =>
            {
                reentrant = session!.StopAsync();
                callbackEntered.TrySetResult();
                throw new InvalidOperationException("callback-canary");
            });
            entered.TrySetResult();
            await release.Task;
            return Json("late-faulted");
        });
        session = Session(time, wire);
        Task<SecretOutcome<InfisicalTokenRenewal>> renewal = session.RenewAsync().AsTask();
        Task? stop = null;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            stop = Task.Run(session.StopAsync);
            await callbackEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            release.TrySetResult();
            await Assert.That(async () => await renewal.WaitAsync(TimeSpan.FromSeconds(5))).Throws<OperationCanceledException>();
            try { await stop.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (InvalidOperationException exception)
            {
                await Assert.That(exception.InnerException).IsNull();
                await Assert.That(exception.ToString().Contains("callback-canary", StringComparison.Ordinal)).IsFalse();
            }
            await Assert.That(stop.IsFaulted).IsTrue();
            await Assert.That(reentrant!).IsSameReferenceAs(session.StopAsync());
            await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
            await Assert.That(wire.Disposed).IsFalse();
        }
        finally
        {
            release.TrySetResult();
            try { await renewal.WaitAsync(TimeSpan.FromSeconds(5)); } catch (OperationCanceledException) { }
            if (stop is not null)
                try { await stop.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            try { await session.DisposeAsync(); } catch (Exception) { }
        }
    }

    [Test]
    public async Task CancelledStartLeavesHelperUnstartedAndHealthFollowsSessionState()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(Json("renewed"))));
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.That(async () => await helper.StartAsync(cancelled.Token)).Throws<OperationCanceledException>();
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.NotStarted);
        await Assert.That((await helper.CheckHealthAsync(new())).Status)
            .IsEqualTo(Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Unhealthy);
        Task scheduled = time.WatchTimer(Epoch.AddSeconds(50));
        await helper.StartAsync(CancellationToken.None);
        await scheduled.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That((await helper.CheckHealthAsync(new())).Status)
            .IsEqualTo(Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy);
        await helper.StopAsync(CancellationToken.None);
        await Assert.That((await helper.CheckHealthAsync(new())).Status)
            .IsEqualTo(Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Unhealthy);
    }

    [Test]
    public async Task ValidTokenHandedOffInsideRenewalWindowRemainsUsableAndCanRenew()
    {
        var time = new ManualTime(Epoch.AddSeconds(55));
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(Json("renewed"))));

        var initial = await session.GetTokenAsync(CancellationToken.None);
        using var token = initial.IsSuccess ? initial.Value : null;
        await Assert.That(initial.IsSuccess).IsTrue();
        await Assert.That(token!.ExpiresAt).IsEqualTo(Epoch.AddSeconds(60));
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RenewalDue);
        await Assert.That(session.LastRenewal).IsNull();

        await Assert.That((await session.RenewAsync()).IsSuccess).IsTrue();
        using var renewed = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(renewed.Material.Reveal()).IsEqualTo("renewed");
    }

    [Test]
    public async Task ConcurrentRenewalUsesNativeBodyAndIndependentWaiterCancellation()
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        string? supplied = null;
        await using var session = Session(time, new Wire(async (request, token) =>
        {
            await Assert.That(request.Method).IsEqualTo(HttpMethod.Post);
            await Assert.That(request.RequestUri!.AbsolutePath).IsEqualTo("/api/v1/auth/token/renew");
            await Assert.That(request.Options.TryGetValue(SecretKitHttpPipeline.OperationSemanticsKey, out var semantics) &&
                semantics == SecretOperationSemantics.MayMutate).IsTrue();
            await Assert.That(request.Headers.Authorization).IsNull();
            using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
            supplied = body.RootElement.GetProperty("accessToken").GetString();
            if (!entered.TrySetResult()) throw new InvalidOperationException("A duplicate request was dispatched.");
            return await response.Task.WaitAsync(token);
        }));
        using var waiter = new CancellationTokenSource();
        Task<SecretOutcome<InfisicalTokenRenewal>> first = session.RenewAsync(waiter.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var receipt = session.LastRenewal!;
        Task<SecretOutcome<InfisicalTokenRenewal>> second = session.RenewAsync().AsTask();
        Task<SecretOutcome<InfisicalTokenRenewal>> third = session.RenewAsync().AsTask();

        waiter.Cancel();
        await Assert.That(async () => await first).Throws<OperationCanceledException>();
        response.SetResult(Json("replacement"));
        var shared = await second;
        await Assert.That(shared.IsSuccess).IsTrue();
        await Assert.That(shared).IsSameReferenceAs(await third);
        await Assert.That(shared.Value).IsSameReferenceAs(receipt);

        await Assert.That(supplied).IsEqualTo("bootstrap-copy");
        await Assert.That(receipt.Evidence).IsEqualTo(InfisicalRenewalEvidence.Applied);
        using var copy1 = (await session.GetTokenAsync(CancellationToken.None)).Value;
        using var copy2 = (await session.GetTokenAsync(CancellationToken.None)).Value;
        copy1.Dispose();
        await Assert.That(copy2.Material.Reveal()).IsEqualTo("replacement");
    }

    [Test]
    public async Task IdlePeriodicSessionRenewsOnlyAfterExplicitStartBeyondReportedMaxTtl()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(Json("periodic"))),
            InfisicalTokenLifetime.Periodic);
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.NotStarted);
        using var initial = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(session.LastRenewal).IsNull();
        Task scheduled = time.WatchTimer(Epoch.AddSeconds(50));

        await helper.StartAsync(CancellationToken.None);
        await scheduled.WaitAsync(TimeSpan.FromSeconds(5));
        for (int due = 50; due <= 150; due += 50)
        {
            Task next = time.WatchTimer(Epoch.AddSeconds(due + 50));
            time.Advance(TimeSpan.FromSeconds(50));
            await next.WaitAsync(TimeSpan.FromSeconds(5));
        }

        using var current = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(current.ExpiresAt).IsEqualTo(Epoch.AddSeconds(210));
        await Assert.That(current.Material.Reveal()).IsEqualTo("periodic");
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.Ready);
    }

    [Test]
    public async Task FiniteLifetimeNeverResetsAtRenewal()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(Json("renewed", expiry: 90))));
        time.Advance(TimeSpan.FromSeconds(50));

        await Assert.That((await session.RenewAsync()).IsSuccess).IsTrue();

        using var copy = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(copy.ExpiresAt).IsEqualTo(Epoch.AddSeconds(120));
        time.Advance(TimeSpan.FromSeconds(70));
        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
    }

    [Test]
    [Arguments(HttpStatusCode.TooManyRequests)]
    [Arguments(HttpStatusCode.InternalServerError)]
    public async Task UnprovenRetrySafetyRequiresRecovery(HttpStatusCode status)
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(new HttpResponseMessage(status))));

        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(status == HttpStatusCode.TooManyRequests
            ? SecretErrorCategory.Throttled : SecretErrorCategory.Unknown);
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);

        var receipt = session.LastRenewal;
        await Assert.That(receipt!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsSameReferenceAs(receipt);
        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
    }

    [Test]
    public async Task LostResponseRetainsUncertaintyAndDoesNotRepeat()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => throw new HttpRequestException("protected-canary")));

        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);

        var receipt = session.LastRenewal!;
        await Assert.That(receipt.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsSameReferenceAs(receipt);
        await Assert.That(session.ToString().Contains("protected-canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments("{\"accessToken\":\"secret\",\"tokenType\":\"Basic\",\"expiresIn\":60,\"accessTokenMaxTTL\":120}")]
    [Arguments("{\"accessToken\":\"secret\",\"tokenType\":\"Bearer\",\"expiresIn\":60}")]
    [Arguments("{\"accessToken\":\"secret\",\"tokenType\":\"Bearer\",\"expiresIn\":60,\"accessTokenMaxTTL\":121}")]
    [Arguments("{\"accessToken\":\"secret\",\"tokenType\":\"Bearer\",\"expiresIn\":0,\"accessTokenMaxTTL\":120}")]
    [Arguments("{\"accessToken\":\"first\",\"accessToken\":\"second\",\"tokenType\":\"Bearer\",\"expiresIn\":60,\"accessTokenMaxTTL\":120}")]
    [Arguments("[]")]
    [Arguments("{\"accessToken\":\"secret\",\"tokenType\":\"Bearer\",\"expiresIn\":60,\"accessTokenMaxTTL\":120,\"notDeclared\":1,\"notDeclared\":2}")]
    public async Task UnestablishedResponseCannotPublishMaterial(string json)
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        })));

        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);

        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task BoundedAdditiveMetadataDoesNotPreventValidatedRenewal()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "{\"accessToken\":\"replacement\",\"tokenType\":\"Bearer\",\"expiresIn\":60,\"accessTokenMaxTTL\":120,\"notDeclared\":\"private-extra\"}",
                    Encoding.UTF8, "application/json")
            })));

        await Assert.That((await session.RenewAsync()).IsSuccess).IsTrue();
        using InfisicalAccessToken token = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(token.Material.Reveal()).IsEqualTo("replacement");
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.Applied);
        await Assert.That(session.ToString().Contains("private-extra", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task UnknownMetadataCannotInferLifetimeOrUseConsumedBootstrap()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => throw new InvalidOperationException("No authority")),
            InfisicalTokenLifetime.Unknown);
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));

        await helper.StartAsync(CancellationToken.None);

        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.RecoveryRequired);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsNull();
    }

    [Test]
    public async Task ExpiryDuringRenewalCannotReturnExpiredMaterial()
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var session = Session(time, new Wire(async (_, _) =>
        {
            entered.TrySetResult();
            return await response.Task;
        }));
        Task<SecretOutcome<InfisicalTokenRenewal>> renewal = session.RenewAsync().AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        time.Advance(TimeSpan.FromSeconds(60));
        var outcome = await session.GetTokenAsync(CancellationToken.None);

        try
        {
            if (outcome.IsSuccess) outcome.Value.Dispose();
            await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        }
        finally
        {
            response.TrySetResult(Json("renewed"));
            await renewal;
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ExplicitStopCancelsInFlightRenewal(bool externalStop)
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var cancelled = Signal();
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var session = Session(time, new Wire(async (_, token) =>
        {
            entered.TrySetResult();
            try { return await response.Task.WaitAsync(token); }
            catch (OperationCanceledException)
            {
                cancelled.TrySetResult();
                throw;
            }
        }));
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        await helper.StartAsync(CancellationToken.None);
        time.Advance(TimeSpan.FromSeconds(50));
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        if (externalStop) await session.StopAsync();
        await helper.StopAsync(CancellationToken.None);

        await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.Stopped);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task RealLoopbackTransportUsesNativeRenewalWithoutRedirect()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<string> server = ExchangeAsync(listener, deadline.Token);
        var time = new ManualTime(Epoch);
        using var original = SecretMaterial.FromText("local-existing");
        await using var session = new InfisicalPeriodicTokenSession(
            new Uri($"http://127.0.0.1:{endpoint.Port}"), original, Evidence(),
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5),
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true }, time);

        await Assert.That((await session.RenewAsync(deadline.Token)).IsSuccess).IsTrue();

        using var captured = JsonDocument.Parse(await server);
        await Assert.That(captured.RootElement.GetProperty("accessToken").GetString()).IsEqualTo("local-existing");
        using var token = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(token.Material.Reveal()).IsEqualTo("wire-replacement");
        await Assert.That(original.Reveal()).IsEqualTo("local-existing");
    }

    private static async Task<string> ExchangeAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        using var connection = await listener.AcceptTcpClientAsync(cancellationToken);
        using NetworkStream stream = connection.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        string? first = await reader.ReadLineAsync(cancellationToken);
        await Assert.That(first).IsEqualTo("POST /api/v1/auth/token/renew HTTP/1.1");
        int length = 0;
        while (await reader.ReadLineAsync(cancellationToken) is { Length: > 0 } line)
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                length = int.Parse(line.AsSpan("Content-Length:".Length), System.Globalization.CultureInfo.InvariantCulture);
        }
        char[] body = new char[length];
        int received = 0;
        while (received < length)
        {
            int read = await reader.ReadAsync(body.AsMemory(received), cancellationToken);
            if (read == 0) throw new IOException("Fixture request incomplete.");
            received += read;
        }
        string response = "{\"accessToken\":\"wire-replacement\",\"tokenType\":\"Bearer\",\"expiresIn\":60,\"accessTokenMaxTTL\":120}";
        byte[] bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n{response}");
        await stream.WriteAsync(bytes, cancellationToken);
        return new string(body);
    }

    [Test]
    public async Task RestartWithoutTokenAfterConsumedBootstrapRequiresRecovery()
    {
        var time = new ManualTime(Epoch);
        await using var session = new InfisicalPeriodicTokenSession(new Uri("https://fixture.invalid"), null,
            Evidence(), renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), timeProvider: time);
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));

        await helper.StartAsync(CancellationToken.None);

        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.RecoveryRequired);
        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsNull();
    }

    [Test]
    public async Task RequestDeadlineCancelsTransportAndRequiresRecovery()
    {
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var pending = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var session = Session(time, new Wire(async (_, token) =>
        {
            entered.TrySetResult();
            return await pending.Task.WaitAsync(token);
        }));
        Task<SecretOutcome<InfisicalTokenRenewal>> renewal = session.RenewAsync().AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        time.Advance(TimeSpan.FromSeconds(60));

        await Assert.That((await renewal.WaitAsync(TimeSpan.FromSeconds(5))).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task HostTransportAndCallerCopiesSurviveSessionDisposal()
    {
        var time = new ManualTime(Epoch);
        var wire = new Wire((_, _) => Task.FromResult(Json("replacement")));
        var session = Session(time, wire);
        using var copy = (await session.GetTokenAsync(CancellationToken.None)).Value;

        await session.DisposeAsync();
        await session.DisposeAsync();

        await Assert.That(wire.Disposed).IsFalse();
        await Assert.That(copy.Material.Reveal()).IsEqualTo("bootstrap-copy");
        await Assert.That(async () => await session.GetTokenAsync(CancellationToken.None))
            .Throws<ObjectDisposedException>();
        wire.Dispose();
    }

    [Test]
    [Arguments("http://untrusted.invalid", true)]
    [Arguments("http://127.0.0.1", false)]
    [Arguments("https://fixture.invalid/path", false)]
    public async Task UntrustedOriginsAreRejectedBeforeCredentials(string address, bool development)
    {
        using var original = SecretMaterial.FromText("protected");

        await Assert.That(() => new InfisicalPeriodicTokenSession(new Uri(address), original, Evidence(),
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5),
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = development }))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task OversizeRenewalResponseCannotPublishMaterial()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) =>
            Task.FromResult(Json(new string('x', 1024 * 1024)))));

        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);

        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
    }

    [Test]
    public async Task PreviouslyRenewedPeriodicTokenCanStartWithOriginalIssueTime()
    {
        var time = new ManualTime(Epoch.AddSeconds(150));
        using var original = SecretMaterial.FromText("existing-periodic");
        await using var session = new InfisicalPeriodicTokenSession(new Uri("https://fixture.invalid"), original,
            new InfisicalTokenLifetimeEvidence
            {
                OriginalIssuedAt = Epoch,
                ExpiresAt = Epoch.AddSeconds(180),
                Lifetime = InfisicalTokenLifetime.Periodic,
                ReportedMaximumTtl = TimeSpan.FromSeconds(120),
                Period = TimeSpan.FromSeconds(60)
            }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), new InfisicalNetworkOptions(), time,
            new Wire((_, _) => Task.FromResult(Json("replacement"))), ownsTransport: false);

        await Assert.That((await session.RenewAsync()).IsSuccess).IsTrue();

        using var token = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(token.ExpiresAt).IsEqualTo(Epoch.AddSeconds(210));
    }

    [Test]
    public async Task PreCancelledDemandDoesNotDispatchOrConsumeAuthority()
    {
        var time = new ManualTime(Epoch);
        await using var session = Session(time, new Wire((_, _) => throw new InvalidOperationException("Unexpected dispatch.")));
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.That(async () => (await session.RenewAsync(cancellation.Token)).IsSuccess).Throws<OperationCanceledException>();

        await Assert.That(session.LastRenewal).IsNull();
        using var copy = (await session.GetTokenAsync(CancellationToken.None)).Value;
        await Assert.That(copy.Material.Reveal()).IsEqualTo("bootstrap-copy");
    }

    [Test]
    [Arguments(InfisicalTokenLifetime.Unknown, SecretErrorCode.RecoveryRequired)]
    [Arguments(InfisicalTokenLifetime.Finite, SecretErrorCode.RecoveryRequired)]
    [Arguments(InfisicalTokenLifetime.Periodic, null)]
    public async Task ZeroMaximumTtlRequiresIndependentPeriodicEvidence(InfisicalTokenLifetime lifetime,
        SecretErrorCode? expected)
    {
        var time = new ManualTime(Epoch);
        using var original = SecretMaterial.FromText("existing-periodic");
        await using var session = new InfisicalPeriodicTokenSession(new Uri("https://fixture.invalid"), original,
            new InfisicalTokenLifetimeEvidence
            {
                OriginalIssuedAt = Epoch,
                ExpiresAt = Epoch.AddSeconds(60),
                Lifetime = lifetime,
                ReportedMaximumTtl = TimeSpan.Zero,
                Period = lifetime == InfisicalTokenLifetime.Periodic ? TimeSpan.FromSeconds(60) : null
            }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), new InfisicalNetworkOptions(), time,
            new Wire((_, _) => Task.FromResult(Json("replacement", maximum: 0))), ownsTransport: false);

        await Assert.That((await session.RenewAsync()).Error?.Code).IsEqualTo(expected);

        var outcome = await session.GetTokenAsync(CancellationToken.None);
        await Assert.That(outcome.Error?.Code).IsEqualTo(expected);
        if (expected is null)
        {
            using var copy = outcome.Value;
            await Assert.That(copy.Material.Reveal()).IsEqualTo("replacement");
        }
        else
            await Assert.That(session.LastRenewal).IsNull();
    }

    private static InfisicalTokenLifetimeEvidence Evidence() => new()
    {
        OriginalIssuedAt = Epoch,
        ExpiresAt = Epoch.AddSeconds(60),
        Lifetime = InfisicalTokenLifetime.Finite,
        ReportedMaximumTtl = TimeSpan.FromSeconds(120)
    };

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ScheduledRenewalPublishesOnlyAcknowledgedMaterialAndNeverReplays(bool loseResponse)
    {
        const string canary = "hosted-renewal-protected-71c2";
        var captured = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var activities = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                foreach (var tag in activity.TagObjects) captured.Enqueue($"{tag.Key}:{tag.Value}");
                foreach (var item in activity.Events)
                    foreach (var tag in item.Tags) captured.Enqueue($"{tag.Key}:{tag.Value}");
            }
        };
        ActivitySource.AddActivityListener(activities);
        using var metrics = new MeterListener
        {
            InstrumentPublished = (instrument, listener) => listener.EnableMeasurementEvents(instrument)
        };
        metrics.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var tag in tags) captured.Enqueue($"{tag.Key}:{tag.Value}");
        });
        metrics.Start();
        var time = new ManualTime(Epoch);
        var entered = Signal();
        var release = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new Wire(async (_, token) =>
        {
            if (!entered.TrySetResult()) throw new InvalidOperationException("Unexpected renewal replay.");
            return await release.Task.WaitAsync(token);
        });
        await using var session = Session(time, wire);
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        Task timer = time.WatchTimer(Epoch.AddSeconds(50));
        await helper.StartAsync(CancellationToken.None);
        await timer.WaitAsync(TimeSpan.FromSeconds(5));

        time.Advance(TimeSpan.FromSeconds(50));
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task<SecretOutcome<InfisicalTokenRenewal>> join = session.RenewAsync().AsTask();
        if (loseResponse) release.SetException(new HttpRequestException(canary));
        else release.SetResult(Json(canary));
        var outcome = await join.WaitAsync(TimeSpan.FromSeconds(5));

        await Assert.That(outcome.IsSuccess).IsEqualTo(!loseResponse);
        if (loseResponse) await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        var receipt = session.LastRenewal!;
        await Assert.That(receipt.Evidence).IsEqualTo(loseResponse
            ? InfisicalRenewalEvidence.PossiblyDispatched : InfisicalRenewalEvidence.Applied);
        if (loseResponse)
        {
            await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
            await Assert.That(session.LastRenewal).IsSameReferenceAs(receipt);
        }
        else
        {
            using var token = (await session.GetTokenAsync(CancellationToken.None)).Value;
            await Assert.That(token.Material.Reveal()).IsEqualTo(canary);
            await Assert.That(token.ExpiresAt).IsEqualTo(Epoch.AddSeconds(110));
        }
        await helper.StopAsync(CancellationToken.None);
        await Assert.That(wire.Disposed).IsFalse();
        await Assert.That(captured.Any(item => item.Contains(canary, StringComparison.Ordinal))).IsFalse();
    }

    internal static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal static HttpResponseMessage Json(string token, double expiry = 60, double maximum = 120) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(new
            {
                accessToken = token,
                tokenType = "Bearer",
                expiresIn = expiry,
                accessTokenMaxTTL = maximum
            }), Encoding.UTF8, "application/json")
        };

    internal static InfisicalPeriodicTokenSession Session(ManualTime time, Wire transport,
        InfisicalTokenLifetime mode = InfisicalTokenLifetime.Finite)
    {
        using var material = SecretMaterial.FromText("bootstrap-copy");
        return new InfisicalPeriodicTokenSession(new Uri("https://fixture.invalid"), material,
            new InfisicalTokenLifetimeEvidence
            {
                OriginalIssuedAt = Epoch,
                ExpiresAt = Epoch.AddSeconds(60),
                Lifetime = mode,
                ReportedMaximumTtl = TimeSpan.FromSeconds(120),
                Period = mode == InfisicalTokenLifetime.Periodic ? TimeSpan.FromSeconds(60) : null
            }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromMinutes(1),
            new InfisicalNetworkOptions { ShutdownTimeout = TimeSpan.FromSeconds(5) },
            time, transport, ownsTransport: false);
    }

    internal sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        public bool Disposed { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            send(request, token);
        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    /// <summary>Exact one-shot and periodic BCL timers; callbacks run outside the clock lock.</summary>
    internal sealed class ManualTime(DateTimeOffset initial) : TimeProvider
    {
        public Exception? TimerFailure { get; set; }
        private readonly object _gate = new();
        private readonly List<Timer> _timers = [];
        private readonly Dictionary<DateTimeOffset, TaskCompletionSource> _watches = [];
        private DateTimeOffset _now = initial;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => GetUtcNow().Ticks;
        public override DateTimeOffset GetUtcNow() { lock (_gate) return _now; }

        public Task WatchTimer(DateTimeOffset due)
        {
            lock (_gate)
            {
                if (_timers.Any(timer => timer.Due == due)) return Task.CompletedTask;
                var watch = Signal();
                _watches.Add(due, watch);
                return watch.Task;
            }
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            lock (_gate)
            {
                if (TimerFailure is { } failure)
                {
                    TimerFailure = null;
                    throw failure;
                }
                var timer = new Timer(this, callback, state);
                _timers.Add(timer);
                timer.Change(dueTime, period);
                return timer;
            }
        }

        public void Advance(TimeSpan amount)
        {
            if (amount < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(amount));
            List<Timer> due;
            lock (_gate)
            {
                _now += amount;
                due = _timers.Where(timer => timer.Due <= _now).ToList();
                foreach (var timer in due)
                    timer.Due = timer.Period == Timeout.InfiniteTimeSpan ? DateTimeOffset.MaxValue : _now + timer.Period;
            }
            foreach (var timer in due) timer.Fire();
        }

        private sealed class Timer(ManualTime owner, TimerCallback callback, object? state) : ITimer
        {
            public DateTimeOffset Due { get; set; } = DateTimeOffset.MaxValue;
            public TimeSpan Period { get; private set; } = Timeout.InfiniteTimeSpan;
            private bool _disposed;
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._gate)
                {
                    if (_disposed) return false;
                    Due = dueTime == Timeout.InfiniteTimeSpan ? DateTimeOffset.MaxValue : owner._now + dueTime;
                    Period = period;
                    if (owner._watches.Remove(Due, out var watch)) watch.TrySetResult();
                    return true;
                }
            }
            public void Fire()
            {
                lock (owner._gate) if (_disposed) return;
                callback(state);
            }
            public void Dispose()
            {
                lock (owner._gate)
                {
                    _disposed = true;
                    Due = DateTimeOffset.MaxValue;
                    owner._timers.Remove(this);
                }
            }
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }
}
