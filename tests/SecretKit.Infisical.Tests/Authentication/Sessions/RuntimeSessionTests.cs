using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class RuntimeSessionTests
{
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(5);

    [Test]
    [Arguments(false, 600)]
    [Arguments(true, 600)]
    [Arguments(false, 3600)]
    [Arguments(true, 3600)]
    public async Task LoginLifetimeStartsAtSendAndIncludesResponseTime(bool deferred, int maximum)
    {
        var clock = new Clock();
        using var wire = new Wire
        {
            MaximumTtl = maximum,
            RenewalMaximum = maximum.ToString(System.Globalization.CultureInfo.InvariantCulture),
            AfterLoginBody = () => clock.Advance(TimeSpan.FromSeconds(2))
        };
        var options = Options(wire, clock);
        clock.Advance(TimeSpan.FromSeconds(1));
        DateTimeOffset sent = clock.GetUtcNow();
        using var material = SecretMaterial.FromText("selected");
        await using var pending = deferred ? InfisicalRuntimeSession.CreateDeferred(options,
            _ => ValueTask.FromResult(material.Copy())) : null;
        var result = pending is null
            ? await InfisicalRuntimeSession.OpenUniversalAsync(options, material, new())
            : await pending.EnsureAuthenticatedAsync();
        await Assert.That(result.IsSuccess).IsTrue();
        await using var runtime = result.Value;
        await Assert.That(runtime.OpeningAttempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
        using var token = (await runtime.TokenSession.GetTokenAsync()).Value;
        await Assert.That(token.ExpiresAt).IsEqualTo(sent.AddSeconds(600));
        await Assert.That(token.Material.Reveal()).IsEqualTo("runtime-token");
        await Assert.That((await runtime.TokenSession.RenewAsync()).IsSuccess).IsTrue();
        using var renewed = (await runtime.TokenSession.GetTokenAsync()).Value;
        await Assert.That(renewed.ExpiresAt).IsEqualTo(sent.AddSeconds(Math.Min(val1: maximum, val2: 602)));
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoginReplyCannotRestartAfterExpiryOrTransportLoss(bool lost)
    {
        var clock = new Clock();
        using var wire = new Wire { LoseLogin = lost, AfterLoginBody = () => clock.JumpUtc(TimeSpan.FromMinutes(10)) };
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock),
            _ => ValueTask.FromResult(SecretMaterial.FromText("selected")));
        var first = await runtime.EnsureAuthenticatedAsync();
        var second = await runtime.EnsureAuthenticatedAsync();
        await Assert.That(first.Error?.Code).IsEqualTo(lost ? SecretErrorCode.DispatchTransportFailure : SecretErrorCode.RecoveryRequired);
        await Assert.That(second.Error?.Code).IsEqualTo(first.Error?.Code);
        await Assert.That(runtime.OpeningAttempt.LoginReceipt!.Evidence)
            .IsEqualTo(lost ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied);
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task JoinedAuthenticationRechecksUsabilityAfterPublication(bool expire)
    {
        var clock = new Clock();
        using var wire = new Wire { HoldLogin = true };
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock),
            _ => ValueTask.FromResult(SecretMaterial.FromText("selected")));
        using var cancellation = new CancellationTokenSource();
        // The outer deadline retires after admission. The next UTC observation belongs to a waiter.
        if (expire) clock.NextTimerDisposed = () => clock.NextUtcRead = () => clock.JumpUtc(TimeSpan.FromMinutes(10));
        var first = runtime.EnsureAuthenticatedAsync().AsTask();
        await wire.LoginEntered.Task.WaitAsync(Bound);
        var canceled = runtime.EnsureAuthenticatedAsync(cancellation.Token).AsTask();
        var second = runtime.EnsureAuthenticatedAsync().AsTask();
        cancellation.Cancel();
        try
        {
            await Assert.That(async () => await canceled.WaitAsync(Bound)).Throws<OperationCanceledException>();
        }
        finally { wire.LoginRelease.TrySetResult(); }
        foreach (var result in await Task.WhenAll(first, second).WaitAsync(Bound))
        {
            if (expire) await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
            else await Assert.That(result.Value).IsSameReferenceAs(runtime);
        }
        await Assert.That(runtime.OpeningAttempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
    }

    [Test]
    public async Task InjectedClockCanStopRuntimeWhileCheckingAuthentication()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var material = SecretMaterial.FromText("selected");
        await using var runtime = (await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), material, new())).Value;
        Task? retirement = null;
        clock.NextUtcRead = () => retirement = runtime.StopAsync();
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        await retirement!.WaitAsync(Bound);
        await Assert.That(runtime.IsAuthenticated).IsFalse();
    }

    [Test]
    public async Task ClockFaultCannotDiscloseHostDetailsOrAdmitAuthentication()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var material = SecretMaterial.FromText("selected");
        await using var runtime = (await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), material, new())).Value;
        clock.Fail = true;
        try
        {
            await Assert.That(runtime.IsAuthenticated).IsFalse();
            await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        }
        finally { clock.Fail = false; }
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
    }

    [Test]
    public async Task UnknownPeriodicCeilingFailsClosedBeforeAcquiringBootstrap()
    {
        var clock = new Clock();
        using var wire = new Wire();
        var options = Options(wire, clock, InfisicalTokenLifetime.Periodic, ceiling: clock.GetUtcNow().AddHours(1));
        bool acquired = false;
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(options, _ =>
        {
            acquired = true;
            return ValueTask.FromResult(SecretMaterial.FromText("selected"));
        });
        clock.Fail = true;
        try
        {
            await Assert.That(options.HasValidOpeningPolicy()).IsFalse();
            await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        }
        finally { clock.Fail = false; }
        await Assert.That(acquired).IsFalse();
        await Assert.That(runtime.OpeningAttempt.LoginReceipt).IsNull();
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PeriodicCeilingAtDispatchDoesNotConsumeBootstrap(bool deferred)
    {
        var clock = new Clock();
        using var wire = new Wire { MaximumTtl = 0 };
        var options = Options(wire, clock, InfisicalTokenLifetime.Periodic, ceiling: clock.GetUtcNow().AddSeconds(1));
        using var material = SecretMaterial.FromText("selected");
        await using var runtime = deferred ? InfisicalRuntimeSession.CreateDeferred(options,
            _ => ValueTask.FromResult(material.Copy())) : null;
        var attempt = runtime?.OpeningAttempt ?? new InfisicalRuntimeOpenAttempt();

        // The receipt marks the start of login, after bootstrap and opening-policy checks.
        void ExpireDuringLogin()
        {
            if (attempt.LoginReceipt is null) clock.NextUtcRead = ExpireDuringLogin;
            else clock.JumpUtc(TimeSpan.FromSeconds(1));
        }
        clock.NextUtcRead = ExpireDuringLogin;
        var result = runtime is null
            ? await InfisicalRuntimeSession.OpenUniversalAsync(options, material, attempt)
            : await runtime.EnsureAuthenticatedAsync();
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
        await Assert.That(material.Reveal()).IsEqualTo("selected");
    }

    [Test]
    public async Task DeferredBootstrapCannotOutlivePeriodicCeiling()
    {
        var clock = new Clock();
        using var wire = new Wire();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = Options(wire, clock, InfisicalTokenLifetime.Periodic, ceiling: clock.GetUtcNow().AddSeconds(1));
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(options, async _ =>
        {
            entered.SetResult();
            await release.Task;
            return SecretMaterial.FromText("selected");
        });
        var pending = runtime.EnsureAuthenticatedAsync().AsTask();
        try
        {
            await entered.Task.WaitAsync(Bound);
            clock.Advance(TimeSpan.FromSeconds(1));
        }
        finally { release.TrySetResult(); }
        await Assert.That((await pending.WaitAsync(Bound)).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        await Assert.That(runtime.OpeningAttempt.LoginReceipt).IsNull();
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    public async Task AuthenticationNeedsOnlyAnExplicitResourceScope()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var material = SecretMaterial.FromText("selected");
        var opened = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), material, new());
        await using var runtime = opened.GetValueOrThrow();
        using var read = await runtime.Connection.CreateScope(projectId: "project", environment: "test").GetSecretAsync("key");
        await Assert.That(read.Material.Reveal()).IsEqualTo("value");
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task UnusableChildClosesAuthenticationWithoutReplay(bool stop)
    {
        var clock = new Clock();
        using var wire = new Wire();
        await using var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock),
            _ => ValueTask.FromResult(SecretMaterial.FromText("selected")));
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).IsSuccess).IsTrue();
        var receipt = runtime.OpeningAttempt.LoginReceipt;
        using var loan = (await runtime.TokenSession.GetTokenAsync()).Value;
        clock.Advance(TimeSpan.FromMinutes(9));
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.RenewalDue);
        await Assert.That(runtime.IsAuthenticated).IsTrue();
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).IsSuccess).IsTrue();
        if (stop) await runtime.TokenSession.StopAsync();
        else clock.Advance(TimeSpan.FromMinutes(1));
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        clock.Advance(TimeSpan.FromMinutes(-2));
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        var read = await new InfisicalSecretClient(runtime.Connection).ReadAsync(Reference(runtime.Connection));
        await Assert.That(read.IsSuccess).IsFalse();
        await Assert.That(runtime.OpeningAttempt.LoginReceipt!).IsSameReferenceAs(receipt!);
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
        await Assert.That(loan.Material.Reveal()).IsEqualTo("runtime-token");
        await runtime.StopAsync();
        await Assert.That(async () => await runtime.EnsureAuthenticatedAsync()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task ExplicitOpenRetainsActualReceiptAndDoesNotStartMaintenance()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        var result = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, attempt);
        await Assert.That(result.IsSuccess).IsTrue();
        await using var runtime = result.Value;
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
        bootstrap.Dispose();
        using var token = (await runtime.TokenSession.GetTokenAsync(default)).Value;
        await Assert.That(token.Material.Reveal()).IsEqualTo("runtime-token");
        await Assert.That(runtime.TokenSession.LastRenewal).IsNull();
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
        var repeated = await InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock), bootstrap, attempt);
        await Assert.That(repeated.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await runtime.StopAsync();
        await Assert.That(token.Material.Reveal()).IsEqualTo("runtime-token");
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    [Arguments(InfisicalTokenLifetime.Finite, 3600)]
    [Arguments(InfisicalTokenLifetime.Periodic, 0)]
    public async Task ExistingTokenCopiesAdmittedMaterialWithoutDispatch(
        InfisicalTokenLifetime lifetime, int maximum)
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var supplied = SecretMaterial.FromText("supplied-token");
        var result = InfisicalRuntimeSession.CreateFromToken(
            Options(wire, clock, lifetime), supplied, Evidence(clock, lifetime, maximum));
        await Assert.That(result.IsSuccess).IsTrue();
        await using var runtime = result.Value;
        supplied.Dispose();
        using var copy = (await runtime.TokenSession.GetTokenAsync(default)).Value;
        await Assert.That(copy.Material.Reveal()).IsEqualTo("supplied-token");
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
        await runtime.StopAsync();
        await Assert.That(copy.Material.Reveal()).IsEqualTo("supplied-token");
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DisposingOpenedConnectionJoinsAggregateRetirement(bool login)
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var supplied = SecretMaterial.FromText("fixture");
        var options = Options(wire, clock);
        var opened = login
            ? await InfisicalRuntimeSession.OpenUniversalAsync(options, supplied, new InfisicalRuntimeOpenAttempt())
            : InfisicalRuntimeSession.CreateFromToken(options, supplied, Evidence(clock, InfisicalTokenLifetime.Finite, 3600));
        await using var runtime = opened.GetValueOrThrow();
        var session = runtime.TokenSession;
        Task retirement = runtime.Connection.DisposeAsync().AsTask();
        await retirement.WaitAsync(Bound);
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(runtime.StopAsync()).IsSameReferenceAs(retirement);
        await Assert.That(supplied.Reveal()).IsEqualTo("fixture");
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task MissingOrExpiredTokenTimingRequiresRecoveryWithoutDispatch(bool expired)
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var supplied = SecretMaterial.FromText("supplied-token");
        var evidence = expired ? Evidence(clock, InfisicalTokenLifetime.Finite, 3600,
            clock.GetUtcNow().AddSeconds(-1)) : null;
        var result = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock), supplied, evidence);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
        await Assert.That(supplied.Reveal()).IsEqualTo("supplied-token");
    }

    [Test]
    public async Task FutureSuppliedIssuanceCannotUseFreshLoginTiming()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var supplied = SecretMaterial.FromText("supplied-token");
        var evidence = Evidence(clock, InfisicalTokenLifetime.Finite, 3600);
        clock.JumpUtc(TimeSpan.FromMinutes(-2));
        var result = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock), supplied, evidence);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    public async Task CancellationBeforeDispatchConsumesAttemptWithoutAcquiringCredentials()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        var attempt = new InfisicalRuntimeOpenAttempt();
        await Assert.That(async () => await InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock), bootstrap, attempt, cancel.Token)).Throws<OperationCanceledException>();
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
        var repeated = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, attempt);
        await Assert.That(repeated.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task CancellationAfterDispatchRetainsActualUncertainLoginReceipt()
    {
        var clock = new Clock();
        using var wire = new Wire { HoldLogin = true };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        using var cancel = new CancellationTokenSource();
        var attempt = new InfisicalRuntimeOpenAttempt();
        var opening = InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock), bootstrap, attempt, cancel.Token).AsTask();
        await wire.LoginEntered.Task.WaitAsync(Bound);
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        cancel.Cancel();
        wire.LoginRelease.TrySetResult();
        await Assert.That(async () => await opening.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await Assert.That(attempt.LoginReceipt.Evidence == DispatchEvidence.PossiblyDispatched ||
            attempt.LoginReceipt.Evidence == DispatchEvidence.Applied).IsTrue();
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    public async Task ConcurrentOpenCannotReplaceAttemptReceiptOrDispatchTwice()
    {
        var clock = new Clock();
        using var wire = new Wire { HoldLogin = true };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        var opening = InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock), bootstrap, attempt).AsTask();
        await wire.LoginEntered.Task.WaitAsync(Bound);
        var receipt = attempt.LoginReceipt!;
        var repeated = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, attempt);
        await Assert.That(repeated.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(attempt.LoginReceipt!).IsSameReferenceAs(receipt);
        wire.LoginRelease.TrySetResult();
        await using var runtime = (await opening.WaitAsync(Bound)).Value;
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
    }

    [Test]
    public async Task LateLoginPublicationIsRejectedAfterCallerCancellation()
    {
        var clock = new Clock();
        using var cancel = new CancellationTokenSource();
        using var wire = new Wire { AfterLoginBody = cancel.Cancel };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        await Assert.That(async () => await InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock), bootstrap, attempt, cancel.Token)).Throws<OperationCanceledException>();
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
        await Assert.That(bootstrap.Reveal()).IsEqualTo("bootstrap-canary");
    }

    [Test]
    [Arguments(InfisicalTokenLifetime.Unknown, 0, false)]
    [Arguments(InfisicalTokenLifetime.Finite, 0, true)]
    [Arguments(InfisicalTokenLifetime.Periodic, 0, true)]
    public async Task IndependentPolicyIsNotInventedFromLoginMaximum(
        InfisicalTokenLifetime lifetime, int maximum, bool dispatched)
    {
        var clock = new Clock();
        using var wire = new Wire { MaximumTtl = maximum };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        // Periodic policy deliberately cannot cover the returned token's lifetime.
        var result = await InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock, lifetime, TimeSpan.FromMinutes(5)), bootstrap, attempt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(!wire.Paths.IsEmpty).IsEqualTo(dispatched);
        if (dispatched)
            await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task IndependentlySelectedPeriodicPolicyAdmitsZeroMaximum()
    {
        var clock = new Clock();
        using var wire = new Wire { MaximumTtl = 0 };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var result = await InfisicalRuntimeSession.OpenUniversalAsync(
            Options(wire, clock, InfisicalTokenLifetime.Periodic), bootstrap, new());
        await Assert.That(result.IsSuccess).IsTrue();
        await using var runtime = result.Value;
        clock.Advance(TimeSpan.FromMinutes(9));
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.RenewalDue);
        await Assert.That(runtime.TokenSession.LastRenewal).IsNull();
    }

    [Test]
    public async Task RejectedLoginPreservesEvidenceWithoutPublishingRuntime()
    {
        var clock = new Clock();
        using var wire = new Wire { LoginStatus = HttpStatusCode.Forbidden };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        var result = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, attempt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(bootstrap.Reveal()).IsEqualTo("bootstrap-canary");
    }

    [Test]
    public async Task InvalidLocalBudgetsFailBeforeBootstrapDispatch()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var options = new InfisicalRuntimeOptions
        {
            Origin = new("https://selected.test"),
            ClientId = "client",
            Lifetime = InfisicalTokenLifetime.Finite,
            RenewBefore = TimeSpan.Zero,
            TimeProvider = clock,
            Network = new() { Transport = InfisicalTransportOptions.HostControlled(wire) }
        };
        await Assert.That(async () => await InfisicalRuntimeSession.OpenUniversalAsync(
            options, bootstrap, new())).Throws<ArgumentException>();
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    public async Task OpenFailureSanitizesExceptionGraphAndRetainsReceipt()
    {
        var clock = new Clock();
        using var wire = new Wire
        {
            AfterLoginBody = () => clock.Fail = true
        };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var attempt = new InfisicalRuntimeOpenAttempt();
        // Positive control: the same detector must observe a deliberate disclosure.
        await Assert.That(new Exception("bootstrap-canary").ToString().Contains(
            "bootstrap-canary", StringComparison.Ordinal)).IsTrue();
        InvalidOperationException? observed = null;
        try
        {
            await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, attempt);
        }
        catch (InvalidOperationException error)
        {
            observed = error;
        }
        finally { clock.Fail = false; }
        await Assert.That(observed).IsNotNull();
        await Assert.That(observed!.InnerException).IsNull();
        await Assert.That(observed.ToString().Contains("bootstrap-canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(attempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RetirementClosesBothChildrenBeforeWaitingAndLatchesBound(bool throwingCallback)
    {
        var clock = new Clock();
        using var wire = new Wire { HoldRead = true, ThrowOnCancel = throwingCallback };
        using var supplied = SecretMaterial.FromText("supplied-token");
        var runtime = InfisicalRuntimeSession.CreateFromToken(
            Options(wire, clock), supplied, Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        Task read = new InfisicalSecretClient(runtime.Connection).ReadAsync(Reference(runtime.Connection)).AsTask();
        await wire.ReadEntered.Task.WaitAsync(Bound);
        Task deadlineArmed = clock.WatchTimer(TimeSpan.FromSeconds(3));
        Task stop = runtime.StopAsync();
        await deadlineArmed.WaitAsync(Bound);
        await wire.CancelEntered.Task.WaitAsync(Bound);
        await Assert.That(runtime.StopAsync()).IsSameReferenceAs(stop);
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(async () => await runtime.TokenSession.GetTokenAsync(default))
            .Throws<ObjectDisposedException>();
        await Assert.That(async () => await new InfisicalSecretClient(runtime.Connection).ReadAsync(Reference(runtime.Connection)))
            .Throws<ObjectDisposedException>();
        clock.Advance(TimeSpan.FromSeconds(3));
        await Assert.That(async () => await stop.WaitAsync(Bound)).Throws<TimeoutException>();
        wire.ReadRelease.TrySetResult();
        await Assert.That(async () => await read.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await Assert.That(async () => await runtime.DisposeAsync()).Throws<TimeoutException>();
        await Assert.That(wire.Disposed).IsFalse();
        await Assert.That(supplied.Reveal()).IsEqualTo("supplied-token");
    }

    [Test]
    public async Task ThrowingReentrantStopCallbackCannotLeakOrReplaceSharedResult()
    {
        var clock = new Clock();
        using var wire = new Wire { HoldRead = true, ThrowOnCancel = true };
        using var supplied = SecretMaterial.FromText("supplied-token");
        var runtime = InfisicalRuntimeSession.CreateFromToken(
            Options(wire, clock), supplied, Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        Task? reentrant = null;
        wire.OnCancel = () => reentrant = runtime.StopAsync();
        Task read = new InfisicalSecretClient(runtime.Connection).ReadAsync(Reference(runtime.Connection)).AsTask();
        await wire.ReadEntered.Task.WaitAsync(Bound);
        Task stop = runtime.StopAsync();
        await wire.CancelEntered.Task.WaitAsync(Bound);
        wire.ReadRelease.TrySetResult();
        await Assert.That(async () => await read.WaitAsync(Bound)).Throws<OperationCanceledException>();
        InvalidOperationException? observed = null;
        try
        {
            await stop.WaitAsync(Bound);
        }
        catch (InvalidOperationException error)
        {
            observed = error;
        }
        await Assert.That(observed).IsNotNull();
        await Assert.That(observed!.InnerException).IsNull();
        await Assert.That(observed.ToString().Contains("bootstrap-canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(reentrant!).IsSameReferenceAs(stop);
        await Assert.That(runtime.StopAsync()).IsSameReferenceAs(stop);
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
    }

    [Test]
    public async Task HeldReadAndRenewalRetireTogetherWithoutSequentialTimeoutBudgets()
    {
        var clock = new Clock();
        using var wire = new Wire { HoldRead = true, HoldRenewal = true };
        using var supplied = SecretMaterial.FromText("supplied-token");
        var runtime = InfisicalRuntimeSession.CreateFromToken(
            Options(wire, clock), supplied, Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        Task renewal = runtime.TokenSession.RenewAsync().AsTask();
        await wire.RenewalEntered.Task.WaitAsync(Bound);
        Task read = new InfisicalSecretClient(runtime.Connection).ReadAsync(Reference(runtime.Connection)).AsTask();
        await wire.ReadEntered.Task.WaitAsync(Bound);
        Task armed = clock.WatchTimer(TimeSpan.FromSeconds(3));
        Task stop = runtime.StopAsync();
        await armed.WaitAsync(Bound);
        await wire.CancelEntered.Task.WaitAsync(Bound);
        await wire.RenewalCancelEntered.Task.WaitAsync(Bound);
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        clock.Advance(TimeSpan.FromSeconds(3));
        await Assert.That(async () => await stop.WaitAsync(Bound)).Throws<TimeoutException>();
        wire.ReadRelease.TrySetResult();
        wire.RenewalRelease.TrySetResult();
        await Assert.That(async () => await read.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await Assert.That(async () => await renewal.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await Assert.That(runtime.TokenSession.LastRenewal!.Evidence)
            .IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That(async () => await runtime.DisposeAsync()).Throws<TimeoutException>();
        await Assert.That(wire.Disposed).IsFalse();
    }

    [Test]
    public async Task TokenHandoffDoesNotRequireBootstrapIdentity()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var token = SecretMaterial.FromText("selected-token");
        var result = InfisicalRuntimeSession.CreateFromToken(
            Options(wire, clock, clientId: string.Empty), token,
            Evidence(clock, InfisicalTokenLifetime.Finite, 3600));
        await Assert.That(result.IsSuccess).IsTrue();
        await using var runtime = result.Value;
        using InfisicalAccessToken copy = (await runtime.TokenSession.GetTokenAsync(default)).Value;
        await Assert.That(copy.Material.Reveal()).IsEqualTo("selected-token");
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RenewalAfterTokenExpirationPreservesExpiredStateInsteadOfRecoveryRequired(bool timeOut)
    {
        var clock = new Clock();
        using var wire = new Wire { HoldRenewal = true };
        using var bootstrap = SecretMaterial.FromText("bootstrap-canary");
        var opened = await InfisicalRuntimeSession.OpenUniversalAsync(Options(wire, clock), bootstrap, new());
        await Assert.That(opened.IsSuccess).IsTrue();
        await using var runtime = opened.Value;

        Task<SecretOutcome<InfisicalTokenRenewal>> renewTask = runtime.TokenSession.RenewAsync().AsTask();
        await wire.RenewalEntered.Task.WaitAsync(Bound);
        try
        {
            await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Renewing);
            await Assert.That((await runtime.EnsureAuthenticatedAsync()).IsSuccess).IsTrue();
            if (timeOut) clock.Advance(TimeSpan.FromSeconds(700));
            else clock.JumpUtc(TimeSpan.FromSeconds(600));
        }
        finally { wire.RenewalRelease.TrySetResult(); }

        SecretOutcome<InfisicalTokenRenewal> renewal = await renewTask;
        await Assert.That(renewal.IsSuccess).IsFalse();
        await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.Expired);
        await Assert.That(runtime.IsAuthenticated).IsFalse();
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Code).IsEqualTo(SecretErrorCode.RecoveryRequired);
    }

    [Test]
    public async Task FatalBootstrapFaultSettlesBothWaitersWithoutAcquisitionReplay()
    {
        var clock = new Clock();
        using var wire = new Wire();
        var fault = new SyntheticMemoryFault();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int acquisitions = 0;
        var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock), async _ =>
        {
            acquisitions++;
            await release.Task;
            throw fault;
        });
        var first = runtime.EnsureAuthenticatedAsync().AsTask();
        var second = runtime.EnsureAuthenticatedAsync().AsTask();
        release.SetResult();
        try
        {
            await ExpectOriginal(first, fault);
            await ExpectOriginal(second, fault);
            await ExpectOriginal(runtime.EnsureAuthenticatedAsync().AsTask(), fault);
            await Assert.That(acquisitions).IsEqualTo(1);
            await Assert.That(runtime.OpeningAttempt.LoginReceipt).IsNull();
            await Assert.That(wire.Paths.IsEmpty).IsTrue();
        }
        finally { await ExpectOriginal(runtime.StopAsync(), fault); }
    }

    [Test]
    public async Task FatalRenewalAfterDispatchRetainsReceiptAndCannotReplay()
    {
        var fault = new SyntheticMemoryFault();
        using var wire = new Wire { HoldRenewal = true, RenewalFault = fault };
        var clock = new Clock();
        using var material = SecretMaterial.FromText("selected-token");
        var runtime = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock), material,
            Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        var session = runtime.TokenSession;
        var first = session.RenewAsync().AsTask();
        await wire.RenewalEntered.Task.WaitAsync(Bound);
        var second = session.RenewAsync().AsTask();
        wire.RenewalRelease.SetResult();
        try
        {
            await ExpectOriginal(first, fault);
            await ExpectOriginal(second, fault);
            await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
            await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
            await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/token/renew"]);
        }
        finally { await ExpectOriginal(runtime.StopAsync(), fault); }
    }

    [Test]
    public async Task DirectOpeningDoesNotWrapFatalPolicyClockFault()
    {
        using var wire = new Wire();
        var clock = new Clock();
        var options = Options(wire, clock);
        using var material = SecretMaterial.FromText("selected");
        var fault = new SyntheticMemoryFault();
        clock.Fatal = fault;
        await ExpectOriginal(InfisicalRuntimeSession.OpenUniversalAsync(options, material, new()).AsTask(), fault);
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    [Test]
    [Arguments(3600, "3600.0000005", true)]
    [Arguments(3600, "3599.9999995", true)]
    [Arguments(3600, "3600.000002", false)]
    [Arguments(0, "-0.0000005", false)]
    [Arguments(0, "-0.0", true)]
    [Arguments(0, "1e500", false)]
    public async Task RenewalMaximumToleranceDoesNotRelaxLifetimePolicy(int selected, string reported, bool admitted)
    {
        using var wire = new Wire { RenewalMaximum = reported };
        var clock = new Clock();
        var lifetime = selected == 0 ? InfisicalTokenLifetime.Periodic : InfisicalTokenLifetime.Finite;
        using var original = SecretMaterial.FromText("selected-token");
        await using var runtime = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock, lifetime), original,
            Evidence(clock, lifetime, selected)).Value;
        var result = await runtime.TokenSession.RenewAsync();
        await Assert.That(runtime.IsAuthenticated).IsEqualTo(admitted);
        await Assert.That((await runtime.EnsureAuthenticatedAsync()).IsSuccess).IsEqualTo(admitted);
        if (admitted)
        {
            await Assert.That(result.Value.Evidence).IsEqualTo(InfisicalRenewalEvidence.Applied);
            using var copy = (await runtime.TokenSession.GetTokenAsync(default)).Value;
            await Assert.That(copy.Material.Reveal()).IsEqualTo("renewed");
        }
        else
        {
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(runtime.TokenSession.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
            await Assert.That(runtime.TokenSession.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        }
    }

    [Test]
    public async Task HeldBootstrapDoesNotLeaveClientAdmissionOpenAfterStopTimeout()
    {
        var clock = new Clock();
        using var wire = new Wire();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock), async _ =>
        {
            entered.SetResult();
            await release.Task;
            return SecretMaterial.FromText("late-bootstrap");
        });
        var opening = runtime.EnsureAuthenticatedAsync().AsTask();
        try
        {
            await entered.Task.WaitAsync(Bound);
            var stop = runtime.StopAsync();
            clock.Advance(TimeSpan.FromSeconds(3));
            await Assert.That(async () => await stop.WaitAsync(Bound)).Throws<TimeoutException>();
            var foreign = new SecretReference(new SecretAuthority(), new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
            await Assert.That(async () => await new InfisicalSecretClient(runtime.Connection).ReadAsync(foreign)).Throws<ObjectDisposedException>();
            await Assert.That(wire.Paths.IsEmpty).IsTrue();
        }
        finally
        {
            release.TrySetResult();
            await Assert.That(async () => await opening.WaitAsync(Bound)).Throws<OperationCanceledException>();
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OpeningTimerDisposalFailureCannotPublishSession(bool fatal)
    {
        var clock = new Clock();
        using var wire = new Wire { HoldLogin = true };
        var runtime = InfisicalRuntimeSession.CreateDeferred(Options(wire, clock),
            _ => ValueTask.FromResult(SecretMaterial.FromText("bootstrap")));
        var memoryFault = new SyntheticMemoryFault();
        clock.NextTimerDisposalFault = fatal ? memoryFault : new InvalidOperationException("synthetic cleanup fault");
        var first = runtime.EnsureAuthenticatedAsync().AsTask();
        try
        {
            await wire.LoginEntered.Task.WaitAsync(Bound);
            var second = runtime.EnsureAuthenticatedAsync().AsTask();
            wire.LoginRelease.SetResult();
            if (fatal)
            {
                await ExpectOriginal(first, memoryFault);
                await ExpectOriginal(second, memoryFault);
                await ExpectOriginal(runtime.EnsureAuthenticatedAsync().AsTask(), memoryFault);
            }
            else
            {
                await Assert.That((await first.WaitAsync(Bound)).Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
                await Assert.That((await second.WaitAsync(Bound)).Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
                await Assert.That((await runtime.EnsureAuthenticatedAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
            }
            await Assert.That(runtime.IsAuthenticated).IsFalse();
            await Assert.That(runtime.OpeningAttempt.LoginReceipt!.Evidence).IsEqualTo(DispatchEvidence.Applied);
            await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/universal-auth/login"]);
        }
        finally
        {
            wire.LoginRelease.TrySetResult();
            if (fatal) await ExpectOriginal(runtime.StopAsync(), memoryFault);
            else await runtime.StopAsync().WaitAsync(Bound);
        }
    }

    [Test]
    public async Task ShutdownRetiresSharedRenewalWithoutRevokingAnExistingLoan()
    {
        var clock = new Clock();
        using var wire = new Wire { HoldRenewal = true };
        using var original = SecretMaterial.FromText("selected-token");
        await using var runtime = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock), original,
            Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        var session = runtime.TokenSession;
        using var loan = (await session.GetTokenAsync(default)).Value;
        Task first = session.RenewAsync().AsTask();
        await wire.RenewalEntered.Task.WaitAsync(Bound);
        Task second = session.RenewAsync().AsTask();
        Task stop = runtime.StopAsync();
        try
        {
            await wire.RenewalCancelEntered.Task.WaitAsync(Bound);
            await Assert.That(stop.IsCompleted).IsFalse();
        }
        finally { wire.RenewalRelease.TrySetResult(); }

        await Assert.That(async () => await first.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await Assert.That(async () => await second.WaitAsync(Bound)).Throws<OperationCanceledException>();
        await stop.WaitAsync(Bound);
        await Assert.That(await session.Retirement.WaitAsync(Bound)).IsNull();
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Stopped);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That(wire.Paths.ToArray()).IsEquivalentTo(["/api/v1/auth/token/renew"]);
        await Assert.That(loan.Material.Reveal()).IsEqualTo("selected-token");
    }

    [Test]
    [Arguments("malformed token", "600")]
    [Arguments("renewed", "1e500")]
    [Arguments("renewed", "60")]
    public async Task InvalidRenewalCandidateCannotReplaceAnOutstandingLoan(string token, string seconds)
    {
        var clock = new Clock();
        using var wire = new Wire { RenewalToken = token, RenewalLifetime = seconds };
        using var original = SecretMaterial.FromText("selected-token");
        await using var runtime = InfisicalRuntimeSession.CreateFromToken(Options(wire, clock), original,
            Evidence(clock, InfisicalTokenLifetime.Finite, 3600)).Value;
        var session = runtime.TokenSession;
        using var loan = (await session.GetTokenAsync(default)).Value;
        var result = await session.RenewAsync();
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That(loan.Material.Reveal()).IsEqualTo("selected-token");
        await Assert.That(result.ToString()!.Contains(token, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task OversizedRenewalBodyFailsBeforeHandoff()
    {
        var clock = new Clock();
        using var wire = new Wire();
        using var original = SecretMaterial.FromText(new string('t', 1024));
        await using var session = new InfisicalPeriodicTokenSession(new Uri("https://selected.test"), original,
            Evidence(clock, InfisicalTokenLifetime.Finite, 3600), renewBefore: TimeSpan.FromMinutes(1),
            requestTimeout: TimeSpan.FromSeconds(10), new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                MaximumRequestBytes = 1024
            }, clock);
        var result = await session.RenewAsync();
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.NotDispatched);
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
        await Assert.That(wire.Paths.IsEmpty).IsTrue();
    }

    private static async Task ExpectOriginal(Task task, SyntheticMemoryFault expected)
    {
        SyntheticMemoryFault? actual = null;
        try { await task.WaitAsync(Bound); }
        catch (SyntheticMemoryFault fault) { actual = fault; }
        await Assert.That(ReferenceEquals(actual, expected)).IsTrue();
    }

    private sealed class SyntheticMemoryFault : OutOfMemoryException;

    private static InfisicalRuntimeOptions Options(Wire wire, Clock clock,
        InfisicalTokenLifetime lifetime = InfisicalTokenLifetime.Finite, TimeSpan? period = null,
        string clientId = "client", DateTimeOffset? ceiling = null) => new()
        {
            Origin = new("https://selected.test"),
            ClientId = clientId,
            AbsoluteLifetimeLimit = ceiling,
            Lifetime = lifetime,
            Period = lifetime == InfisicalTokenLifetime.Periodic ? period ?? TimeSpan.FromMinutes(10) : null,
            RenewBefore = TimeSpan.FromMinutes(1),
            RequestTimeout = TimeSpan.FromSeconds(10),
            TimeProvider = clock,
            Network = new()
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                ShutdownTimeout = TimeSpan.FromSeconds(3)
            }
        };

    private static InfisicalTokenLifetimeEvidence Evidence(Clock clock, InfisicalTokenLifetime lifetime,
        int maximum, DateTimeOffset? expires = null) => new()
        {
            OriginalIssuedAt = clock.GetUtcNow().AddMinutes(-1),
            ExpiresAt = expires ?? clock.GetUtcNow().AddMinutes(10),
            Lifetime = lifetime,
            ReportedMaximumTtl = TimeSpan.FromSeconds(maximum),
            Period = lifetime == InfisicalTokenLifetime.Periodic ? TimeSpan.FromMinutes(10) : null
        };

    private static SecretReference Reference(InfisicalConnection client) =>
        new(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));

    private sealed class Wire : HttpMessageHandler
    {
        internal System.Collections.Concurrent.ConcurrentQueue<string> Paths { get; } = new();
        internal TaskCompletionSource LoginEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource LoginRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource ReadEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource ReadRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource CancelEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource RenewalEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource RenewalRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource RenewalCancelEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool HoldLogin { get; init; }
        internal bool LoseLogin { get; init; }
        internal bool HoldRead { get; init; }
        internal bool HoldRenewal { get; init; }
        internal Exception? RenewalFault { get; init; }
        internal string RenewalToken { get; init; } = "renewed";
        internal string RenewalLifetime { get; init; } = "600";
        internal string RenewalMaximum { get; init; } = "3600";
        internal bool ThrowOnCancel { get; init; }
        internal bool Disposed { get; private set; }
        internal int MaximumTtl { get; init; } = 3600;
        internal HttpStatusCode LoginStatus { get; init; } = HttpStatusCode.OK;
        internal Action? AfterLoginBody { get; init; }
        internal Action? OnCancel { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            Paths.Enqueue(path);
            if (path == "/api/v1/auth/universal-auth/login")
            {
                LoginEntered.TrySetResult();
                if (HoldLogin) await LoginRelease.Task;
                if (LoseLogin) throw new HttpRequestException("synthetic transport loss");
                return new(LoginStatus)
                {
                    Content = new LoginContent(JsonSerializer.Serialize(new
                    {
                        accessToken = "runtime-token",
                        tokenType = "Bearer",
                        expiresIn = 600,
                        accessTokenMaxTTL = MaximumTtl
                    }), AfterLoginBody)
                };
            }
            if (path == "/api/v1/auth/token/renew")
            {
                using var renewalRegistration = cancellationToken.Register(
                    () => RenewalCancelEntered.TrySetResult());
                RenewalEntered.TrySetResult();
                if (HoldRenewal) await RenewalRelease.Task;
                if (RenewalFault is { } fault) throw fault;
                cancellationToken.ThrowIfCancellationRequested();
                return new(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        $$"""{"accessToken":"{{RenewalToken}}","tokenType":"Bearer","expiresIn":{{RenewalLifetime}},"accessTokenMaxTTL":{{RenewalMaximum}}}""")
                };
            }
            using var registration = cancellationToken.Register(() =>
            {
                OnCancel?.Invoke();
                CancelEntered.TrySetResult();
                if (ThrowOnCancel) throw new InvalidOperationException("bootstrap-canary");
            });
            ReadEntered.TrySetResult();
            if (HoldRead) await ReadRelease.Task;
            cancellationToken.ThrowIfCancellationRequested();
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """
                    {"secret":{"id":"resource","_id":"resource","workspace":"project","environment":"test","secretPath":"/",
                      "type":"shared","version":1,"secretKey":"key","secretValueHidden":false,"secretValue":"value",
                      "secretComment":"","createdAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"}}
                    """)
            };
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            LoginRelease.TrySetResult();
            ReadRelease.TrySetResult();
            RenewalRelease.TrySetResult();
            base.Dispose(disposing);
        }
    }

    private sealed class LoginContent(string json, Action? after) : ByteArrayContent(Encoding.UTF8.GetBytes(json))
    {
        private int _disposed;
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (Interlocked.Exchange(location1: ref _disposed, value: 1) == 0) after?.Invoke();
        }
    }

    private sealed class Clock : TimeProvider
    {
        private readonly object _gate = new();
        private readonly List<ManualTimer> _timers = [];
        private readonly Dictionary<TimeSpan, TaskCompletionSource> _watches = [];
        private DateTimeOffset _now = new(year: 2026, month: 11, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        internal bool Fail { get; set; }
        internal Exception? Fatal { get; set; }
        internal Exception? NextTimerDisposalFault;
        internal Action? NextTimerDisposed;
        internal Action? NextUtcRead;
        public override DateTimeOffset GetUtcNow()
        {
            if (Fatal is { } fault) throw fault;
            if (Fail) throw new InvalidOperationException("bootstrap-canary");
            lock (_gate)
            {
                Interlocked.Exchange(location1: ref NextUtcRead, null)?.Invoke();
                return _now;
            }
        }
        internal void JumpUtc(TimeSpan elapsed)
        {
            lock (_gate) _now += elapsed;
        }
        internal Task WatchTimer(TimeSpan due)
        {
            lock (_gate)
            {
                var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _watches[due] = signal;
                return signal.Task;
            }
        }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(this, callback, state, Interlocked.Exchange(location1: ref NextTimerDisposalFault, null),
                Interlocked.Exchange(location1: ref NextTimerDisposed, null));
            lock (_gate)
            {
                _timers.Add(timer);
                timer.Change(dueTime, period);
                if (_watches.TryGetValue(dueTime, out var watch)) watch.TrySetResult();
            }
            return timer;
        }
        internal void Advance(TimeSpan elapsed)
        {
            List<ManualTimer> due;
            lock (_gate)
            {
                _now += elapsed;
                due = _timers.Where(timer => timer.Due <= _now).ToList();
                foreach (var timer in due) timer.Due = DateTimeOffset.MaxValue;
            }
            foreach (var timer in due) timer.Fire();
        }
        private sealed class ManualTimer(Clock owner, TimerCallback callback, object? state, Exception? disposalFault,
            Action? onDisposed) : ITimer
        {
            internal DateTimeOffset Due { get; set; }
            private bool _disposed;
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._gate)
                {
                    if (_disposed) return false;
                    Due = dueTime == Timeout.InfiniteTimeSpan ? DateTimeOffset.MaxValue : owner._now + dueTime;
                    return true;
                }
            }
            internal void Fire() => callback(state);
            public void Dispose()
            {
                lock (owner._gate)
                {
                    if (_disposed) return;
                    _disposed = true;
                    owner._timers.Remove(this);
                }
                if (disposalFault is not null) throw disposalFault;
                onDisposed?.Invoke();
            }
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }
}
