using System.Net;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class OperationBudgetCleanupTests
{
    [Test]
    public async Task TimerCleanupCannotReplaceCallerCancellation()
    {
        using var caller = new CancellationTokenSource();
        using var wire = new FailureEvidenceTests.Wire(_ =>
        {
            caller.Cancel();
            throw new OperationCanceledException();
        });
        await using var connection = Connect(wire);

        var canceled = await Assert.That(async () =>
            await new InfisicalSecretClient(connection).ReadAsync(FailureEvidenceTests.Reference(connection), caller.Token))
            .Throws<OperationCanceledException>();

        await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
    }

    [Test]
    public async Task TimerCleanupCannotReplaceObservedRejection()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"statusCode":403,"error":"ForbiddenError","message":"fixture"}""")
        });
        await using var connection = Connect(wire);
        var target = FailureEvidenceTests.Reference(connection);
        var receipt = connection.CreateReceipt(target);
        using var value = SecretMaterial.FromText("fixture");

        var result = await new InfisicalSecretClient(connection).CreateAsync(target, value, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
    }

    [Test]
    public async Task UnpublishedResultCleanupCannotReplaceCallerCancellation()
    {
        using var caller = new CancellationTokenSource();
        var owned = new UnpublishedResult();

        var canceled = await Assert.That(async () => await OperationBudget.RunAsync(TimeSpan.FromSeconds(10),
            TimeProvider.System, _ =>
            {
                caller.Cancel();
                return ValueTask.FromResult(SecretOutcome<UnpublishedResult>.Success(owned));
            }, new OperationObservation(), caller: caller.Token)).Throws<OperationCanceledException>();

        await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(owned.Disposals).IsEqualTo(1);
    }

    [Test]
    public async Task TimerCleanupFailureDoesNotPublishAValidatedValue()
    {
        var owned = new UnpublishedResult();

        var error = await Assert.That(async () => await OperationBudget.RunAsync(TimeSpan.FromSeconds(10),
            new FaultingTimerClock(), _ => ValueTask.FromResult(SecretOutcome<UnpublishedResult>.Success(owned)),
            new OperationObservation())).Throws<InvalidOperationException>();

        await Assert.That(error!.Message).IsEqualTo("Operation cleanup failed.");
        await Assert.That(error.InnerException).IsNull();
        await Assert.That(owned.Disposals).IsEqualTo(1);
    }

    [Test]
    public async Task FatalCleanupStillEscapesCancellation()
    {
        using var caller = new CancellationTokenSource();
        var fatal = new OutOfMemoryException("Synthetic fatal cleanup failure.");
        var owned = new UnpublishedResult(new AggregateException(fatal));

        var error = await Assert.That(async () => await OperationBudget.RunAsync(TimeSpan.FromSeconds(10),
            new FaultingTimerClock(), _ =>
            {
                caller.Cancel();
                return ValueTask.FromResult(SecretOutcome<UnpublishedResult>.Success(owned));
            }, new OperationObservation(), caller: caller.Token)).Throws<OutOfMemoryException>();

        await Assert.That(ReferenceEquals(error, fatal)).IsTrue();
        await Assert.That(owned.Disposals).IsEqualTo(1);
    }

    [Test]
    public async Task FatalCauseOfCancellationEscapesBeforeLaterFatalCleanup()
    {
        var fatal = new OutOfMemoryException("Synthetic primary fatal failure.");
        var later = new OutOfMemoryException("Synthetic timer failure.");

        var thrown = await Assert.That(async () => await OperationBudget.RunAsync<string>(TimeSpan.FromSeconds(10),
            new FaultingTimerClock(later), _ => throw new OperationCanceledException("Synthetic wrapper.", fatal),
            new OperationObservation())).Throws<OutOfMemoryException>();

        await Assert.That(thrown).IsSameReferenceAs(fatal);
    }

    [Test]
    public async Task FatalEvidenceSampleEscapesBeforeLaterFatalCleanup()
    {
        var fatal = new OutOfMemoryException("Synthetic evidence failure.");
        var later = new OutOfMemoryException("Synthetic timer failure.");

        var thrown = await Assert.That(async () => await OperationBudget.RunAsync<string>(TimeSpan.FromSeconds(10),
            new FaultingTimerClock(later), _ => throw new OperationCanceledException(), new OperationObservation(),
            () => throw fatal)).Throws<OutOfMemoryException>();

        await Assert.That(thrown).IsSameReferenceAs(fatal);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task EvidenceFailureCannotReplaceAnEstablishedException(bool cancelCaller)
    {
        var primary = new InvalidOperationException("Synthetic primary failure.");
        using var caller = new CancellationTokenSource();
        var observation = new OperationObservation();

        if (cancelCaller)
        {
            var canceled = await Assert.That(RunAsync).Throws<OperationCanceledException>();
            await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        }
        else
        {
            var thrown = await Assert.That(RunAsync).Throws<InvalidOperationException>();
            await Assert.That(thrown).IsSameReferenceAs(primary);
        }
        await Assert.That(observation.Completion).IsNull();

        async Task RunAsync() => await OperationBudget.RunAsync<string>(TimeSpan.FromSeconds(10), TimeProvider.System,
            _ =>
            {
                if (!cancelCaller) throw primary;
                caller.Cancel();
                caller.Token.ThrowIfCancellationRequested();
                return ValueTask.FromResult(SecretOutcome<string>.Success("unused"));
            }, observation, FaultingEvidence, caller: caller.Token);
    }

    [Test]
    public async Task EvidenceFailureRetiresUnpublishedSuccessWithoutLeakingTheCause()
    {
        var owned = new UnpublishedResult();
        var observation = new OperationObservation();

        var thrown = await Assert.That(async () => await OperationBudget.RunAsync(TimeSpan.FromSeconds(10),
            TimeProvider.System, _ => ValueTask.FromResult(SecretOutcome<UnpublishedResult>.Success(owned)),
            observation, FaultingEvidence)).Throws<InvalidOperationException>();

        await Assert.That(owned.Disposals).IsEqualTo(1);
        await Assert.That(thrown!.InnerException).IsNull();
        await Assert.That(thrown.Message).IsNotEqualTo("Synthetic evidence callback failure.");
        await Assert.That(observation.Completion).IsNull();
    }

    [Test]
    public async Task EvidenceFailureDoesNotReplaceClosedFailureOrInventDispatch()
    {
        var observation = new OperationObservation();
        var denied = new SecretError(SecretErrorCode.PermissionDenied);

        var result = await OperationBudget.RunAsync(TimeSpan.FromSeconds(10), TimeProvider.System,
            _ => ValueTask.FromResult(SecretOutcome<string>.Failure(denied)), observation, FaultingEvidence);

        await Assert.That(result.Error).IsSameReferenceAs(denied);
        await Assert.That(observation.Completion).IsNull();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancellationUsesOneEvidenceSampleWithoutAssumingNoDispatch(bool evidenceUnavailable)
    {
        var observation = new OperationObservation();
        bool sampled = false;

        var result = await OperationBudget.RunAsync<string>(TimeSpan.FromSeconds(10), TimeProvider.System,
            _ => throw new OperationCanceledException(), observation, () =>
            {
                if (sampled) throw new InvalidOperationException("Unexpected repeat evidence sample.");
                sampled = true;
                return evidenceUnavailable ? FaultingEvidence() : DispatchEvidence.PossiblyDispatched;
            });

        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DispatchTransportFailure);
        await Assert.That(observation.Completion?.Dispatch)
            .IsEqualTo(evidenceUnavailable ? null : DispatchEvidence.PossiblyDispatched);
    }

    private static DispatchEvidence FaultingEvidence() =>
        throw new InvalidOperationException("Synthetic evidence callback failure.");

    private static InfisicalConnection Connect(HttpMessageHandler wire) =>
        new(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) },
            new FaultingTimerClock());

    private sealed class FaultingTimerClock(Exception? failure = null) : TimeProvider
    {
        private int _timers;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            Interlocked.Increment(ref _timers) == 1
                ? new FaultingTimer(failure)
                : TimeProvider.System.CreateTimer(callback, state, dueTime, period);
    }

    private sealed class FaultingTimer(Exception? failure) : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;
        public void Dispose() => throw failure ?? new InvalidOperationException("Synthetic timer cleanup failure.");
        public ValueTask DisposeAsync() => ValueTask.FromException(new InvalidOperationException("Synthetic timer cleanup failure."));
    }

    private sealed class UnpublishedResult(Exception? error = null) : IDisposable
    {
        internal int Disposals { get; private set; }
        public void Dispose()
        {
            Disposals++;
            throw error ?? new InvalidOperationException("Synthetic result cleanup failure.");
        }
    }
}
