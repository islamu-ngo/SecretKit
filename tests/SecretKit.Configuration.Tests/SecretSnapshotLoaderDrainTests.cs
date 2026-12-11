using SecretKit.Core;
using SecretKit.Extensions.Configuration;

namespace SecretKit.Configuration.Tests;

public sealed class SecretSnapshotLoaderDrainTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(1);

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task EarlierUnsettledReadCannotPublishOrMultiplyAfterStop(bool cancel, bool expire)
    {
        var time = new DrainTime();
        using var first = new SelectionReader();
        using var second = new SelectionReader();
        using var loader = new SecretSnapshotLoader([first.Select("a"), second.Select("b")], time,
            new SecretCollectionOptions(maximumConcurrency: 2, collectionTimeout: Timeout));
        await Assert.That((await loader.RefreshAsync()).Value).IsEqualTo(1);
        using var caller = new CancellationTokenSource();
        var release = new TaskCompletionSource();
        first.BeforeRead = _ => release.Task;
        var refresh = loader.RefreshAsync(caller.Token).AsTask();
        try
        {
            await second.LastOperation!.WaitAsync(Guard);
            if (!cancel || expire) time.Advance(Timeout);
            if (cancel) caller.Cancel();
            await time.DrainArmed.Task.WaitAsync(Guard);
            time.Advance(Timeout);
            if (cancel) await Assert.That(async () => await refresh.WaitAsync(Guard)).Throws<OperationCanceledException>();
            else await Assert.That((await refresh.WaitAsync(Guard)).Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
            await Assert.That(() => second.Delivered.Last().Material.Reveal()).Throws<ObjectDisposedException>();
            for (int i = 0; i < 3; i++)
                await Assert.That((await loader.RefreshAsync().AsTask().WaitAsync(Guard)).Error?.Code)
                    .IsEqualTo(SecretErrorCode.CollectionCapacityUnavailable);
            await Assert.That((first.Reads, second.Reads)).IsEqualTo((2, 2));
            using var held = loader.Acquire();
            await Assert.That(held.Generation).IsEqualTo(1);
        }
        finally { await Task.Run(() => release.TrySetResult()); }
        await first.LastOperation!.WaitAsync(Guard);
        await Assert.That(() => first.Delivered.Last().Material.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That((await loader.RefreshAsync()).Value).IsEqualTo(2);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task FatalDrainSetupEscapesAndLateDeliveryIsStillReleased(bool wrapped)
    {
        var fatal = new OutOfMemoryException("fixture drain timer");
        var time = new DrainTime { DrainFailure = wrapped ? new AggregateException(fatal) : fatal };
        var releaseFirst = new TaskCompletionSource();
        var releaseLate = new TaskCompletionSource();
        using var first = new SelectionReader
        {
            Error = new SecretError(SecretErrorCode.Denied),
            BeforeRead = _ => releaseFirst.Task
        };
        using var late = new SelectionReader { BeforeRead = _ => releaseLate.Task };
        using var loader = new SecretSnapshotLoader([first.Select("first"), late.Select("late")], time,
            new SecretCollectionOptions(maximumConcurrency: 2, collectionTimeout: Timeout));
        var refresh = loader.RefreshAsync().AsTask();

        try
        {
            releaseFirst.SetResult();
            var failure = await Assert.That(async () => await refresh.WaitAsync(Guard)).Throws<OutOfMemoryException>();
            await Assert.That(failure).IsSameReferenceAs(fatal);
            await Assert.That((await loader.RefreshAsync()).Error?.Code).IsEqualTo(SecretErrorCode.CollectionCapacityUnavailable);
        }
        finally { await Task.Run(() => releaseLate.TrySetResult()); }
        await late.LastOperation!.WaitAsync(Guard);
        await Assert.That(() => late.Delivered.Single().Material.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PreparationRetainsSelectedFailureWhenDrainTimerCannotArm(bool cancel)
    {
        var time = new DrainTime { FailDrain = true };
        var releaseFirst = new TaskCompletionSource();
        var releaseLate = new TaskCompletionSource();
        using var caller = new CancellationTokenSource();
        var selected = new SecretError(SecretErrorCode.Throttled, TimeSpan.FromSeconds(7));
        using var first = new SelectionReader { Error = selected, BeforeRead = _ => releaseFirst.Task };
        using var late = new SelectionReader { BeforeRead = _ => releaseLate.Task };
        var prepare = PreparedSecretConfiguration.PrepareAsync([first.Select("first"), late.Select("late")], time,
            new SecretCollectionOptions(maximumConcurrency: 2, collectionTimeout: Timeout), caller.Token).AsTask();

        try
        {
            if (cancel) caller.Cancel();
            else releaseFirst.SetResult();
            if (cancel)
            {
                var failure = await Assert.That(async () => await prepare.WaitAsync(Guard))
                    .Throws<OperationCanceledException>();
                await Assert.That(failure!.CancellationToken).IsEqualTo(caller.Token);
            }
            else await Assert.That((await prepare.WaitAsync(Guard)).Error).IsSameReferenceAs(selected);
        }
        finally
        {
            await Task.Run(() =>
            {
                releaseFirst.TrySetResult();
                releaseLate.TrySetResult();
            });
        }
        await late.LastOperation!.WaitAsync(Guard);
        await Assert.That(() => late.Delivered.Single().Material.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(first.Disposed || late.Disposed).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SelectedFailureSurvivesUnsettledLaterFaultUnlessDeadlineSupersedesIt(bool expire)
    {
        var time = new DrainTime();
        var releaseFirst = new TaskCompletionSource();
        var releaseLate = new TaskCompletionSource();
        const string canary = "collection-correlation-canary";
        var correlation = new SecretCorrelationId(canary);
        var error = new SecretError(SecretErrorCode.Throttled, TimeSpan.FromSeconds(7), correlation).WithResponseDetailLimitExceeded();
        using var first = new SelectionReader { Error = error, BeforeRead = _ => releaseFirst.Task };
        using var late = new SelectionReader { BeforeRead = _ => releaseLate.Task };
        using var loader = new SecretSnapshotLoader([first.Select("first"), late.Select("late")], time,
            new SecretCollectionOptions(maximumConcurrency: 2, collectionTimeout: Timeout));
        var refresh = loader.RefreshAsync().AsTask();
        try
        {
            releaseFirst.SetResult();
            await time.DrainArmed.Task.WaitAsync(Guard);
            time.Advance(expire ? Timeout : TimeSpan.FromMilliseconds(100));
            var result = await refresh.WaitAsync(Guard);
            if (expire)
            {
                await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
                await Assert.That(result.Error!.RetryAfter).IsNull();
                await Assert.That(result.Error.CorrelationId).IsNull();
            }
            else
            {
                await Assert.That(result.Error).IsSameReferenceAs(error);
                await Assert.That(result.Error!.CorrelationId).IsSameReferenceAs(correlation);
            }
            var attempt = loader.LastAttempt!;
            await Assert.That(attempt.ErrorCode).IsEqualTo(expire ? SecretErrorCode.DeadlineExceeded : SecretErrorCode.Throttled);
            await Assert.That(attempt.ResponseDetailLimitExceeded).IsEqualTo(!expire);
            await Assert.That(attempt.RetryAfter).IsEqualTo(expire ? null : error.RetryAfter);
            var visible = $"{attempt} {result} {System.Text.Json.JsonSerializer.Serialize(attempt)} {System.Text.Json.JsonSerializer.Serialize(result)}";
            await Assert.That(visible.Contains(canary, StringComparison.Ordinal)).IsFalse();
            await Assert.That(visible.Contains("CorrelationId", StringComparison.Ordinal)).IsFalse();
            await Assert.That(typeof(SecretCollectionAttempt).GetProperties().Select(p => p.Name).ToArray())
                .IsEquivalentTo(["StartedAt", "CompletedAt", "State", "ErrorCode", "ResponseDetailLimitExceeded", "RetryAfter"]);
        }
        finally { await Task.Run(() => releaseLate.TrySetException(new InvalidOperationException("late-canary"))); }
        await Assert.That(loader.LastAttempt!.State).IsEqualTo(SecretCollectionState.Failed);
        await Assert.That(() => loader.Acquire()).Throws<InvalidOperationException>();
        first.Error = null;
        late.BeforeRead = null;
        await Assert.That((await loader.RefreshAsync()).Value).IsEqualTo(1);
    }

    private sealed class DrainTime : TimeProvider
    {
        private readonly CollectionTime _clock = new();
        internal TaskCompletionSource DrainArmed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool FailDrain { get; init; }
        internal Exception? DrainFailure { get; init; }
        public override DateTimeOffset GetUtcNow() => _clock.GetUtcNow();
        internal void Advance(TimeSpan by) => _clock.Advance(by);
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (FailDrain && dueTime == TimeSpan.FromMilliseconds(100))
                throw new InvalidOperationException("Drain timer unavailable.");
            if (DrainFailure is { } failure && dueTime == TimeSpan.FromMilliseconds(100))
                throw failure;
            var timer = _clock.CreateTimer(callback, state, dueTime, period);
            if (dueTime == TimeSpan.FromMilliseconds(100)) DrainArmed.TrySetResult();
            return timer;
        }
    }
}
