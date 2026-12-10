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
            else await Assert.That((await refresh.WaitAsync(Guard)).Reason).IsEqualTo(SecretFailureReason.DeadlineExceeded);
            await Assert.That(() => second.Delivered.Last().Material.Reveal()).Throws<ObjectDisposedException>();
            for (int i = 0; i < 3; i++)
                await Assert.That((await loader.RefreshAsync().AsTask().WaitAsync(Guard)).Reason)
                    .IsEqualTo(SecretFailureReason.CollectionLimitExceeded);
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
    public async Task OrderedDenialSurvivesUnsettledLaterFault()
    {
        var time = new DrainTime();
        var releaseFirst = new TaskCompletionSource();
        var releaseLate = new TaskCompletionSource();
        using var first = new SelectionReader { Status = SecretStatus.Denied, BeforeRead = _ => releaseFirst.Task };
        using var late = new SelectionReader { BeforeRead = _ => releaseLate.Task };
        using var loader = new SecretSnapshotLoader([first.Select("first"), late.Select("late")], time,
            new SecretCollectionOptions(maximumConcurrency: 2, collectionTimeout: Timeout));
        var refresh = loader.RefreshAsync().AsTask();
        try
        {
            releaseFirst.SetResult();
            await time.DrainArmed.Task.WaitAsync(Guard);
            time.Advance(TimeSpan.FromMilliseconds(100));
            await Assert.That((await refresh.WaitAsync(Guard)).Status).IsEqualTo(SecretStatus.Denied);
        }
        finally { await Task.Run(() => releaseLate.TrySetException(new InvalidOperationException("late-canary"))); }
        await Assert.That(loader.LastAttempt!.Status).IsEqualTo(SecretStatus.Denied);
        await Assert.That(() => loader.Acquire()).Throws<InvalidOperationException>();
        first.Status = SecretStatus.Success;
        late.BeforeRead = null;
        await Assert.That((await loader.RefreshAsync()).Value).IsEqualTo(1);
    }

    private sealed class DrainTime : TimeProvider
    {
        private readonly CollectionTime _clock = new();
        internal TaskCompletionSource DrainArmed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override DateTimeOffset GetUtcNow() => _clock.GetUtcNow();
        internal void Advance(TimeSpan by) => _clock.Advance(by);
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = _clock.CreateTimer(callback, state, dueTime, period);
            if (dueTime == TimeSpan.FromMilliseconds(100)) DrainArmed.TrySetResult();
            return timer;
        }
    }
}
