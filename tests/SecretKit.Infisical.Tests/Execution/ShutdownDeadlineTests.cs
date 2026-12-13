using SecretKit.Infisical;
using SecretKit.Infisical.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class ShutdownDeadlineTests
{
    [Test]
    public async Task ElapsedShutdownWindowDoesNotStartAnotherTimer()
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var released = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var shutdown = new CancellationTokenSource();
        InfisicalShutdown.Start(completion, drained.Task, shutdown, TimeSpan.FromSeconds(1),
            new ElapsedClock(), () => released.TrySetResult());

        try
        {
            await Assert.That(async () => await completion.Task).Throws<TimeoutException>();
            await Assert.That(released.Task.IsCompleted).IsFalse();
        }
        finally
        {
            drained.TrySetResult();
            await released.Task;
        }
    }

    private sealed class ElapsedClock : TimeProvider
    {
        private long _timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Exchange(location1: ref _timestamp, value: TimeSpan.FromSeconds(2).Ticks);
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            throw new InvalidOperationException("An elapsed shutdown window must not create a fresh timer.");
    }
}
