using SecretKit.Infisical.Internal.Authentication;

namespace SecretKit.Infisical.Internal;

// The bounded result and actual retirement have different lifetimes. Neither host timer setup
// nor a failing cancellation callback may strand the drain or the owned cleanup.
internal static class InfisicalShutdown
{
    internal static void Start(TaskCompletionSource completion, Task drained, CancellationTokenSource shutdown,
        TimeSpan timeout, TimeProvider time, Action? release = null, TaskCompletionSource<Exception?>? retired = null)
    {
        Task<Exception?> cleanup = Task.Run(async () =>
        {
            Exception? failure = null;
            try { await shutdown.CancelAsync().ConfigureAwait(false); }
            catch (Exception error) { failure = SessionRetirement.Failure(error); }
            try
            {
                await drained.ConfigureAwait(false);
                release?.Invoke();
            }
            catch (Exception error) { failure = SessionRetirement.Combine(previous: failure, next: error); }
            finally
            {
                try { shutdown.Dispose(); }
                catch (Exception error) { failure = SessionRetirement.Combine(previous: failure, next: error); }
                retired?.TrySetResult(failure);
            }
            return failure;
        });
        long started;
        try { started = time.GetTimestamp(); }
        catch (Exception error)
        {
            // Cleanup is already owned even if the host clock cannot establish a deadline.
            completion.TrySetException(SessionRetirement.Failure(error));
            return;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                TimeSpan remaining = timeout - time.GetElapsedTime(started);
                if (await cleanup.WaitAsync(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero, time)
                    .ConfigureAwait(false) is { } error)
                    completion.TrySetException(error);
                else completion.TrySetResult();
            }
            catch (TimeoutException) { completion.TrySetException(new TimeoutException("Client shutdown timed out.")); }
            catch (Exception error) { completion.TrySetException(SessionRetirement.Failure(error)); }
        });
    }
}
