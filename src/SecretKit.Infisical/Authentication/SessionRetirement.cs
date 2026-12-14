using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical.Internal.Authentication;

// Stop admission is latched by the session; this owner keeps draining after a public timeout.
internal static class SessionRetirement
{
    internal static Exception? Fatal(Exception error) => FatalException.Find(error);

    internal static Exception Failure(Exception error) => Fatal(error) ?? new InvalidOperationException("Session retirement failed.");

    internal static Exception Combine(Exception? previous, Exception next) =>
        (previous is null ? null : Fatal(previous)) ?? Fatal(next) ?? previous ?? Failure(next);

    internal static async Task CompleteAsync(TaskCompletionSource completion, Func<Task<Exception?>> drain,
        TimeSpan timeout, TimeProvider time, TaskCompletionSource<Exception?>? actual = null)
    {
        var retired = actual ?? new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task RetireAsync()
        {
            try { retired.TrySetResult(await drain().ConfigureAwait(false)); }
            catch (Exception error) { retired.TrySetResult(Failure(error)); }
        }
        Task<Exception?> bounded;
        try { bounded = retired.Task.WaitAsync(timeout, time); }
        catch (Exception error)
        {
            _ = RetireAsync();
            completion.TrySetException(Failure(error));
            return;
        }
        _ = RetireAsync();
        try
        {
            if (await bounded.ConfigureAwait(false) is { } error) completion.TrySetException(error);
            else completion.TrySetResult();
        }
        catch (TimeoutException) { completion.TrySetException(new TimeoutException("Session shutdown timed out.")); }
        catch (Exception error) { completion.TrySetException(Failure(error)); }
    }

    // Never abandon another owned child because a sibling failed.
    internal static async Task<Exception?> JoinAsync(Task? pending, Exception? previous = null, bool allowCancellation = false)
    {
        if (pending is not null)
            try { await pending.ConfigureAwait(false); }
            catch (OperationCanceledException) when (allowCancellation) { }
            catch (Exception error) { return Combine(previous, next: error); }
        return previous;
    }

    internal static async Task<Exception?> DrainChildrenAsync(
        InfisicalConnection? connection, InfisicalPeriodicTokenSession? session)
    {
        Exception? failure = null;
        Task? connectionStop = null;
        Task? sessionStop = null;
        try { connectionStop = connection?.StopConnectionAsync().AsTask(); }
        catch (Exception error) { failure = Combine(previous: failure, next: error); }
        try { sessionStop = session?.StopAsync(); }
        catch (Exception error) { failure = Combine(previous: failure, next: error); }
        failure = await JoinAsync(connectionStop, failure).ConfigureAwait(false);
        failure = await JoinAsync(sessionStop, failure).ConfigureAwait(false);
        if (connection is not null && await connection.Retirement.ConfigureAwait(false) is { } connectionFailure)
            failure = Combine(previous: failure, next: connectionFailure);
        if (session is not null && await session.Retirement.ConfigureAwait(false) is { } sessionFailure)
            failure = Combine(previous: failure, next: sessionFailure);
        return failure;
    }
}
