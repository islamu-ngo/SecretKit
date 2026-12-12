using System.Runtime.ExceptionServices;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.AzureKeyVault.Management.Internal;

// The deadline owns a timer supplied by the host. Retire it before publishing an outcome.
internal static class ManagementDeadline
{
    internal static ValueTask<SecretOutcome<T>> RunAsync<T>(TimeSpan timeout, TimeProvider time,
        Func<CancellationTokenSource, ValueTask<SecretOutcome<T>>> run, CancellationToken caller) where T : notnull =>
        ObserveAsync(timeout, time, run, static value => !value.IsSuccess,
            static value => value.IsSuccess ? Release(value.Value as IDisposable) : null, caller);

    internal static ValueTask<ManagementInventory<T>> InventoryAsync<T>(TimeSpan timeout, TimeProvider time,
        Func<CancellationTokenSource, ValueTask<ManagementInventory<T>>> run, CancellationToken caller) where T : notnull =>
        ObserveAsync(timeout, time, run, static value => !value.IsSuccess, static value =>
        {
            Exception? firstFatal = null;
            foreach (var item in value.Items)
            {
                var failure = Release(item as IDisposable);
                if (failure is not null) firstFatal ??= FatalException.Find(failure);
            }
            return firstFatal;
        }, caller);

    internal static async ValueTask<T> ObserveAsync<T>(TimeSpan timeout, TimeProvider time,
        Func<CancellationTokenSource, ValueTask<T>> run, Func<T, bool> hasPrimary, Func<T, Exception?>? discard, CancellationToken caller)
    {
        var deadline = new CancellationTokenSource(timeout, time);
        T result;
        try { result = await run(deadline).ConfigureAwait(false); }
        catch (Exception primary)
        {
            ThrowIfFatal(primary, cleanup: Release(deadline));
            throw;
        }
        var failure = Release(deadline);
        var cleanupFatal = failure is null ? null : FatalException.Find(failure);
        if (cleanupFatal is not null || caller.IsCancellationRequested || (failure is not null && !hasPrimary(result)))
        {
            var abandoned = discard?.Invoke(result);
            if ((cleanupFatal ?? (abandoned is null ? null : FatalException.Find(abandoned))) is { } fatal)
                ExceptionDispatchInfo.Throw(fatal);
            caller.ThrowIfCancellationRequested();
            ExceptionDispatchInfo.Throw(failure!);
        }
        return result;
    }

    private static void ThrowIfFatal(Exception primary, Exception? cleanup)
    {
        if (FatalException.Find(primary) is { } firstFatal) ExceptionDispatchInfo.Throw(firstFatal);
        if (cleanup is not null && FatalException.Find(cleanup) is { } fatal)
            ExceptionDispatchInfo.Throw(fatal);
    }

    private static Exception? Release(IDisposable? resource)
    {
        try { resource?.Dispose(); return null; }
        catch (Exception failure) { return FatalException.Find(failure) ?? new InvalidOperationException("Operation cleanup failed."); }
    }
}
