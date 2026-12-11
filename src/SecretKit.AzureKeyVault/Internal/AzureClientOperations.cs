using System.Runtime.ExceptionServices;
using SecretKit.Core;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureClientOperations(AzureClientLifetime lifetime, TimeProvider _time, TimeSpan? _operationTimeout)
{
    private sealed class AzureBudget(TimeSpan timeout, TimeProvider time, CancellationToken caller) : OperationBudget(timeout, time, caller)
    {
        internal void CheckPublication<T>(SecretOutcome<T> result) where T : notnull
        {
            if (!result.IsSuccess) return;
            try { Check(); }
            catch (Exception primary)
            {
                ThrowLaterFatal(primary, DisposeOwned(result.Value as IDisposable));
                throw;
            }
        }
    }

    internal async ValueTask<SecretOutcome<T>> RunAsync<T>(AzureDiagnosticOperation operation,
        Func<CancellationToken, ValueTask<SecretOutcome<T>>> execute, MutationReceipt? receipt, CancellationToken caller) where T : notnull
    {
        var admission = lifetime.Enter();
        AzureBudget? budget = null;
        using var observation = new AzureDiagnostics.Observation(operation, _time, caller, receipt);
        SecretOutcome<T> result;
        try
        {
            if (_operationTimeout is { } timeout) budget = new AzureBudget(timeout, _time, caller);
            try
            {
                result = await execute(budget?.Token ?? caller).ConfigureAwait(false);
                budget?.CheckPublication(result);
            }
            catch (OperationCanceledException error) when (FatalException.Find(error) is null && !caller.IsCancellationRequested && budget?.Expired == true)
            {
                observation.Cancel(deadline: true);
                result = SecretOutcome<T>.Failure(new SecretError(budget.CancellationCode(receipt?.Evidence == DispatchEvidence.PossiblyDispatched)));
            }
            catch (OperationCanceledException error) when (FatalException.Find(error) is null)
            {
                observation.Cancel();
                throw new OperationCanceledException(caller);
            }
        }
        catch (Exception primary)
        {
            var secondary = Retire(budget, admission);
            if (FatalException.Find(primary) is { } firstFatal) ExceptionDispatchInfo.Throw(firstFatal);
            ThrowLaterFatal(primary, secondary);
            throw;
        }

        var cleanup = Retire(budget, admission);
        var fatal = cleanup is null ? null : FatalException.Find(cleanup);
        if (fatal is not null || caller.IsCancellationRequested || (cleanup is not null && result.IsSuccess))
        {
            var abandoned = result.IsSuccess ? OperationBudget.DisposeOwned(result.Value as IDisposable) : null;
            if ((fatal ?? (abandoned is null ? null : FatalException.Find(abandoned))) is { } terminal)
                ExceptionDispatchInfo.Throw(terminal);
            if (caller.IsCancellationRequested)
            {
                observation.Cancel();
                caller.ThrowIfCancellationRequested();
            }
            ExceptionDispatchInfo.Throw(cleanup!);
        }
        return observation.Record(result);
    }

    private static Exception? Retire(OperationBudget? budget, IDisposable admission)
    {
        var first = OperationBudget.DisposeOwned(budget);
        var second = OperationBudget.DisposeOwned(admission);
        return first is null ? second : FatalException.Find(first) ?? (second is null ? null : FatalException.Find(second)) ?? first;
    }

    private static void ThrowLaterFatal(Exception primary, Exception? cleanup)
    {
        if (FatalException.Find(primary) is null && cleanup is not null && FatalException.Find(cleanup) is { } fatal)
            ExceptionDispatchInfo.Throw(fatal);
    }
}
