using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault;

internal sealed class AzureClientOperations(AzureClientLifetime lifetime, TimeProvider _time, TimeSpan? _operationTimeout)
{
    private sealed class AzureBudget(TimeSpan timeout, TimeProvider time, CancellationToken caller) : OperationBudget(timeout, time, caller)
    {
        // A deadline racing publication must not leak an independently owned read or backup.
        internal void CheckPublication<T>(SecretOutcome<T> result) where T : notnull
        {
            if (!result.IsSuccess) return;
            try { Check(); }
            catch { (result.Value as IDisposable)?.Dispose(); throw; }
        }
    }

    internal async ValueTask<SecretOutcome<T>> RunAsync<T>(AzureDiagnosticOperation operation,
        Func<CancellationToken, ValueTask<SecretOutcome<T>>> execute, MutationReceipt? receipt, CancellationToken caller) where T : notnull
    {
        using var admission = lifetime.Enter();
        using var observation = new AzureDiagnostics.Observation(operation, _time, caller, receipt);
        using var budget = _operationTimeout is { } timeout ? new AzureBudget(timeout, _time, caller) : null;
        try
        {
            var result = await execute(budget?.Token ?? caller).ConfigureAwait(false);
            budget?.CheckPublication(result);
            return observation.Record(result);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested && budget?.Expired == true)
        {
            observation.Cancel(deadline: true);
            return observation.Record(SecretOutcome<T>.Failure(receipt?.Evidence == DispatchEvidence.PossiblyDispatched
                ? SecretStatus.Unknown : SecretStatus.Unavailable, reason: SecretFailureReason.DeadlineExceeded));
        }
        catch (OperationCanceledException)
        {
            observation.Cancel();
            throw new OperationCanceledException(caller);
        }
    }
}
