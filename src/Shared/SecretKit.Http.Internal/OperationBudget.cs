using System.Runtime.ExceptionServices;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Internal;

internal class OperationBudget : IDisposable
{
    private static readonly AsyncLocal<OperationObservation?> CurrentObservation = new();
    private readonly OperationObservation? _observation;
    private readonly CancellationToken _caller;
    private readonly CancellationToken _shutdown;
    private readonly TimeProvider _time;
    private readonly long _started;
    private readonly TimeSpan _timeout;
    private readonly CancellationTokenSource _deadline;
    private readonly CancellationTokenSource _linked;

    internal OperationBudget(TimeSpan timeout, TimeProvider time, CancellationToken caller,
        CancellationToken shutdown = default)
    {
        _observation = CurrentObservation.Value;
        _caller = caller;
        _shutdown = shutdown;
        _time = time;
        _started = time.GetTimestamp();
        _timeout = timeout;
        _deadline = new(timeout, time);
        _linked = CancellationTokenSource.CreateLinkedTokenSource(caller, shutdown, _deadline.Token);
    }

    internal CancellationToken Token => _linked.Token;
    internal bool Expired => _deadline.IsCancellationRequested || _time.GetElapsedTime(_started) >= _timeout;

    internal void Check()
    {
        _caller.ThrowIfCancellationRequested();
        _shutdown.ThrowIfCancellationRequested();
        if (Expired) throw new OperationCanceledException(Token);
    }

    internal SecretErrorCode CancellationCode(bool possiblyDispatched = false) =>
        ClassifyCancellation(ObserveCancellation(), possiblyDispatched);

    private OperationTermination ObserveCancellation()
    {
        OperationTermination termination = CancellationTermination();
        _observation?.ObserveCancellation(termination);
        _caller.ThrowIfCancellationRequested();
        _shutdown.ThrowIfCancellationRequested();
        return termination;
    }

    private static SecretErrorCode ClassifyCancellation(OperationTermination termination, bool possiblyDispatched) =>
        (termination == OperationTermination.DeadlineExceeded, possiblyDispatched) switch
        {
            (true, false) => SecretErrorCode.DeadlineExceeded,
            (true, true) => SecretErrorCode.DispatchDeadlineExceeded,
            (false, false) => SecretErrorCode.TransportFailure,
            (false, true) => SecretErrorCode.DispatchTransportFailure
        };

    internal OperationTermination CancellationTermination() =>
        _caller.IsCancellationRequested ? OperationTermination.CallerCanceled :
        _shutdown.IsCancellationRequested ? OperationTermination.ShutdownCanceled :
        Expired ? OperationTermination.DeadlineExceeded : OperationTermination.DependencyCanceled;

    internal DiagnosticPublication.Scope? CallbackObservations { get; set; }

    public void Dispose()
    {
        _linked.Dispose();
        _deadline.Dispose();
    }

    internal static async ValueTask<SecretOutcome<T>> RunAsync<T>(TimeSpan timeout, TimeProvider time,
        Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute, OperationObservation observation,
        Func<DispatchEvidence>? evidence = null, CancellationToken shutdown = default,
        CancellationToken caller = default) where T : notnull
    {
        var settlement = new Settlement(observation, evidence);
        OperationObservation? previous = CurrentObservation.Value;
        CurrentObservation.Value = observation;
        try
        {
            var budget = new OperationBudget(timeout, time, caller, shutdown);
            var result = await settlement.ExecuteAsync(budget, execute).ConfigureAwait(false);
            settlement.ValidatePublication(result, caller, shutdown);
            return result;
        }
        catch (Exception primary)
        {
            // Sampling is still required on construction and cleanup failures.
            settlement.ObserveFailure(primary);
            throw;
        }
        finally
        {
            CurrentObservation.Value = previous;
            settlement.Complete();
        }
    }

    // One operation owns its evidence sample, including paths that never construct
    // a timer. No operation may inherit a sibling's result or dispatch state.
    private sealed class Settlement(OperationObservation observation, Func<DispatchEvidence>? evidence)
    {
        private SecretErrorCode? _failureCode = SecretErrorCode.Unknown;
        private bool _responseDetailLimitExceeded;
        private OperationTermination _termination = OperationTermination.Faulted;
        private DispatchEvidence? _dispatch = evidence is null ? DispatchEvidence.NotDispatched : null;
        private bool _sampled;
        private Exception? _evidenceFatal;

        internal async ValueTask<SecretOutcome<T>> ExecuteAsync<T>(OperationBudget budget,
            Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute) where T : notnull
        {
            SecretOutcome<T> result;
            try { result = await ExecuteWithinDeadlineAsync(budget, execute).ConfigureAwait(false); }
            catch (Exception primary)
            {
                DisposeAfterFailure(budget, primary);
                throw;
            }
            if (DisposeOwned(budget) is { } failure) RejectFailedCleanup(result, failure);
            return result;
        }

        private async ValueTask<SecretOutcome<T>> ExecuteWithinDeadlineAsync<T>(OperationBudget budget,
            Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute) where T : notnull
        {
            try
            {
                budget.Check();
                var result = await execute(budget).ConfigureAwait(false);
                try { budget.ValidateResult(result.IsSuccess, observation); }
                catch (Exception primary)
                {
                    // The host clock may throw during validation. Custody has not transferred.
                    DisposeAfterFailure(Unpublished(result), primary);
                    throw;
                }
                return result;
            }
            catch (OperationCanceledException error)
            {
                if (FatalException.Find(error) is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                _termination = budget.CancellationTermination();
                OperationTermination canceled = budget.ObserveCancellation();
                SampleEvidence();
                if (_evidenceFatal is { } samplingFatal) ExceptionDispatchInfo.Throw(samplingFatal);
                // Missing evidence cannot establish that the operation was never dispatched.
                var code = ClassifyCancellation(canceled, _dispatch is null or DispatchEvidence.PossiblyDispatched);
                return SecretOutcome<T>.Failure(new SecretError(code));
            }
        }

        internal void ValidatePublication<T>(SecretOutcome<T> result, CancellationToken caller,
            CancellationToken shutdown) where T : notnull
        {
            SampleEvidence();
            try
            {
                if (_evidenceFatal is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                caller.ThrowIfCancellationRequested();
                shutdown.ThrowIfCancellationRequested();
                if (result.IsSuccess && _dispatch is null)
                    throw new InvalidOperationException("Operation evidence unavailable.");
            }
            catch (Exception primary)
            {
                // Publication is the final ownership transfer, after the deadline and evidence retire.
                if (primary is OperationCanceledException canceled)
                {
                    _termination = canceled.CancellationToken == caller
                        ? OperationTermination.CallerCanceled : OperationTermination.ShutdownCanceled;
                    observation.ObserveCancellation(_termination);
                }
                DisposeAfterFailure(Unpublished(result), primary);
                throw;
            }
            _failureCode = result.Error?.Code;
            _responseDetailLimitExceeded = result.Error?.ResponseDetailLimitExceeded == true;
            _termination = observation.Cancellation ?? OperationTermination.Completed;
        }

        internal void ObserveFailure(Exception primary)
        {
            SampleEvidence();
            if (_evidenceFatal is { } fatal && FatalException.Find(primary) is null)
                ExceptionDispatchInfo.Throw(fatal);
        }

        private void SampleEvidence()
        {
            if (_sampled || evidence is null) return;
            _sampled = true;
            try { _dispatch = evidence(); }
            // An ordinary sampling failure leaves dispatch unknown and suppresses publication.
            catch (Exception error) { _evidenceFatal = FatalException.Find(error); }
        }

        internal void Complete()
        {
            if (_dispatch is { } known)
                observation.Complete(new(_failureCode, known, _termination, _responseDetailLimitExceeded));
        }
    }

    private void ValidateResult(bool success, OperationObservation observation)
    {
        _caller.ThrowIfCancellationRequested();
        _shutdown.ThrowIfCancellationRequested();
        if (success)
        {
            Check();
            return;
        }
        try
        {
            if (Expired) observation.ObserveCancellation(OperationTermination.DeadlineExceeded);
        }
        catch (Exception error)
        {
            // A diagnostic clock fault cannot replace an established rejection.
            if (FatalException.Find(error) is { } fatal) ExceptionDispatchInfo.Throw(fatal);
        }
        _caller.ThrowIfCancellationRequested();
        _shutdown.ThrowIfCancellationRequested();
    }

    private static IDisposable? Unpublished<T>(SecretOutcome<T> result) where T : notnull =>
        result.IsSuccess && result.Value is IDisposable owned ? owned : null;

    private static void DisposeAfterFailure(IDisposable? owned, Exception primary)
    {
        if (DisposeOwned(owned) is { } cleanup && FatalException.Find(primary) is null &&
            FatalException.Find(cleanup) is { } fatal)
            ExceptionDispatchInfo.Throw(fatal);
    }

    private static void RejectFailedCleanup<T>(SecretOutcome<T> result, Exception failure) where T : notnull
    {
        Exception? fatal = FatalException.Find(failure);
        if (result.IsSuccess)
        {
            // Timer teardown is part of the operation. Retire a validated value if it fails.
            Exception? valueFailure = DisposeOwned(Unpublished(result));
            ExceptionDispatchInfo.Throw(fatal ?? (valueFailure is null ? null : FatalException.Find(valueFailure)) ?? failure);
        }
        if (fatal is not null) ExceptionDispatchInfo.Throw(fatal);
    }

    // The operation owner decides whether cleanup can replace an established outcome.
    internal static Exception? DisposeOwned(IDisposable? owned)
    {
        try { owned?.Dispose(); return null; }
        catch (Exception error)
        {
            return FatalException.Find(error) ?? new InvalidOperationException("Operation cleanup failed.");
        }
    }
}
