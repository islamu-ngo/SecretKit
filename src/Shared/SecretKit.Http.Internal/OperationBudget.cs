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
        OperationObservation? previous = CurrentObservation.Value;
        CurrentObservation.Value = observation;
        SecretErrorCode? failureCode = SecretErrorCode.Unknown;
        bool responseDetailLimitExceeded = false;
        OperationTermination termination = OperationTermination.Faulted;
        DispatchEvidence? dispatch = evidence is null ? DispatchEvidence.NotDispatched : null;
        bool evidenceSampled = false;
        Exception? evidenceFatal = null;
        try
        {
            var budget = new OperationBudget(timeout, time, caller, shutdown);
            SecretOutcome<T> result;
            try { result = await ExecuteAsync(budget).ConfigureAwait(false); }
            catch (Exception primary)
            {
                if (DisposeOwned(budget) is { } cleanup && FatalException.Find(primary) is null &&
                    FatalException.Find(cleanup) is { } fatal)
                    ExceptionDispatchInfo.Throw(fatal);
                throw;
            }
            if (DisposeOwned(budget) is { } failure)
            {
                Exception? fatal = FatalException.Find(failure);
                if (result.IsSuccess)
                {
                    // The timer is still part of the operation. Do not publish a value
                    // if teardown failed, but attempt to release its custody first.
                    Exception? valueFailure = DisposeOwned(result.Value is IDisposable owned ? owned : null);
                    ExceptionDispatchInfo.Throw(fatal ?? (valueFailure is null ? null : FatalException.Find(valueFailure)) ?? failure);
                }
                if (fatal is not null) ExceptionDispatchInfo.Throw(fatal);
            }
            SampleEvidence();
            ValidatePublication(result);
            failureCode = result.Error?.Code;
            responseDetailLimitExceeded = result.Error?.ResponseDetailLimitExceeded == true;
            termination = observation.Cancellation ?? OperationTermination.Completed;
            return result;
        }
        catch (Exception primary)
        {
            SampleEvidence();
            if (evidenceFatal is { } fatal && FatalException.Find(primary) is null)
                ExceptionDispatchInfo.Throw(fatal);
            throw;
        }
        finally
        {
            CurrentObservation.Value = previous;
            if (dispatch is { } known)
                observation.Complete(new(failureCode, known, termination, responseDetailLimitExceeded));
        }

        void SampleEvidence()
        {
            if (evidenceSampled || evidence is null) return;
            evidenceSampled = true;
            try { dispatch = evidence(); }
            catch (Exception error) { evidenceFatal = FatalException.Find(error); }
        }

        void ValidatePublication(SecretOutcome<T> result)
        {
            try
            {
                if (evidenceFatal is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                caller.ThrowIfCancellationRequested();
                shutdown.ThrowIfCancellationRequested();
                if (result.IsSuccess && dispatch is null)
                    throw new InvalidOperationException("Operation evidence unavailable.");
            }
            catch (Exception primary)
            {
                if (result.IsSuccess && result.Value is IDisposable owned &&
                    DisposeOwned(owned) is { } cleanup && FatalException.Find(primary) is null &&
                    FatalException.Find(cleanup) is { } fatal)
                    ExceptionDispatchInfo.Throw(fatal);
                throw;
            }
        }

        async ValueTask<SecretOutcome<T>> ExecuteAsync(OperationBudget budget)
        {
            try
            {
                budget.Check();
                var result = await execute(budget).ConfigureAwait(false);
                try
                {
                    caller.ThrowIfCancellationRequested();
                    shutdown.ThrowIfCancellationRequested();
                    if (result.IsSuccess) budget.Check();
                    else
                    {
                        try
                        {
                            if (budget.Expired) observation.ObserveCancellation(OperationTermination.DeadlineExceeded);
                        }
                        catch (Exception error)
                        {
                            // A diagnostic clock fault cannot replace an established rejection.
                            if (FatalException.Find(error) is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                        }
                        caller.ThrowIfCancellationRequested();
                        shutdown.ThrowIfCancellationRequested();
                    }
                }
                catch (Exception primary)
                {
                    // A host clock may throw during validation too. Every unpublished
                    // disposable result remains owned until validation succeeds.
                    if (result.IsSuccess && result.Value is IDisposable owned &&
                        DisposeOwned(owned) is { } cleanup && FatalException.Find(primary) is null &&
                        FatalException.Find(cleanup) is { } fatal)
                        ExceptionDispatchInfo.Throw(fatal);
                    throw;
                }
                return result;
            }
            catch (OperationCanceledException error)
            {
                if (FatalException.Find(error) is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                termination = budget.CancellationTermination();
                OperationTermination canceled = budget.ObserveCancellation();
                SampleEvidence();
                if (evidenceFatal is { } samplingFatal) ExceptionDispatchInfo.Throw(samplingFatal);
                // Missing evidence cannot establish that the operation was never dispatched.
                SecretErrorCode code = ClassifyCancellation(canceled,
                    dispatch is null or DispatchEvidence.PossiblyDispatched);
                return SecretOutcome<T>.Failure(new SecretError(code));
            }
        }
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
