using System.Diagnostics;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Internal;

internal enum OperationTermination
{
    Completed, CallerCanceled, ShutdownCanceled, DeadlineExceeded, DependencyCanceled, Faulted
}

internal readonly record struct OperationCompletion(SecretErrorCode? FailureCode,
    DispatchEvidence Dispatch, OperationTermination Termination, bool ResponseDetailLimitExceeded = false)
{
    internal string OutcomeTag => OperationFailureTags.Outcome(FailureCode);
    internal string ReasonTag => OperationFailureTags.Reason(FailureCode, ResponseDetailLimitExceeded);
}

internal sealed class OperationObservation
{
    internal OperationCompletion? Completion { get; private set; }
    internal OperationTermination? Cancellation { get; private set; }
    internal void ObserveCancellation(OperationTermination termination) => Cancellation = termination;
    internal void Complete(OperationCompletion completion) => Completion = completion;
}

internal readonly record struct OperationDiagnosticStart(DateTime Utc, long Timestamp, ActivityContext Parent);
internal readonly record struct OperationDiagnosticInterval(DateTime StartUtc, TimeSpan Duration, ActivityContext Parent);

internal static class OperationTiming
{
    // Host clocks supply optional diagnostic evidence. Ignore ordinary clock faults without
    // inventing timings. Completion reports fatal faults to the owner after cleanup.
    internal static OperationDiagnosticStart? Capture(TimeProvider time)
    {
        try
        {
            ActivityContext context = Activity.Current?.Context ?? default;
            return new(time.GetUtcNow().UtcDateTime, time.GetTimestamp(),
                new(context.TraceId, context.SpanId, context.TraceFlags));
        }
        catch (Exception error) when (FatalException.Find(error) is null) { return null; }
    }

    internal static OperationDiagnosticInterval? Complete(OperationDiagnosticStart? start, TimeProvider time,
        out Exception? fatal)
    {
        fatal = null;
        if (start is not { } captured) return null;
        try
        {
            TimeSpan elapsed = time.GetElapsedTime(captured.Timestamp);
            // Activity represents zero/subtick intervals as one tick (100 ns).
            // Apply that floor once, before callbacks, to both span and histogram.
            return new(captured.Utc, elapsed < TimeSpan.FromTicks(1) ? TimeSpan.FromTicks(1) : elapsed, captured.Parent);
        }
        catch (Exception error)
        {
            fatal = FatalException.Find(error);
            if (fatal is not null) FatalException.RecordDiagnosticFailure();
            return null;
        }
    }

    // Non-owning export can report the fatal but cannot replace the result on unwind.
    internal static OperationDiagnosticInterval? Complete(OperationDiagnosticStart? start, TimeProvider time) =>
        Complete(start, time, out _);
}
