using System.Diagnostics;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical;

/// <summary>Controls deferred export of completed Infisical runtime diagnostics.</summary>
public static class InfisicalDiagnostics
{
    private static readonly SecretKitTelemetry Telemetry = new(sourceName: "SecretKit.Infisical",
        activityName: "infisical.operation", counterName: "infisical.operations", durationName: "infisical.duration");
    private static readonly DiagnosticPublication Publication = new(Telemetry);

    internal static OperationDiagnosticStart? Capture(TimeProvider time) => OperationTiming.Capture(time);
    internal static OperationDiagnosticInterval? Complete(OperationDiagnosticStart? start, TimeProvider time,
        out Exception? fatal) => OperationTiming.Complete(start, time, out fatal);

    /// <summary>Defers completed runtime observations until the returned scope is disposed.</summary>
    /// <remarks>Use a lexical scope while composing runtime calls into a larger operation.
    /// Disposal exports only material-free completed metadata and never changes operation results.
    /// It grants no provider authority and starts no work.</remarks>
    public static IDisposable Defer() => Publication.Defer();

    // Only opaque host callbacks may inherit a lexical capture; it hands off to the operation owner.
    internal static async ValueTask<T> InvokeHostAsync<T>(OperationBudget budget, Func<ValueTask<T>> invoke)
        => await InvokeHostAsync(budget.CallbackObservations, invoke).ConfigureAwait(false);

    internal static async ValueTask<T> InvokeHostAsync<T>(DiagnosticPublication.Scope? destination, Func<ValueTask<T>> invoke)
    {
        using var capture = CaptureHostCallbacks(destination);
        return await invoke().ConfigureAwait(false);
    }

    // For transport, bound capture to response ingress and custody (including disposal).
    internal static IDisposable? CaptureHostCallbacks(DiagnosticPublication.Scope? destination) =>
        destination is not null ? Publication.Defer(destination) : null;

    internal static DiagnosticPublication.Scope HoldPublication() => Publication.Hold();

    /// <summary>Number of fatal completion-clock or export failures observed by runtime diagnostics.</summary>
    /// <remarks>Includes failures during cancellation, deferred export and after shared settlement,
    /// when diagnostics cannot replace the established result. No exception or request data is retained.</remarks>
    public static long FatalDiagnosticFailures => FatalException.DiagnosticFailures;

    internal static Exception? Emit(InfisicalOperation operation, OperationCompletion completion,
        OperationDiagnosticInterval? interval, DiagnosticPublication.Scope? destination = null)
    {
        if (interval is not { } measured) return null;
        TagList tags = new()
        {
            { "operation", operation.ToString() }, { "outcome", completion.OutcomeTag },
            { "reason", operation == InfisicalOperation.Renewal ? completion.Termination switch
                {
                    OperationTermination.DeadlineExceeded => OperationFailureTags.Reason(SecretErrorCode.DeadlineExceeded),
                    OperationTermination.DependencyCanceled => OperationFailureTags.Reason(SecretErrorCode.TransportFailure),
                    _ => completion.ReasonTag
                } : completion.ReasonTag }, { "dispatch", completion.Dispatch.ToString() },
            { "termination", completion.Termination.ToString() }
        };
        return Publication.Emit(tags, measured.StartUtc, measured.Duration, measured.Parent, destination);
    }
}
