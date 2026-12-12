using System.Diagnostics;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration.Internal.Generations;

internal enum ConfigurationOperation { Collection, Publication, Retirement }
internal enum ConfigurationTermination { Completed, CallerCanceled, DeadlineExceeded, DependencyCanceled, Faulted }
internal enum ConfigurationState { Published, Rejected, Validated, Superseded, Fresh, Stale, DeadlineElapsed, Retired, RetirementFailed }

internal sealed class ConfigurationCollectionObservation
{
    internal ConfigurationTermination Termination { get; set; }
}

internal readonly record struct ConfigurationDiagnosticStart(DateTime Utc, long Timestamp, ActivityContext Parent);
internal readonly record struct ConfigurationDiagnosticInterval(DateTime Utc, TimeSpan Duration, ActivityContext Parent);

internal static class ConfigurationDiagnostics
{
    private static readonly DiagnosticPublication Publication = new(new(sourceName: "SecretKit.Extensions.Configuration",
        activityName: "configuration.operation", counterName: "configuration.operations", durationName: "configuration.duration"));

    internal static ConfigurationDiagnosticStart? Capture(TimeProvider time)
    {
        try
        {
            ActivityContext parent = Activity.Current?.Context ?? default;
            return new(time.GetUtcNow().UtcDateTime, time.GetTimestamp(),
                new(parent.TraceId, parent.SpanId, parent.TraceFlags));
        }
        catch (Exception) { return null; }
    }

    internal static ConfigurationDiagnosticInterval? Complete(ConfigurationDiagnosticStart? start, TimeProvider time)
    {
        if (start is not { } captured) return null;
        try
        {
            TimeSpan duration = time.GetElapsedTime(captured.Timestamp);
            return new(captured.Utc, duration < TimeSpan.FromTicks(1) ? TimeSpan.FromTicks(1) : duration, captured.Parent);
        }
        catch (Exception) { return null; }
    }

    internal static DiagnosticPublication.Scope Hold() => Publication.Hold();

    internal static async ValueTask<T> InvokeHostAsync<T>(DiagnosticPublication.Scope destination, Func<ValueTask<T>> invoke)
    {
        using var capture = Publication.Defer(destination);
        return await invoke().ConfigureAwait(false);
    }

    internal static async ValueTask DisposeHostAsync(DiagnosticPublication.Scope destination, IAsyncDisposable client)
    {
        using var capture = Publication.Defer(destination);
        await client.DisposeAsync().ConfigureAwait(false);
    }

    internal static void Emit(ConfigurationOperation operation, SecretErrorCode? failureCode, bool detailLimitExceeded,
        ConfigurationTermination termination, ConfigurationState state, ConfigurationDiagnosticInterval? interval, DiagnosticPublication.Scope? destination = null)
    {
        if (interval is not { } measured) return;
        TagList tags = new()
        {
            { "operation", operation.ToString() }, { "outcome", OperationFailureTags.Outcome(failureCode) },
            { "reason", OperationFailureTags.Reason(failureCode, detailLimitExceeded) }, { "termination", termination.ToString() },
            { "state", state.ToString() }
        };
        Publication.Emit(tags, measured.Utc, measured.Duration, measured.Parent, destination);
    }
}
