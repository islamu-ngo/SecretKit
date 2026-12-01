using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace SecretKit.Telemetry.Internal;

internal static class FatalException
{
    private static long _diagnosticFailures;
    internal static long DiagnosticFailures => Interlocked.Read(ref _diagnosticFailures);
    internal static void RecordDiagnosticFailure() => Interlocked.Increment(ref _diagnosticFailures);

    internal static Exception? Find(Exception error)
    {
        if (error is OutOfMemoryException or AccessViolationException or StackOverflowException) return error;
        if (error is AggregateException aggregate)
            foreach (var cause in aggregate.InnerExceptions)
                if (Find(cause) is { } fatal) return fatal;
        if (error.InnerException is { } inner) return Find(inner);
        return null;
    }
}

// Each domain retains its source and closed tag vocabulary. Only completed,
// material-free metadata crosses this observer boundary.
internal sealed class SecretKitTelemetry(string sourceName, string activityName, string counterName, string durationName)
{
    private ActivitySource? _activities;
    private Instruments? _instruments;
    private sealed record Instruments(Meter Meter, Counter<long> Operations, Histogram<double> Duration);
    private readonly AsyncLocal<bool> _emitting = new();
    private readonly AsyncLocal<Scope?> _deferred = new();
    internal readonly record struct Record(TagList Tags, DateTime StartUtc, TimeSpan Duration, ActivityContext Parent);

    internal Scope Defer()
    {
        var scope = new Scope(this, _deferred.Value);
        _deferred.Value = scope;
        return scope;
    }

    // Detach before invoking observers. Children carrying a closed lexical
    // scope forward to its parent, including when that parent has also closed.
    internal sealed class Scope(SecretKitTelemetry owner, Scope? parent) : IDisposable
    {
        private readonly Lock _gate = new();
        private List<Record>? _records = [];

        internal Exception? Submit(Record record)
        {
            lock (_gate)
            {
                if (_records is not null)
                {
                    _records.Add(record);
                    return null;
                }
            }
            return parent is not null ? parent.Submit(record) : owner.Export(record);
        }

        // A lexical Dispose has no custody of the result or exception in flight.
        // Only an owner still holding its unpublished result may propagate this fault.
        public void Dispose() => Finish();

        internal Exception? Finish()
        {
            List<Record>? records;
            lock (_gate) { records = _records; _records = null; }
            if (records is null) return null;
            owner._deferred.Value = parent;
            Exception? first = null;
            foreach (Record record in records)
            {
                var failure = parent is not null ? parent.Submit(record) : owner.Export(record);
                first ??= failure;
            }
            return first;
        }
    }

    internal void Emit(TagList tags, DateTime startUtc, TimeSpan duration, ActivityContext parent)
    {
        if (_emitting.Value) return;
        var record = new Record(tags, startUtc, duration, parent);
        if (_deferred.Value is { } scope) scope.Submit(record);
        else Export(record);
    }

    private Exception? Export(Record record)
    {
        if (_emitting.Value) return null;
        try { RunExport(record); }
        catch (Exception error) when (FatalException.Find(error) is { } fatal)
        {
            FatalException.RecordDiagnosticFailure();
            return fatal;
        }
        return null;
    }

    private void RunExport(Record record)
    {
        // Restoring Activity.Current via its setter cannot restore a parent
        // stopped by host code. Run callbacks in a copied ExecutionContext so
        // AsyncLocal changes (including reentrant operations) cannot escape.
        bool suppressed = ExecutionContext.IsFlowSuppressed();
        if (suppressed) ExecutionContext.RestoreFlow();
        ExecutionContext context;
        try { context = ExecutionContext.Capture()!; }
        finally { if (suppressed) ExecutionContext.SuppressFlow(); }
        ExecutionContext.Run(context, _ =>
        {
            if (suppressed)
            {
                using var flow = ExecutionContext.SuppressFlow();
                ExportIsolated(record);
            }
            else ExportIsolated(record);
        }, null);
    }

    private void ExportIsolated(Record record)
    {
        _emitting.Value = true;
        try
        {
            TagList tags = record.Tags;
            // Independent observer entry points cannot suppress each other's
            // instruments, change product outcomes, or mask cancellation.
            try
            {
                Activity.Current = null;
                ActivitySource? source = Volatile.Read(ref _activities);
                if (source is null)
                {
                    var created = new ActivitySource(sourceName);
                    source = Interlocked.CompareExchange(ref _activities, created, null) ?? created;
                    if (!ReferenceEquals(source, created)) created.Dispose();
                }
                Activity.Current = null;
                ActivityContext parent = record.Parent;
                if (parent.TraceId == default)
                    parent = new(ActivityTraceId.CreateRandom(), default, ActivityTraceFlags.None);
                Activity? activity = source.CreateActivity(activityName, ActivityKind.Internal,
                    parent, tags, idFormat: ActivityIdFormat.W3C);
                if (activity is not null)
                {
                    try
                    {
                        activity.SetStartTime(record.StartUtc);
                        activity.SetEndTime(record.StartUtc + record.Duration);
                        Activity.Current = null;
                        activity.Start();
                    }
                    catch (Exception error)
                    {
                        DisposeAfterFailure(activity, error);
                        throw;
                    }
                    activity.Dispose();
                }
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
            Instruments? instruments = Volatile.Read(ref _instruments);
            try
            {
                Activity.Current = null;
                if (instruments is null)
                {
                    var meter = new Meter(sourceName);
                    try
                    {
                        var created = new Instruments(meter, meter.CreateCounter<long>(counterName),
                            meter.CreateHistogram<double>(durationName, "s"));
                        meter.CreateObservableCounter(counterName + ".diagnostic_failures",
                            static () => FatalException.DiagnosticFailures);
                        instruments = Interlocked.CompareExchange(ref _instruments, created, null) ?? created;
                        if (!ReferenceEquals(instruments, created)) meter.Dispose();
                    }
                    catch (Exception error) { DisposeAfterFailure(meter, error); throw; }
                }
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
            try
            {
                Activity.Current = null;
                instruments?.Operations.Add(1, tags);
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
            try
            {
                Activity.Current = null;
                instruments?.Duration.Record(record.Duration.TotalSeconds, tags);
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
        }
        finally
        {
            // ExecutionContext.Run restores the caller context. Assigning
            // Activity.Current here would invoke untrusted change observers
            // outside the guarded export boundaries.
            _emitting.Value = false;
        }
    }

    // Disposing an activity or meter can invoke another host observer.
    private static void DisposeAfterFailure(IDisposable resource, Exception primary)
    {
        try { resource.Dispose(); }
        catch (Exception secondary) when (FatalException.Find(primary) is not null)
        {
            if (FatalException.Find(secondary) is not null) FatalException.RecordDiagnosticFailure();
        }
    }
}
