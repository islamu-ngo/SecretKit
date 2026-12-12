using System.Diagnostics;
using System.Diagnostics.Metrics;
using SecretKit.Core;

namespace SecretKit.Telemetry.Internal;

// Keep the telemetry vocabulary stable without carrying a protected error into an observation.
internal static class OperationFailureTags
{
    internal static string Outcome(SecretErrorCode? code) =>
        code is { } failure ? new SecretError(failure).Category.ToString() : "Success";

    internal static string Reason(SecretErrorCode? code, bool responseDetailLimitExceeded = false) =>
        responseDetailLimitExceeded ? "ResponseTooLarge" : code switch
        {
            SecretErrorCode.DeadlineExceeded or SecretErrorCode.DispatchDeadlineExceeded => "DeadlineExceeded",
            SecretErrorCode.TransportFailure or SecretErrorCode.DispatchTransportFailure => "TransportFailure",
            SecretErrorCode.ResponseTooLarge or SecretErrorCode.UncertainResponseTooLarge => "ResponseTooLarge",
            SecretErrorCode.InvalidResponse or SecretErrorCode.UncertainResponse => "InvalidResponse",
            SecretErrorCode.CredentialUnavailable or SecretErrorCode.CredentialExpired => "CredentialUnavailable",
            SecretErrorCode.CollectionLimitExceeded or SecretErrorCode.CollectionResultUnknown or
                SecretErrorCode.CollectionCapacityUnavailable => "CollectionLimitExceeded",
            SecretErrorCode.AuthorityMismatch => "AuthorityMismatch",
            SecretErrorCode.RequestTooLarge => "RequestTooLarge",
            SecretErrorCode.NotFoundOrInaccessible => "NotFoundOrInaccessible",
            SecretErrorCode.ValidationFailed => "ValidationFailed",
            SecretErrorCode.AuthenticationRejected => "AuthenticationRejected",
            SecretErrorCode.PermissionDenied => "PermissionDenied",
            SecretErrorCode.UnsupportedContract => "UnsupportedContract",
            _ => "None"
        };
}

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
    internal readonly record struct Observation(TagList Tags, DateTime StartUtc, TimeSpan Duration, ActivityContext Parent)
    {
        // Keep only trace identity and flags. Vendor state must never enter a deferred
        // observation or reach an ActivityListener's sampling callback.
        public ActivityContext Parent { get; } = new(Parent.TraceId, Parent.SpanId, Parent.TraceFlags);
    }

    internal bool IsObserving => _emitting.Value;

    internal Exception? Emit(TagList tags, DateTime startUtc, TimeSpan duration, ActivityContext parent) =>
        Emit(new Observation(tags, startUtc, duration, parent));

    internal Exception? Emit(Observation record)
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

    private void RunExport(Observation record)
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

    private void ExportIsolated(Observation record)
    {
        _emitting.Value = true;
        try
        {
            // Independent observer entry points cannot suppress each other's
            // instruments, change product outcomes, or mask cancellation.
            try { PublishActivity(record); }
            catch (Exception error) when (FatalException.Find(error) is null) { }

            Instruments? instruments = Volatile.Read(ref _instruments);
            try
            {
                Activity.Current = null;
                if (instruments is null) CreateInstruments(out instruments);
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
            try
            {
                Activity.Current = null;
                instruments?.Operations.Add(1, record.Tags);
            }
            catch (Exception error) when (FatalException.Find(error) is null) { }
            try
            {
                Activity.Current = null;
                instruments?.Duration.Record(record.Duration.TotalSeconds, record.Tags);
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

    private void PublishActivity(Observation record)
    {
        Activity.Current = null;
        ActivitySource? source = Volatile.Read(ref _activities);
        if (source is null)
        {
            var created = new ActivitySource(sourceName);
            source = Interlocked.CompareExchange(location1: ref _activities, value: created, null) ?? created;
            if (!ReferenceEquals(source, created)) created.Dispose();
        }
        Activity.Current = null;
        ActivityContext parent = record.Parent;
        if (parent.TraceId == default)
            parent = new(ActivityTraceId.CreateRandom(), default, ActivityTraceFlags.None);
        Activity? activity = source.CreateActivity(activityName, ActivityKind.Internal,
            parent, record.Tags, idFormat: ActivityIdFormat.W3C);
        if (activity is null) return;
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

    private void CreateInstruments(out Instruments instruments)
    {
        var meter = new Meter(sourceName);
        try
        {
            var created = new Instruments(meter, meter.CreateCounter<long>(counterName),
                meter.CreateHistogram<double>(name: durationName, unit: "s"));
            meter.CreateObservableCounter(counterName + ".diagnostic_failures",
                static () => FatalException.DiagnosticFailures);
            // Retain the winning instruments even if disposing a redundant meter invokes a failing observer.
            instruments = Interlocked.CompareExchange(location1: ref _instruments, value: created, null) ?? created;
            if (!ReferenceEquals(instruments, created)) meter.Dispose();
        }
        catch (Exception error) { DisposeAfterFailure(meter, error); throw; }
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

// Lexical compatibility for domains that can call other operations through host callbacks.
// This collects only completed metadata. The synchronous observer boundary owns no queue.
internal sealed class DiagnosticPublication(SecretKitTelemetry telemetry)
{
    private readonly AsyncLocal<Scope?> _lexical = new();

    internal Scope Defer(Scope? handoff = null) => new(this, _lexical.Value, lexical: true, handoff);

    // Explicit owner handoff: the owner chooses when to publish, without installing an ambient scope.
    internal Scope Hold() => new(this, _lexical.Value, lexical: false);

    internal Exception? Emit(TagList tags, DateTime startUtc, TimeSpan duration, ActivityContext parent, Scope? destination = null)
    {
        if (telemetry.IsObserving) return null;
        var observation = new SecretKitTelemetry.Observation(tags, startUtc, duration, parent);
        return (destination ?? _lexical.Value) is { } scope ? scope.Submit(observation) : telemetry.Emit(observation);
    }

    internal sealed class Scope : IDisposable
    {
        private readonly DiagnosticPublication _owner;
        private readonly Scope? _parent;
        private readonly bool _lexical;
        private readonly Lock _gate = new();
        private List<SecretKitTelemetry.Observation>? _observations = [];
        private Scope? _handoff;

        internal Scope(DiagnosticPublication owner, Scope? parent, bool lexical, Scope? handoff = null)
        {
            _owner = owner;
            _parent = parent;
            _lexical = lexical;
            _handoff = handoff;
            if (lexical) owner._lexical.Value = this;
        }

        internal Exception? Submit(SecretKitTelemetry.Observation observation)
        {
            Scope? destination;
            lock (_gate)
            {
                if (_observations is not null)
                {
                    _observations.Add(observation);
                    return null;
                }
                destination = _handoff ?? _parent;
            }
            return Publish(observation, destination);
        }

        // The disposal boundary has no custody of the result or exception in flight.
        public void Dispose() => Finish();

        internal Exception? Finish(Scope? handoff = null)
        {
            List<SecretKitTelemetry.Observation>? observations;
            lock (_gate)
            {
                observations = _observations;
                if (observations is null) return null;
                _handoff = handoff ?? _handoff;
                _observations = null;
            }
            if (_lexical) _owner._lexical.Value = _parent;
            Exception? first = null;
            foreach (var observation in observations)
            {
                var failure = Publish(observation, _handoff ?? _parent);
                first ??= failure;
            }
            return first;
        }

        private Exception? Publish(SecretKitTelemetry.Observation observation, Scope? destination) =>
            destination is not null ? destination.Submit(observation) : _owner.Publish(observation);
    }

    private Exception? Publish(SecretKitTelemetry.Observation observation) => telemetry.Emit(observation);
}
