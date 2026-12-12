using System.Diagnostics;
using System.Diagnostics.Metrics;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Core.Tests;

[NotInParallel]
public sealed class SharedTelemetryTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task OnlyTraceIdentityCrossesTheObserverBoundary(bool deferred)
    {
        const string sourceName = "SecretKit.Test.Correlation";
        using var caller = new Activity("caller").SetIdFormat(ActivityIdFormat.W3C).Start();
        caller.AddBaggage(key: "protected", value: "synthetic-baggage");
        caller.TraceStateString = "vendor=synthetic-state";
        ActivityContext parent = new(caller.TraceId, caller.SpanId, caller.ActivityTraceFlags,
            caller.TraceStateString, isRemote: deferred);
        bool exposed = false;
        bool sampled = false;
        bool stopped = false;
        int measurements = 0;
        using var activities = new ActivityListener
        {
            ShouldListenTo = source => source.Name == sourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> options) =>
            {
                exposed |= Activity.Current is not null || options.Parent.TraceState is not null || options.Parent.IsRemote;
                sampled = options.Parent.TraceId == parent.TraceId && options.Parent.SpanId == parent.SpanId &&
                    options.Parent.TraceFlags == parent.TraceFlags;
                return ActivitySamplingResult.AllData;
            },
            ActivityStopped = activity =>
            {
                exposed |= activity.TraceStateString is not null || activity.Baggage.Any();
                stopped = activity.TraceId == parent.TraceId && activity.ParentSpanId == parent.SpanId;
            }
        };
        ActivitySource.AddActivityListener(activities);
        using var metrics = new MeterListener();
        metrics.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == sourceName && !instrument.IsObservable)
                listener.EnableMeasurementEvents(instrument);
        };
        metrics.SetMeasurementEventCallback<long>(Observe);
        metrics.SetMeasurementEventCallback<double>(Observe);
        metrics.Start();

        var telemetry = new SecretKitTelemetry(sourceName, activityName: "test.operation", counterName: "test.operations", durationName: "test.duration");
        var publication = new DiagnosticPublication(telemetry);
        using (var scope = deferred ? publication.Defer() : null)
        {
            publication.Emit(new TagList { { "operation", "Read" } }, DateTime.UtcNow, TimeSpan.FromTicks(1), parent);
            if (deferred) await Assert.That(sampled || stopped || measurements != 0).IsFalse();
        }

        await Assert.That(sampled && stopped).IsTrue();
        await Assert.That(measurements).IsEqualTo(2);
        await Assert.That(exposed).IsFalse();
        await Assert.That(ReferenceEquals(Activity.Current, caller) && caller.TraceStateString == parent.TraceState &&
            caller.GetBaggageItem("protected") == "synthetic-baggage").IsTrue();

        void Observe<T>(Instrument instrument, T value, ReadOnlySpan<KeyValuePair<string, object?>> tags, object? state)
            where T : struct
        {
            measurements++;
            exposed |= Activity.Current is not null || tags.Length != 1 ||
                tags[0].Key != "operation" || tags[0].Value is not "Read";
        }
    }

    [Test]
    public async Task ThrowingAmbientChangeObserverCannotEscapeOrReplaceCallerContext()
    {
        using var parent = new Activity("caller").Start();
        var telemetry = new SecretKitTelemetry(sourceName: "SecretKit.Test", activityName: "test.operation", counterName: "test.operations", durationName: "test.duration");
        EventHandler<ActivityChangedEventArgs> observer = (_, change) =>
        {
            if (ReferenceEquals(change.Current, parent))
                throw new InvalidOperationException("observer-canary");
        };
        Exception? failure = null;
        Activity.CurrentChanged += observer;
        try
        {
            telemetry.Emit(new TagList { { "operation", "Read" } }, DateTime.UtcNow,
                TimeSpan.FromTicks(1), parent.Context);
        }
        catch (Exception error) { failure = error; }
        finally { Activity.CurrentChanged -= observer; }

        await Assert.That(failure).IsNull();
        await Assert.That(ReferenceEquals(Activity.Current, parent)).IsTrue();
    }
}
