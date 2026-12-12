using System.Diagnostics;
using SecretKit.Core;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal enum AzureDiagnosticOperation
{
    Read, Inventory, SetSecret, NativeRead, NativeInventory, NativeMutation, LifecycleCheck, Backup
}
internal readonly record struct AzureDiagnosticInterval(DateTime StartUtc, TimeSpan Duration, ActivityContext Parent);


internal static class AzureDiagnostics
{
    private static readonly SecretKitTelemetry Telemetry = new(sourceName: "SecretKit.AzureKeyVault",
        activityName: "azure.operation", counterName: "azure.operations", durationName: "azure.duration");

    private static void Emit(AzureDiagnosticOperation operation, OperationCompletion completion,
        AzureDiagnosticInterval interval)
    {
        TagList tags = new()
        {
            { "operation", operation.ToString() }, { "outcome", completion.OutcomeTag },
            { "reason", completion.Termination == OperationTermination.DeadlineExceeded
                ? "DeadlineExceeded" : completion.ReasonTag }, { "dispatch", completion.Dispatch.ToString() },
            { "termination", completion.Termination.ToString() }
        };
        Telemetry.Emit(tags, interval.StartUtc, interval.Duration, interval.Parent);
    }

    internal sealed class Observation : IDisposable
    {
        private readonly AzureDiagnosticOperation _operation;
        private readonly TimeProvider _time;
        private readonly CancellationToken _caller;
        private readonly DateTime _utc;
        private readonly long _timestamp;
        private readonly ActivityContext _parent;
        private readonly bool _timed;
        private readonly SecretKit.Core.MutationReceipt? _receipt;
        private SecretErrorCode? _failureCode = SecretErrorCode.Unknown;
        private bool _detailOverflow;
        private OperationTermination _termination;
        private bool _settled;

        internal Observation(AzureDiagnosticOperation operation, TimeProvider time, CancellationToken caller, SecretKit.Core.MutationReceipt? receipt = null)
        {
            _operation = operation;
            _time = time;
            _caller = caller;
            _receipt = receipt;
            try
            {
                _utc = time.GetUtcNow().UtcDateTime;
                _timestamp = time.GetTimestamp();
                ActivityContext context = Activity.Current?.Context ?? default;
                _parent = new(context.TraceId, context.SpanId, context.TraceFlags);
                _timed = true;
            }
            catch (Exception) { }
        }

        internal SecretKit.Core.SecretOutcome<T> Record<T>(SecretKit.Core.SecretOutcome<T> result) where T : notnull
        {
            _failureCode = result.Error?.Code;
            _detailOverflow = result.Error?.ResponseDetailLimitExceeded == true;
            _settled = true;
            return result;
        }

        internal void Cancel(bool deadline = false)
        {
            _termination = _caller.IsCancellationRequested ? OperationTermination.CallerCanceled :
                deadline ? OperationTermination.DeadlineExceeded : OperationTermination.DependencyCanceled;
        }
        public void Dispose()
        {
            if (!_timed) return;
            TimeSpan duration;
            try { duration = _time.GetElapsedTime(_timestamp); }
            catch (Exception) { return; }
            // Activity's zero/subtick interval is one tick (100 ns). Freeze this
            // same floor for both the completed span and histogram, before listeners.
            if (duration < TimeSpan.FromTicks(1)) duration = TimeSpan.FromTicks(1);
            var termination = !_settled && _termination == OperationTermination.Completed
                ? _caller.IsCancellationRequested ? OperationTermination.CallerCanceled : OperationTermination.Faulted
                : _termination;
            AzureDiagnostics.Emit(_operation,
                new(_failureCode, _receipt?.Evidence ?? DispatchEvidence.NotDispatched, termination, _detailOverflow),
                new(_utc, duration, _parent));
        }
    }
}
