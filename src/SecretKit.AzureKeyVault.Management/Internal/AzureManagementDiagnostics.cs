using System.Diagnostics;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.AzureKeyVault.Management.Internal;

internal enum AzureDiagnosticOperation
{
    AdministrativeRead, AdministrativeInventory, AdministrativeMutation, NameAvailability, Audit, AuditBatch, StatusCheck
}
internal enum AzureDiagnosticTermination
{
    Completed, CallerCanceled, ShutdownCanceled, DeadlineExceeded, DependencyCanceled, Faulted
}
internal readonly record struct AzureDiagnosticInterval(DateTime StartUtc, TimeSpan Duration, ActivityContext Parent);


internal static class AzureManagementDiagnostics
{
    private static readonly SecretKitTelemetry Telemetry = new("SecretKit.AzureKeyVault.Management",
        "azure.management.operation", "azure.management.operations", "azure.management.duration");

    internal static void Emit(string operation, SecretErrorCode? failureCode, DispatchEvidence dispatch,
        AzureDiagnosticTermination termination, bool detailOverflow, bool pending,
        AzureDiagnosticInterval interval)
    {
        TagList tags = new()
        {
            { "operation", operation }, { "outcome", pending ? "Pending" : OperationFailureTags.Outcome(failureCode) },
            { "reason", termination == AzureDiagnosticTermination.DeadlineExceeded
                ? "DeadlineExceeded" : OperationFailureTags.Reason(failureCode, detailOverflow) }, { "dispatch", dispatch.ToString() },
            { "termination", termination.ToString() }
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
        private readonly ManagementReceipt? _receipt;
        private SecretErrorCode? _failureCode = SecretErrorCode.Unknown;
        private bool _detailOverflow;
        private bool _pending;
        private AzureDiagnosticTermination _termination;
        private bool _settled;

        internal Observation(AzureDiagnosticOperation operation, TimeProvider time, CancellationToken caller, ManagementReceipt? receipt = null)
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
        internal SecretOutcome<NativeProvisioningState> RecordPending(SecretOutcome<NativeProvisioningState> result)
        {
            _pending = true;
            return Record(result);
        }
        internal void Record(SecretErrorCode? failureCode)
        {
            _failureCode = failureCode;
            _settled = true;
        }

        internal ManagementInventory<T> Record<T>(ManagementInventory<T> result) where T : notnull
        {
            Record(result.Error?.Code);
            _detailOverflow = result.Error?.ResponseDetailLimitExceeded == true;
            return result;
        }
        internal AuditQueryResult Record(AuditQueryResult result)
        {
            Record(result.Error?.Code);
            _detailOverflow = result.Error?.ResponseDetailLimitExceeded == true;
            return result;
        }

        internal void Cancel(bool deadline = false)
        {
            _termination = _caller.IsCancellationRequested ? AzureDiagnosticTermination.CallerCanceled :
                deadline ? AzureDiagnosticTermination.DeadlineExceeded : AzureDiagnosticTermination.DependencyCanceled;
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
            var termination = !_settled && _termination == AzureDiagnosticTermination.Completed
                ? _caller.IsCancellationRequested ? AzureDiagnosticTermination.CallerCanceled : AzureDiagnosticTermination.Faulted
                : _termination;
            AzureManagementDiagnostics.Emit(_operation.ToString(),
                _failureCode, _receipt?.Evidence ?? DispatchEvidence.NotDispatched, termination, _detailOverflow, _pending,
                new(_utc, duration, _parent));
        }
    }
}
