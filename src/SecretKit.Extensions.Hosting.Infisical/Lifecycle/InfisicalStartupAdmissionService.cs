using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical.Internal.Diagnostics;
using SecretKit.Infisical;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Lifecycle;

internal sealed class InfisicalStartupAdmissionService(InfisicalRuntimeSession runtime, TimeProvider time,
    ILogger logger) : IHostedLifecycleService, IAsyncDisposable
{
    // Keep host log filters independent of the implementation namespace.
    internal const string LogCategory = "SecretKit.Extensions.Hosting.Infisical.InfisicalStartupAdmissionService";

    private int _stopping;

    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        try { await AdmitAsync(cancellationToken).ConfigureAwait(false); }
        catch (Exception admission)
        {
            // A failed start is not followed by the host's stopped phase. Keep the first
            // failure unless retirement is the only fatal one; its result stays on StopAsync.
            try { await RetireAsync().ConfigureAwait(false); }
            catch (Exception cleanup) when (FatalException.Find(admission) is not null || FatalException.Find(cleanup) is null) { }
            throw;
        }
    }

    private async Task AdmitAsync(CancellationToken cancellationToken)
    {
        var started = HostingDiagnosticStart.Capture(time);
        HostingDiagnosticInterval? interval = null;
        var completed = new HostingCompletion(SecretErrorCode.Unknown,
            HostingTermination.Faulted, HostingLifecycleState.Unknown);
        try
        {
            var outcome = await runtime.EnsureAuthenticatedAsync(cancellationToken).ConfigureAwait(false);
            var code = outcome.Error?.Code;
            completed = new(code, code is SecretErrorCode.DeadlineExceeded or SecretErrorCode.DispatchDeadlineExceeded
                ? HostingTermination.DeadlineExceeded : HostingTermination.Completed,
                outcome.IsSuccess ? HostingLifecycleState.Authenticated : HostingLifecycleState.Unknown,
                outcome.Error?.ResponseDetailLimitExceeded == true);
            interval = started?.Complete(time);
            LogAuthentication(completed);
            _ = outcome.GetValueOrThrow();
        }
        catch (OperationCanceledException)
        {
            completed = completed with
            {
                Termination = cancellationToken.IsCancellationRequested ? HostingTermination.CallerCanceled :
                    Volatile.Read(ref _stopping) != 0 ? HostingTermination.ShutdownCanceled :
                    HostingTermination.DependencyCanceled
            };
            throw;
        }
        finally
        {
            interval ??= started?.Complete(time);
            HostingDiagnostics.Emit(HostingOperation.Admission, completed, interval);
        }
    }

    private void LogAuthentication(HostingCompletion completed)
    {
        try
        {
            if (!logger.IsEnabled(LogLevel.Information)) return;
            string status = OperationFailureTags.Outcome(completed.FailureCode);
            string reason = OperationFailureTags.Reason(completed.FailureCode, completed.ResponseDetailLimitExceeded);
            InfisicalHostingLog.Authentication(logger, status, reason,
                runtime.OpeningAttempt.LoginReceipt?.Evidence ?? DispatchEvidence.NotDispatched);
        }
        catch (Exception) { } // A host logger cannot change authentication evidence or expose its own exception.
    }

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public Task StoppedAsync(CancellationToken cancellationToken) => RetireAsync().WaitAsync(cancellationToken);
    public ValueTask DisposeAsync() => new(RetireAsync());

    private async Task RetireAsync()
    {
        // The runtime owns the latched deadline and result. Only the first caller emits its interval.
        if (Interlocked.Exchange(location1: ref _stopping, value: 1) != 0)
        {
            await runtime.StopAsync().ConfigureAwait(false);
            return;
        }
        var started = HostingDiagnosticStart.Capture(time);
        var completed = new HostingCompletion(SecretErrorCode.Unknown,
            HostingTermination.Faulted, HostingLifecycleState.Stopped);
        try
        {
            await runtime.StopAsync().ConfigureAwait(false);
            completed = completed with { FailureCode = null, Termination = HostingTermination.Completed };
        }
        catch (OperationCanceledException)
        {
            completed = completed with
            {
                Termination = HostingTermination.DependencyCanceled
            };
            throw;
        }
        catch (TimeoutException)
        {
            completed = completed with
            {
                FailureCode = SecretErrorCode.DeadlineExceeded,
                Termination = HostingTermination.DeadlineExceeded
            };
            throw;
        }
        finally
        {
            HostingDiagnostics.Emit(HostingOperation.AdmissionStop, completed, started?.Complete(time));
        }
    }
}
