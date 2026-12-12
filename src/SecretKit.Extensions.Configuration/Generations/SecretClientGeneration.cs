using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration.Internal.Generations;

internal sealed class SecretClientGeneration<TClient>(
    TClient client, long revision, DateTimeOffset collectedAt,
    DateTimeOffset deadline, TimeProvider time, Action<SecretClientGeneration<TClient>, Exception?> retired)
    where TClient : class, IAsyncDisposable
{
    private readonly GenerationPins _pins = new();
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task Completion => _completion.Task;
    internal void FinishRetirement(Exception? failure)
    {
        if (failure is null) _completion.TrySetResult();
        else _completion.TrySetException(failure);
    }
    internal TClient Client { get; } = client;
    internal long Revision { get; } = revision;
    internal DateTimeOffset CollectedAt { get; } = collectedAt;
    internal DateTimeOffset Deadline { get; } = deadline;
    internal TimeProvider Time { get; } = time;
    internal void AddReference() => _pins.Retain();
    internal ValueTask ReleaseAsync(DiagnosticPublication.Scope destination)
    {
        return _pins.ReleaseLast() ? CompleteAsync(destination) : ValueTask.CompletedTask;
    }

    private async ValueTask CompleteAsync(DiagnosticPublication.Scope destination)
    {
        using var diagnostics = ConfigurationDiagnostics.Hold();
        var started = ConfigurationDiagnostics.Capture(Time);
        Exception? failure = null;
        var termination = ConfigurationTermination.Completed;
        try { await ConfigurationDiagnostics.DisposeHostAsync(diagnostics, Client).ConfigureAwait(false); }
        catch (Exception error)
        {
            var fatal = FatalException.Find(error);
            failure = fatal ?? new InvalidOperationException("Application client retirement failed.");
            termination = fatal is null && error is OperationCanceledException
                ? ConfigurationTermination.DependencyCanceled : ConfigurationTermination.Faulted;
        }
        retired(this, failure);
        var interval = ConfigurationDiagnostics.Complete(started, Time);
        try { await _completion.Task.ConfigureAwait(false); }
        finally
        {
            ConfigurationDiagnostics.Emit(ConfigurationOperation.Retirement,
                failure is not null ? SecretErrorCode.Unknown : null, detailLimitExceeded: false, termination,
                failure is not null ? ConfigurationState.RetirementFailed : ConfigurationState.Retired, interval, diagnostics);
            diagnostics.Finish(destination);
        }
    }
}
