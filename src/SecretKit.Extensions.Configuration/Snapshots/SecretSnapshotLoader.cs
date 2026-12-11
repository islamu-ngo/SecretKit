using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;
using SecretKit.Extensions.Configuration.Internal.Snapshots;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration;

/// <summary>
/// Caller-driven bounded asynchronous collection. No worker, refresh, activation or stale-use
/// policy is installed. Readers remain borrowed and must cooperate with cancellation.
/// </summary>
public sealed class SecretSnapshotLoader : IDisposable
{
    private readonly SnapshotRefreshScheduler _scheduler;
    private readonly SnapshotPublisher _publisher;
    private readonly TimeProvider _time;

    /// <summary>Freezes bounded nonempty selections and unique ordinal consumer keys without I/O.</summary>
    /// <remarks>Timeout begins after serialized admission. Readers are borrowed.</remarks>
    /// <exception cref="ArgumentException">Selections are empty, exceed the limit, or contain duplicate keys.</exception>
    public SecretSnapshotLoader(IEnumerable<SecretSelection> selections, TimeProvider? timeProvider = null,
        SecretCollectionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(selections);
        options ??= new SecretCollectionOptions();
        var entries = new List<SecretSelection>();
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (SecretSelection selection in selections)
        {
            if (entries.Count == options.MaximumSelections)
                throw new ArgumentException("Selection count exceeds the collection limit.");
            ArgumentNullException.ThrowIfNull(selection);
            if (!keys.Add(selection.ConsumerKey))
                throw new ArgumentException("Consumer keys must be unique.");
            entries.Add(selection);
        }
        if (entries.Count == 0)
            throw new ArgumentException("At least one selection is needed.");
        var frozen = entries.ToArray();
        _time = timeProvider ?? TimeProvider.System;
        _publisher = new(frozen, _time);
        _scheduler = new(frozen, options, _time);
    }

    /// <summary>The latest material-free collection evidence, or null before an attempt is recorded.</summary>
    public SecretCollectionAttempt? LastAttempt => _publisher.LastAttempt;

    /// <summary>Pins the latest complete local generation until the returned handle is disposed.</summary>
    /// <exception cref="InvalidOperationException">No successful generation has been published.</exception>
    /// <exception cref="ObjectDisposedException">The loader was disposed.</exception>
    public SecretSnapshotHandle Acquire() => _publisher.Acquire();

    /// <summary>Serializes bounded collections and publishes one complete valid generation.</summary>
    /// <remarks>
    /// Reduction and byte accounting follow input order. After stopping, collection waits up
    /// to 100 ms for outstanding reads. Until late settlement, this loader rejects new refreshes.
    /// The payload bound is not a process heap bound. A borrowed read cannot be forcibly stopped.
    /// </remarks>
    /// <returns>The new local generation or the earliest input-order failure, with bounded detail.</returns>
    /// <exception cref="OperationCanceledException">The caller canceled collection or its admission wait.</exception>
    /// <exception cref="ObjectDisposedException">The loader was disposed before publication.</exception>
    public ValueTask<SecretOutcome<long>> RefreshAsync(CancellationToken cancellationToken = default) =>
        RefreshObservedAsync(new ConfigurationCollectionObservation(), cancellationToken);

    internal async ValueTask<SecretOutcome<long>> RefreshObservedAsync(ConfigurationCollectionObservation observation,
        CancellationToken cancellationToken, DiagnosticPublication.Scope? destination = null)
    {
        using var diagnostics = ConfigurationDiagnostics.Hold();
        var started = ConfigurationDiagnostics.Capture(_time);
        SecretErrorCode? failureCode = SecretErrorCode.Unknown;
        bool detailLimitExceeded = false;
        try
        {
            var result = await _scheduler.RefreshAsync(_publisher, observation, diagnostics, cancellationToken).ConfigureAwait(false);
            failureCode = result.Error?.Code;
            detailLimitExceeded = result.Error?.ResponseDetailLimitExceeded == true;
            return result;
        }
        catch (OperationCanceledException)
        {
            observation.Termination = cancellationToken.IsCancellationRequested
                ? ConfigurationTermination.CallerCanceled : ConfigurationTermination.DependencyCanceled;
            throw;
        }
        catch (Exception)
        {
            observation.Termination = ConfigurationTermination.Faulted;
            throw;
        }
        finally
        {
            // The core has either drained the window or reserved it for late settlement.
            var interval = ConfigurationDiagnostics.Complete(started, _time);
            ConfigurationDiagnostics.Emit(ConfigurationOperation.Collection, failureCode, detailLimitExceeded, observation.Termination,
                failureCode is null ? ConfigurationState.Published : ConfigurationState.Rejected, interval, diagnostics);
            diagnostics.Finish(destination);
        }
    }

    /// <summary>Prevents publication and releases current storage, without killing borrowed I/O or held handles.</summary>
    public void Dispose() => _publisher.Dispose();

    /// <summary>Returns a bounded description without selected keys, material or coordinates.</summary>
    public override string ToString() => "[SecretSnapshotLoader]";
}
