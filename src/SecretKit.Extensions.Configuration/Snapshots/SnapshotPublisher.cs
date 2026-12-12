using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;

namespace SecretKit.Extensions.Configuration.Internal.Snapshots;

internal sealed class SnapshotPublisher(SecretSelection[] _selections, TimeProvider _time) : IDisposable
{
    private readonly Lock _gate = new();
    private SecretSnapshotGeneration? _current;
    private SecretCollectionAttempt? _lastAttempt;
    private bool _disposed;
    private long _generation;

    internal SecretCollectionAttempt? LastAttempt
    {
        get { lock (_gate) return _lastAttempt; }
    }

    internal SecretSnapshotHandle Acquire()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, typeof(SecretSnapshotLoader));
            if (_current is null) throw new InvalidOperationException("No generation has been published.");
            return _current.Acquire();
        }
    }

    internal void CheckOpen()
    {
        lock (_gate) ObjectDisposedException.ThrowIf(_disposed, typeof(SecretSnapshotLoader));
    }

    internal SecretOutcome<long> CapacityRejected()
    {
        var now = _time.GetUtcNow();
        return RecordFailure(started: now, completed: now, Failure(SecretErrorCode.CollectionCapacityUnavailable));
    }

    internal void Canceled(DateTimeOffset started)
    {
        lock (_gate) _lastAttempt = new SecretCollectionAttempt(started, completed: _time.GetUtcNow(), SecretCollectionState.Canceled);
    }

    internal SecretOutcome<long> Complete(SnapshotCollector collector, DateTimeOffset started,
        ConfigurationCollectionObservation observation, CancellationToken caller, CancellationToken deadline)
    {
        caller.ThrowIfCancellationRequested();
        if (collector.Failure is { } failure) return Fail(failure);
        if (deadline.IsCancellationRequested) return DeadlineExceeded();

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, typeof(SecretSnapshotLoader));
            DateTimeOffset completed = _time.GetUtcNow();
            if (PublicationError(collector, completed) is { } error) return Fail(Failure(error));
            caller.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested) return DeadlineExceeded();
            var next = collector.Transfer(++_generation, started, completed);
            var old = _current;
            _current = next;
            _lastAttempt = new SecretCollectionAttempt(started, completed, SecretCollectionState.Succeeded);
            old?.Release();
            return SecretOutcome<long>.Success(_generation);
        }

        SecretOutcome<long> Fail(SecretOutcome<long> selected)
        {
            caller.ThrowIfCancellationRequested();
            return deadline.IsCancellationRequested ? DeadlineExceeded() : RecordFailure(started, completed: _time.GetUtcNow(), selected);
        }

        SecretOutcome<long> DeadlineExceeded()
        {
            caller.ThrowIfCancellationRequested();
            observation.Termination = ConfigurationTermination.DeadlineExceeded;
            return RecordFailure(started, completed: _time.GetUtcNow(), Failure(SecretErrorCode.DeadlineExceeded));
        }
    }

    // Called under the publication lock so every entry is checked against the same completion time.
    private SecretErrorCode? PublicationError(SnapshotCollector collector, DateTimeOffset completed)
    {
        foreach (SecretSelection selection in _selections)
        {
            SecretRead? read = collector[selection.ConsumerKey];
            if (read is null) continue;
            if (SnapshotCollector.ObservationError(read, selection) is { } error) return error;
            if (read.Observation.ExpiresAt is { } expiry && expiry <= completed) return SecretErrorCode.Expired;
        }
        return null;
    }

    private static SecretOutcome<long> Failure(SecretErrorCode code) => SecretOutcome<long>.Failure(new SecretError(code));

    private SecretOutcome<long> RecordFailure(DateTimeOffset started, DateTimeOffset completed, SecretOutcome<long> failure)
    {
        // The attempt is observable after the call. Keep protected evidence only on the returned outcome.
        lock (_gate)
            _lastAttempt = new SecretCollectionAttempt(started, completed, SecretCollectionState.Failed, failure.Error);
        return failure;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _current?.Release();
            _current = null;
        }
    }
}
