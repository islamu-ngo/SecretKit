using SecretKit.Core;

namespace SecretKit.Extensions.Configuration;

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
        lock (_gate) _lastAttempt = new SecretCollectionAttempt(now, now, SecretStatus.Unavailable,
            reason: SecretFailureReason.CollectionLimitExceeded);
        return SecretOutcome<long>.Failure(SecretStatus.Unavailable, reason: SecretFailureReason.CollectionLimitExceeded);
    }

    internal void Canceled(DateTimeOffset started)
    {
        lock (_gate) _lastAttempt = new SecretCollectionAttempt(started, _time.GetUtcNow(), SecretStatus.Unknown, wasCanceled: true);
    }

    internal SecretOutcome<long> Complete(SnapshotCollector collector, DateTimeOffset started,
        ConfigurationCollectionObservation observation, CancellationToken caller, CancellationToken deadline)
    {
        caller.ThrowIfCancellationRequested();
        if (deadline.IsCancellationRequested) return Fail(SecretStatus.Unavailable);
        if (collector.Failure is { } failure) return Fail(failure.Status, failure.RetryAfter, failure.Reason, failure.CorrelationId);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, typeof(SecretSnapshotLoader));
            DateTimeOffset completed = _time.GetUtcNow();
            foreach (SecretSelection selection in _selections)
            {
                SecretRead? read = collector[selection.ConsumerKey];
                if (read is null) continue;
                if (!ReferenceEquals(read.Observation.Reference, selection.Reference))
                    return Fail(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
                if (read.Observation.Validity != SecretValidity.Valid)
                    return Fail(read.Observation.Validity == SecretValidity.Expired ? SecretStatus.Expired : SecretStatus.Invalid);
                if (read.Observation.ExpiresAt is { } expiry && expiry <= completed) return Fail(SecretStatus.Expired);
            }
            caller.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested) return Fail(SecretStatus.Unavailable);
            var next = collector.Transfer(++_generation, started, completed);
            var old = _current;
            _current = next;
            _lastAttempt = new SecretCollectionAttempt(started, completed, SecretStatus.Success);
            old?.Release();
            return SecretOutcome<long>.Success(_generation);
        }

        SecretOutcome<long> Fail(SecretStatus status, TimeSpan? retryAfter = null,
            SecretFailureReason reason = SecretFailureReason.None, SecretCorrelationId? correlationId = null)
        {
            caller.ThrowIfCancellationRequested();
            if (deadline.IsCancellationRequested)
            {
                observation.Termination = ConfigurationTermination.DeadlineExceeded;
                status = SecretStatus.Unavailable;
                retryAfter = null;
                reason = SecretFailureReason.DeadlineExceeded;
                correlationId = null;
            }
            lock (_gate)
                _lastAttempt = new SecretCollectionAttempt(started, _time.GetUtcNow(), status, retryAfter, reason: reason);
            return SecretOutcome<long>.Failure(status, retryAfter, reason, correlationId);
        }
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
