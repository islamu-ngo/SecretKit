using System.Runtime.ExceptionServices;
using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration;

/// <summary>Determines whether a failed collection immediately removes the active client.</summary>
public enum SecretGenerationStalePolicy
{
    /// <summary>Remove the active client when collection or validation fails.</summary>
    FailClosed,
    /// <summary>Retain the last accepted client only until its original deadline.</summary>
    BoundedLastKnown
}

/// <summary>Local freshness of the accepted client generation.</summary>
public enum SecretGenerationFreshness
{
    /// <summary>No generation is usable, or the retained generation's freshness cannot be established.</summary>
    None,
    /// <summary>The last collection succeeded and the deadline has not elapsed.</summary>
    Fresh,
    /// <summary>The last collection failed but the original deadline has not elapsed.</summary>
    Stale,
    /// <summary>The accepted generation can no longer be used.</summary>
    DeadlineElapsed
}

/// <summary>Local consumer evidence only; neither saved provider state nor fleet readiness.</summary>
public sealed record SecretGenerationObservation
{
    /// <summary>The revision of the latest enable, check or disable request.</summary>
    public required long DesiredRevision { get; init; }

    /// <summary>The revision reflected in the observed consumer state.</summary>
    public required long ObservedRevision { get; init; }

    /// <summary>Whether the local consumer is requested to be enabled.</summary>
    public required bool DesiredEnabled { get; init; }

    /// <summary>Whether the local consumer can currently acquire the active generation.</summary>
    public required bool Active { get; init; }

    /// <summary>The outcome of the last recorded collection attempt.</summary>
    public required SecretCollectionState LastAttemptState { get; init; }

    /// <summary>The last recorded error code, if present.</summary>
    public required SecretErrorCode? LastErrorCode { get; init; }

    /// <summary>Freshness of the local generation at observation time.</summary>
    public required SecretGenerationFreshness Freshness { get; init; }

    /// <summary>When the current generation was collected, if one exists.</summary>
    public required DateTimeOffset? CollectedAt { get; init; }

    /// <summary>The current generation's local usability deadline, if one exists.</summary>
    public required DateTimeOffset? UsableUntil { get; init; }
}

/// <summary>
/// Caller-driven consumer policy. Use an intended, uncached runtime reader; readers remain host-owned.
/// Every Check again/Enable creates a fresh loader collection; only Enable activates a client.
/// The app validator owns acceptance,
/// constructs a new independent client, and must not retain the borrowed candidate handle.
/// </summary>
/// <typeparam name="TClient">An independently owned application client.</typeparam>
/// <remarks>
/// Successful validation transfers client ownership to the coordinator. Never return a shared client.
/// Dispose leases before disposing this owner; owner disposal waits for all leases and operations.
/// Validators and client disposers must not await disposal of this coordinator from within a callback.
/// Activation and configuration export are separate operations, not one joint transaction.
/// </remarks>
public sealed class SecretGenerationCoordinator<TClient> : IAsyncDisposable where TClient : class, IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly SecretSelection[] _selections;
    private readonly Func<SecretSnapshotHandle, CancellationToken,
        ValueTask<SecretOutcome<TClient>>> _validate;
    private readonly TimeProvider _time;
    private readonly TimeSpan _maxAge;
    private readonly SecretGenerationStalePolicy _policy;
    private readonly SecretCollectionOptions _collectionOptions;
    private SecretClientGeneration<TClient>? _current;
    private long _desiredRevision;
    private long _activationRevision;
    private long _observedRevision;
    private bool _enabled;
    private bool _disposed;
    private bool _retirementFailed;
    private Exception? _fatalRetirement;
    private readonly HashSet<SecretClientGeneration<TClient>> _generations = [];
    private readonly HashSet<Task> _collections = [];
    private TaskCompletionSource? _disposal;
    private (SecretCollectionState State, SecretErrorCode? Code) _lastAttempt;

    /// <summary>Creates caller-driven collection and activation policy without performing reader I/O.</summary>
    /// <param name="intendedReader">The explicitly selected, borrowed reader.</param>
    /// <param name="requiredKeys">Nonempty required consumer keys and their authority-bound references.</param>
    /// <param name="validate">Validates a borrowed snapshot and returns a newly owned client.</param>
    /// <param name="stalePolicy">Treatment of the accepted generation when a new attempt fails.</param>
    /// <param name="maximumAge">Positive maximum lifetime, bounded further by secret expiry.</param>
    /// <param name="clock">Clock used for collection and operation admission.</param>
    /// <param name="collectionOptions">Immutable collection bounds; null selects the documented defaults.</param>
    public SecretGenerationCoordinator(ISecretReader intendedReader,
        IReadOnlyDictionary<string, SecretReference> requiredKeys,
        Func<SecretSnapshotHandle, CancellationToken,
            ValueTask<SecretOutcome<TClient>>> validate,
        SecretGenerationStalePolicy stalePolicy, TimeSpan maximumAge, TimeProvider clock,
        SecretCollectionOptions? collectionOptions = null)
    {
        ArgumentNullException.ThrowIfNull(intendedReader);
        ArgumentNullException.ThrowIfNull(requiredKeys);
        ArgumentNullException.ThrowIfNull(validate);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value: maximumAge, other: TimeSpan.Zero);
        if (!Enum.IsDefined(stalePolicy)) throw new ArgumentOutOfRangeException(nameof(stalePolicy));
        _collectionOptions = collectionOptions ?? new();
        _selections = requiredKeys.Select(pair =>
            new SecretSelection(pair.Key, intendedReader, pair.Value)).ToArray();
        // Validate the complete mapping before any read or application construction.
        using var mappingCheck = new SecretSnapshotLoader(_selections, clock, _collectionOptions);
        _validate = validate;
        _policy = stalePolicy;
        _maxAge = maximumAge;
        _time = clock;
    }

    /// <summary>Collects and validates fresh material, then activates only the latest requested revision.</summary>
    public ValueTask<SecretGenerationObservation> EnableAsync(CancellationToken cancellationToken = default) =>
        CollectAsync(enable: true, cancellationToken);

    /// <summary>Collects and validates fresh material without activating the candidate client.</summary>
    public ValueTask<SecretGenerationObservation> CheckAgainAsync(CancellationToken cancellationToken = default) =>
        CollectAsync(enable: false, cancellationToken);

    /// <summary>Stops new acquisition and retires the current client after existing pins are released.</summary>
    public async ValueTask<SecretGenerationObservation> DisableAsync()
    {
        using var diagnostics = ConfigurationDiagnostics.Hold();
        SecretClientGeneration<TClient>? retired;
        SecretGenerationObservation observation;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _enabled = false;
            _observedRevision = _activationRevision = ++_desiredRevision;
            retired = Detach();
            observation = ObserveLocked();
        }
        await ReleaseAsync(retired, diagnostics).ConfigureAwait(false);
        return observation;
    }

    /// <summary>Returns material-free evidence for this local owner without performing reader I/O.</summary>
    public SecretGenerationObservation Observe()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return ObserveLocked();
        }
    }

    /// <summary>Pins the current usable client or returns null when local policy rejects acquisition.</summary>
    public SecretGenerationLease<TClient>? Acquire()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!ObserveLocked().Active) return null;
            _current!.AddReference();
            return new SecretGenerationLease<TClient>(_current);
        }
    }

    private async ValueTask<SecretGenerationObservation> CollectAsync(bool enable, CancellationToken cancellationToken)
    {
        CollectionAttempt attempt;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            long revision = ++_desiredRevision;
            if (enable)
            {
                _enabled = true;
                _activationRevision = revision;
            }
            attempt = new(this, enable, revision, observedRevision: _observedRevision, cancellationToken);
            _collections.Add(attempt.Completion);
        }
        // A replica reserves the revision synchronously while holding its own gate. The
        // admitted attempt owns cleanup even when canceled before a reader can start.
        return await Task.Run(attempt.RunAsync).ConfigureAwait(false);
    }

    private sealed class CollectionAttempt(SecretGenerationCoordinator<TClient> owner, bool enable, long revision,
        long observedRevision, CancellationToken cancellationToken)
    {
        private readonly TaskCompletionSource _finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly ConfigurationCollectionObservation _observation = new();
        private TClient? _candidate;
        private SecretClientGeneration<TClient>? _retired;
        private SecretErrorCode? _failure = SecretErrorCode.Unknown;
        private bool _detailLimitExceeded;
        private DateTimeOffset _collected;
        private DateTimeOffset _deadline;

        internal Task Completion => _finished.Task;

        // Only activation, disable or disposal supersedes an activation. A check must
        // not overwrite the state of a generation published after it began.
        private bool CurrentLocked => !owner._disposed && (enable ? revision == owner._activationRevision :
            revision == owner._desiredRevision && observedRevision == owner._observedRevision);

        internal async Task<SecretGenerationObservation> RunAsync()
        {
            using var diagnostics = ConfigurationDiagnostics.Hold();
            var started = ConfigurationDiagnostics.Capture(owner._time);
            Exception? fatal = null;
            try
            {
                lock (owner._gate)
                    if (!CurrentLocked) return owner.ObserveLocked();
                await ValidateAsync(diagnostics).ConfigureAwait(false);
                Publish();
            }
            catch (OperationCanceledException error) when (FatalException.Find(error) is null)
            {
                Reject(cancellationToken.IsCancellationRequested
                    ? ConfigurationTermination.CallerCanceled : ConfigurationTermination.DependencyCanceled);
                throw;
            }
            catch (Exception error)
            {
                // Ordinary host faults remain bounded. Process-critical causes survive cleanup.
                Reject(ConfigurationTermination.Faulted);
                fatal = FatalException.Find(error);
                if (fatal is not null) ExceptionDispatchInfo.Throw(fatal);
            }
            finally
            {
                try
                {
                    var cleanupFatal = await RetireAsync(diagnostics).ConfigureAwait(false);
                    if (fatal is null && cleanupFatal is not null)
                    {
                        fatal = cleanupFatal;
                        ExceptionDispatchInfo.Throw(cleanupFatal);
                    }
                }
                finally { Finish(started, diagnostics, fatal is not null); }
            }
            // Rejected-candidate cleanup can change health.
            lock (owner._gate) return owner.ObserveLocked();
        }

        private async Task ValidateAsync(DiagnosticPublication.Scope diagnostics)
        {
            using var loader = new SecretSnapshotLoader(owner._selections, owner._time, owner._collectionOptions);
            var collection = await loader.RefreshObservedAsync(_observation, cancellationToken, diagnostics).ConfigureAwait(false);
            _failure = collection.Error?.Code;
            _detailLimitExceeded = collection.Error?.ResponseDetailLimitExceeded == true;
            if (!collection.IsSuccess) return;

            using var snapshot = loader.Acquire();
            SetDeadline(snapshot);
            var validation = await ConfigurationDiagnostics.InvokeHostAsync(diagnostics,
                () => owner._validate(snapshot, cancellationToken)).ConfigureAwait(false);
            _failure = validation.Error?.Code;
            _detailLimitExceeded = validation.Error?.ResponseDetailLimitExceeded == true;
            if (validation.IsSuccess) _candidate = validation.Value;
            cancellationToken.ThrowIfCancellationRequested();
            if (validation.IsSuccess && owner._time.GetUtcNow() >= _deadline)
            {
                _failure = SecretErrorCode.Expired;
                _detailLimitExceeded = false;
            }
        }

        private void SetDeadline(SecretSnapshotHandle snapshot)
        {
            _collected = snapshot.CollectionStartedAt;
            _deadline = _collected + owner._maxAge;
            foreach (var selection in owner._selections)
                if (snapshot.TryGetObservation(selection.ConsumerKey, out SecretObservation? metadata) &&
                    metadata.ExpiresAt is { } expiry && expiry < _deadline) _deadline = expiry;
        }

        private void Publish()
        {
            lock (owner._gate)
            {
                if (!CurrentLocked) return;
                owner._lastAttempt = (_failure is null ? SecretCollectionState.Succeeded : SecretCollectionState.Failed, _failure);
                if (_failure is null && enable && owner._enabled)
                {
                    _retired = owner._current;
                    owner._current = new(_candidate!, revision, collectedAt: _collected, deadline: _deadline, owner._time, owner.ObserveRetirement);
                    owner._generations.Add(owner._current);
                    _candidate = null;
                    owner._observedRevision = revision;
                }
                else if (_failure is not null && owner._policy == SecretGenerationStalePolicy.FailClosed)
                    _retired = owner.Detach();
            }
        }

        private void Reject(ConfigurationTermination termination)
        {
            _failure = SecretErrorCode.Unknown;
            _detailLimitExceeded = false;
            _observation.Termination = termination;
            lock (owner._gate)
            {
                if (!CurrentLocked) return;
                owner._lastAttempt = termination == ConfigurationTermination.CallerCanceled
                    ? (SecretCollectionState.Canceled, null) : (SecretCollectionState.Failed, SecretErrorCode.Unknown);
                if (owner._policy == SecretGenerationStalePolicy.FailClosed) _retired = owner.Detach();
            }
        }

        private async Task<Exception?> RetireAsync(DiagnosticPublication.Scope diagnostics)
        {
            // Previous generation failures are independently recorded by ObserveRetirement.
            // They cannot detach a successfully published replacement.
            Exception? fatal = null;
            if (_retired is not null)
            {
                try { await _retired.ReleaseAsync(diagnostics).ConfigureAwait(false); }
                catch (Exception error) { fatal = FatalException.Find(error); }
            }
            if (_candidate is null) return fatal;
            var started = ConfigurationDiagnostics.Capture(owner._time);
            var termination = ConfigurationTermination.Completed;
            try { await ConfigurationDiagnostics.DisposeHostAsync(diagnostics, _candidate).ConfigureAwait(false); }
            catch (Exception error)
            {
                var cause = FatalException.Find(error);
                fatal ??= cause;
                termination = cause is null && error is OperationCanceledException
                    ? ConfigurationTermination.DependencyCanceled : ConfigurationTermination.Faulted;
                RecordCleanupFailure(cause, termination);
            }
            finally
            {
                bool failed = termination != ConfigurationTermination.Completed;
                ConfigurationDiagnostics.Emit(ConfigurationOperation.Retirement,
                    failed ? SecretErrorCode.Unknown : null, detailLimitExceeded: false, termination,
                    failed ? ConfigurationState.RetirementFailed : ConfigurationState.Retired,
                    ConfigurationDiagnostics.Complete(started, owner._time), diagnostics);
            }
            return fatal;
        }

        private void RecordCleanupFailure(Exception? fatal, ConfigurationTermination termination)
        {
            // Cleanup is primary only when validation otherwise succeeded.
            if (_failure is null)
            {
                _failure = SecretErrorCode.Unknown;
                _observation.Termination = termination;
            }
            lock (owner._gate)
            {
                owner._retirementFailed = true;
                owner._fatalRetirement ??= fatal;
                if (CurrentLocked && owner._lastAttempt.State == SecretCollectionState.Succeeded)
                    owner._lastAttempt = (SecretCollectionState.Failed, SecretErrorCode.Unknown);
            }
        }

        private void Finish(ConfigurationDiagnosticStart? started, DiagnosticPublication.Scope diagnostics, bool fatal)
        {
            ConfigurationState state;
            lock (owner._gate)
            {
                _finished.TrySetResult();
                owner._collections.Remove(Completion);
                state = !CurrentLocked ? ConfigurationState.Superseded :
                    (fatal ? SecretGenerationFreshness.None : owner.GetFreshnessLocked()) switch
                    {
                        SecretGenerationFreshness.Fresh => ConfigurationState.Fresh,
                        SecretGenerationFreshness.Stale => ConfigurationState.Stale,
                        SecretGenerationFreshness.DeadlineElapsed => ConfigurationState.DeadlineElapsed,
                        _ => _failure is null ? ConfigurationState.Validated : ConfigurationState.Rejected
                    };
            }
            ConfigurationDiagnostics.Emit(ConfigurationOperation.Publication, _failure, _detailLimitExceeded,
                _observation.Termination, state, ConfigurationDiagnostics.Complete(started, owner._time), diagnostics);
        }
    }

    // A caller can still hold its revision gate. Join the whole release, including a
    // synchronous application disposer, without invoking it on that caller's stack.
    private static Task ReleaseAsync(SecretClientGeneration<TClient>? retired, DiagnosticPublication.Scope diagnostics) =>
        retired is null ? Task.CompletedTask : Task.Run(() => retired.ReleaseAsync(diagnostics).AsTask());

    private SecretGenerationObservation ObserveLocked()
    {
        var freshness = GetFreshnessLocked();
        return new()
        {
            DesiredRevision = _desiredRevision,
            ObservedRevision = _observedRevision,
            DesiredEnabled = _enabled,
            Active = _enabled && freshness is SecretGenerationFreshness.Fresh or SecretGenerationFreshness.Stale,
            LastAttemptState = _lastAttempt.State,
            LastErrorCode = _lastAttempt.Code,
            Freshness = freshness,
            CollectedAt = _current?.CollectedAt,
            UsableUntil = _current?.Deadline
        };
    }

    private SecretGenerationFreshness GetFreshnessLocked()
    {
        if (_current is null) return SecretGenerationFreshness.None;
        try
        {
            if (_time.GetUtcNow() >= _current.Deadline) return SecretGenerationFreshness.DeadlineElapsed;
        }
        catch (Exception error) when (FatalException.Find(error) is null)
        {
            // Unverified freshness cannot authorize use. Retain the accepted revision and deadline.
            return SecretGenerationFreshness.None;
        }
        return _lastAttempt.State == SecretCollectionState.Succeeded ? SecretGenerationFreshness.Fresh : SecretGenerationFreshness.Stale;
    }

    private SecretClientGeneration<TClient>? Detach()
    {
        SecretClientGeneration<TClient>? previous = _current;
        _current = null;
        return previous;
    }

    private void ObserveRetirement(SecretClientGeneration<TClient> generation, Exception? failure)
    {
        lock (_gate)
        {
            if (failure is not null)
            {
                _retirementFailed = true;
                _fatalRetirement ??= FatalException.Find(failure);
                if (_current is null && _lastAttempt.State == SecretCollectionState.Succeeded)
                    _lastAttempt = (SecretCollectionState.Failed, SecretErrorCode.Unknown);
            }
            generation.FinishRetirement(failure);
            _generations.Remove(generation);
        }
    }

    /// <summary>Rejects new work and waits for collections, leases, and client retirement to complete.</summary>
    /// <exception cref="InvalidOperationException">A client could not be retired; details are suppressed.</exception>
    public async ValueTask DisposeAsync()
    {
        using var diagnostics = ConfigurationDiagnostics.Hold();
        TaskCompletionSource completion;
        Task[] pending;
        SecretClientGeneration<TClient>? retired = null;
        bool ownsDisposal;
        lock (_gate)
        {
            ownsDisposal = _disposal is null;
            completion = _disposal ??= new(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!ownsDisposal) pending = [];
            else
            {
                _disposed = true;
                _enabled = false;
                _activationRevision = ++_desiredRevision;
                retired = Detach();
                pending = _collections.Concat(_generations.Select(generation => generation.Completion)).ToArray();
            }
        }
        if (ownsDisposal)
        {
            Exception? joinFailure = null;
            try
            {
                Task release = ReleaseAsync(retired, diagnostics);
                await Task.WhenAll(pending.Append(release)).ConfigureAwait(false);
            }
            // Report one bounded failure to all waiters after every generation settles.
            catch (Exception error) { joinFailure = error; }
            lock (_gate)
            {
                if (_fatalRetirement is { } fatal) completion.TrySetException(fatal);
                else if (joinFailure is not null && FatalException.Find(joinFailure) is { } joinFatal)
                    completion.TrySetException(joinFatal);
                else if (_retirementFailed || joinFailure is not null)
                    completion.TrySetException(new InvalidOperationException("Application client retirement failed."));
                else completion.TrySetResult();
            }
        }
        await completion.Task.ConfigureAwait(false);
    }
}
