using System.Text.Json;
using Azure.ResourceManager;
using SecretKit.AzureKeyVault.Management.Internal;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>In-memory SDK status handle, not a serialized URL or idempotency token.</summary>
public sealed class ManagementOperation : IDisposable
{
    private readonly Func<bool> _hasCompleted;
    private readonly Func<CancellationToken, ValueTask<Azure.Response>> _update;
    private readonly ControlledTransport _transport;
    private readonly SemaphoreSlim _gate = new(initialCount: 1, maxCount: 1);
    private readonly Lock _lifetime = new();
    private int _admittedChecks;
    private bool _closed;
    private readonly Func<bool>? _validateValue;
    private readonly TimeSpan _timeout;
    private readonly TimeProvider _time;
    private int _state;
    private bool _validatedSuccess;

    private ManagementOperation(Func<bool> hasCompleted, Func<CancellationToken, ValueTask<Azure.Response>> update,
        ControlledTransport transport,
        TimeSpan timeout, TimeProvider time, Func<bool>? validateValue = null)
    {
        _hasCompleted = hasCompleted;
        _update = update;
        _transport = transport;
        _timeout = timeout;
        _time = time;
        _validateValue = validateValue;
        _state = (int)(hasCompleted() ? NativeProvisioningState.Succeeded : NativeProvisioningState.Pending);
        _validatedSuccess = hasCompleted() && (validateValue is null || validateValue());
    }

    internal static ManagementOperation From(ArmOperation operation, ControlledTransport transport,
        TimeSpan timeout, TimeProvider time, Func<bool>? validateValue = null) =>
        new(() => operation.HasCompleted, operation.UpdateStatusAsync, transport, timeout, time, validateValue);

    internal static ManagementOperation From<T>(ArmOperation<T> operation, ControlledTransport transport,
        TimeSpan timeout, TimeProvider time, Func<bool>? validateValue = null) where T : notnull =>
        new(() => operation.HasCompleted, operation.UpdateStatusAsync, transport, timeout, time, validateValue);

    internal static ManagementOperation Completed(ControlledTransport transport, TimeSpan timeout, TimeProvider time) =>
        new(() => true, _ => throw new InvalidOperationException("The operation is already complete."),
            transport, timeout, time);

    /// <summary>Gets the most recent local native-operation state; reads do not initiate polling.</summary>
    public NativeProvisioningState State
    {
        get => (NativeProvisioningState)Volatile.Read(ref _state);
        private set => Volatile.Write(location: ref _state, value: (int)value);
    }

    /// <summary>Closes this handle to new checks without waiting for active or queued checks.
    /// Admitted checks retain their deadlines and cancellation. The host transport is not disposed.</summary>
    public void Dispose()
    {
        lock (_lifetime)
        {
            if (_closed) return;
            _closed = true;
            if (_admittedChecks == 0) _gate.Dispose();
        }
    }

    /// <summary>One explicit SDK status update, at most two reads including a final resource fetch. No waiting loop.</summary>
    /// <param name="cancellationToken">Cancels this local check, not the underlying administrative operation.</param>
    /// <returns>A successful native state (Succeeded or Pending), or a closed failure. Deadline expiry is DeadlineExceeded; receipt evidence is not rewritten.</returns>
    /// <exception cref="OperationCanceledException">Caller cancellation was observed.</exception>
    /// <exception cref="ObjectDisposedException">This handle was closed before the check was admitted.</exception>
    public async ValueTask<SecretOutcome<NativeProvisioningState>> CheckStatusAsync(CancellationToken cancellationToken = default)
    {
        lock (_lifetime)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            _admittedChecks++;
        }
        try
        {
            return await CheckAdmittedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lock (_lifetime)
            {
                if (--_admittedChecks == 0 && _closed) _gate.Dispose();
            }
        }
    }

    private async ValueTask<SecretOutcome<NativeProvisioningState>> CheckAdmittedAsync(CancellationToken cancellationToken)
    {
        using var observation = new AzureManagementDiagnostics.Observation(AzureDiagnosticOperation.StatusCheck, _time, cancellationToken);
        return await ManagementDeadline.RunAsync<NativeProvisioningState>(_timeout, _time, async deadline =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token1: cancellationToken, token2: deadline.Token);
            bool entered = false;
            ControlledTransport.StatusCheckScope? statusCheck = null;
            try
            {
                await _gate.WaitAsync(linked.Token).ConfigureAwait(false);
                entered = true;
                if (_validatedSuccess || State is NativeProvisioningState.Failed or NativeProvisioningState.Canceled)
                    return CompletedState(observation, linked.Token);

                statusCheck = _transport.BeginStatusCheck();
                using (AzureCallPipeline.Bind(_transport))
                    await _update(linked.Token).ConfigureAwait(false);
                return ObserveState(statusCheck.OperationState, observation, linked.Token);
            }
            catch (OperationCanceledException exception) when (!ContainsFatal(exception))
            {
                return Canceled(statusCheck, observation, deadline, cancellationToken);
            }
            catch (Exception exception) when (CanTranslate(exception))
            {
                return Failed(exception, statusCheck, observation, deadline, cancellationToken);
            }
            finally
            {
                statusCheck?.Dispose();
                if (entered) _gate.Release();
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    private SecretOutcome<NativeProvisioningState> CompletedState(AzureManagementDiagnostics.Observation observation,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return observation.Record(_validatedSuccess
            ? SecretOutcome<NativeProvisioningState>.Success(NativeProvisioningState.Succeeded)
            : SecretOutcome<NativeProvisioningState>.Failure(new SecretError(SecretErrorCode.Unknown)));
    }

    private SecretOutcome<NativeProvisioningState> ObserveState(NativeProvisioningState observedState,
        AzureManagementDiagnostics.Observation observation, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (observedState is NativeProvisioningState.Failed or NativeProvisioningState.Canceled or NativeProvisioningState.Pending)
        {
            State = observedState;
        }
        if (observedState is NativeProvisioningState.Failed or NativeProvisioningState.Canceled)
        {
            return observation.Record(SecretOutcome<NativeProvisioningState>.Failure(new SecretError(SecretErrorCode.Unknown)));
        }

        if (!_hasCompleted())
        {
            return observation.RecordPending(SecretOutcome<NativeProvisioningState>.Success(NativeProvisioningState.Pending));
        }

        if (observedState == NativeProvisioningState.Succeeded)
        {
            State = NativeProvisioningState.Succeeded;
        }

        if (_validateValue is not null && !_validateValue())
        {
            return observation.Record(SecretOutcome<NativeProvisioningState>.Failure(new SecretError(SecretErrorCode.Unknown)));
        }

        cancellationToken.ThrowIfCancellationRequested();
        State = NativeProvisioningState.Succeeded;
        _validatedSuccess = true;
        return observation.Record(SecretOutcome<NativeProvisioningState>.Success(NativeProvisioningState.Succeeded));
    }

    private SecretOutcome<NativeProvisioningState> Canceled(ControlledTransport.StatusCheckScope? statusCheck,
        AzureManagementDiagnostics.Observation observation, CancellationTokenSource deadline, CancellationToken cancellationToken)
    {
        observation.Cancel(deadline.IsCancellationRequested);
        if (statusCheck?.OperationState is NativeProvisioningState.Failed or NativeProvisioningState.Canceled or NativeProvisioningState.Pending)
        {
            State = statusCheck.OperationState;
        }

        cancellationToken.ThrowIfCancellationRequested();
        return observation.Record(SecretOutcome<NativeProvisioningState>.Failure(new SecretError(deadline.IsCancellationRequested
            ? SecretErrorCode.DeadlineExceeded : SecretErrorCode.TransportFailure)));
    }

    private static bool CanTranslate(Exception exception) =>
        exception is (Azure.RequestFailedException or HttpRequestException or IOException or
            JsonException or ArgumentException or FormatException) && !ContainsFatal(exception);

    private SecretOutcome<NativeProvisioningState> Failed(Exception exception, ControlledTransport.StatusCheckScope? statusCheck,
        AzureManagementDiagnostics.Observation observation, CancellationTokenSource deadline, CancellationToken cancellationToken)
    {
        if (deadline.IsCancellationRequested) observation.Cancel(true);
        cancellationToken.ThrowIfCancellationRequested();
        if (!deadline.IsCancellationRequested && statusCheck is not null &&
            statusCheck.OperationState != NativeProvisioningState.Unknown &&
            (statusCheck.OperationState != NativeProvisioningState.Succeeded ||
                exception is ControlledTransport.ObservationException))
        {
            State = statusCheck.OperationState;
        }

        return observation.Record(SecretOutcome<NativeProvisioningState>.Failure(deadline.IsCancellationRequested
            ? new SecretError(SecretErrorCode.DeadlineExceeded) : statusCheck?.Rejection is { } rejection
                ? new SecretError(rejection) : ControlledTransport.Error(exception)));
    }

    private static bool ContainsFatal(Exception error) => error switch
    {
        OutOfMemoryException or StackOverflowException or AccessViolationException => true,
        AggregateException aggregate => aggregate.InnerExceptions.Any(ContainsFatal),
        { InnerException: { } inner } => ContainsFatal(inner),
        _ => false
    };

    /// <summary>Returns only provisioning state, without status URLs or resource coordinates.</summary>
    public override string ToString() => $"[ManagementOperation:{State}]";
}
