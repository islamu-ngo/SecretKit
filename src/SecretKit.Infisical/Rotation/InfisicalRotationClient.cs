using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Rotation;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>
/// Native v2 rotation metadata and explicit controls. SDK-safe transport is the default.
/// Borrowed transport and token sources remain host-owned; arbitrary host-controlled pipeline
/// HTTP, TLS, retries and logging policy is not enforced by the SDK.
/// Construction performs no I/O. No polling, runtime refresh or consumer activation is performed.
/// </summary>
/// <remarks>Experimental. This family is outside the Infisical Free preview qualification scope.</remarks>
public sealed class InfisicalRotationClient : IAsyncDisposable
{
    private readonly InfisicalRequestChannel _transport;
    private readonly InfisicalOperationAdmission _admission;
    private readonly InfisicalOperationTiming _timing;
    private readonly TimeSpan _shutdownTimeout;
    private readonly InfisicalNativeAuthority _administration;
    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _shutdown;
    private readonly AsyncOperationDrain.Scope _operations;
    private Task? _disposeTask;
    private bool _disposed;

    /// <summary>Borrows a connection and uses only the explicitly selected rotation administration identity.</summary>
    public InfisicalRotationClient(InfisicalConnection connection, InfisicalNativeAuthority administration)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(administration);
        _administration = administration;
        Authority = connection.Authority;
        _transport = connection.Transport;
        _admission = connection.Admission;
        _timing = connection.Timing;
        _shutdownTimeout = connection.ShutdownTimeout;
        _operations = _admission.CreateScope();
        _shutdown = CancellationTokenSource.CreateLinkedTokenSource(_admission.Shutdown);
    }

    /// <summary>The exact local authority required by rotation references; not a server permission grant.</summary>
    public SecretAuthority Authority { get; }

    /// <summary>Closes admission and awaits the original bounded shutdown attempt.</summary>
    /// <remarks>Reserved operations may settle. A timeout ends only this wait; owned cleanup still awaits actual drain.</remarks>
    /// <exception cref="TimeoutException">The configured shutdown bound elapsed before cleanup finished.</exception>
    public ValueTask DisposeAsync() => new(BeginShutdown());

    private Task BeginShutdown()
    {
        TaskCompletionSource completion;
        Task drained;
        lock (_gate)
        {
            if (_disposeTask is not null) return _disposeTask;
            _disposed = true;
            drained = _operations.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, _shutdownTimeout, _timing.Clock);
        return completion.Task;
    }

    /// <summary>Observes bounded native rotation metadata for an explicitly authorized project scope.</summary>
    /// <remarks>Every returned row must have supported, unique, correctly scoped metadata, including rows
    /// beyond the local item limit. Completeness reflects local response coverage; no pagination or operation completion is invented.</remarks>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>> ListAsync(
        SecretReference scope, int maximumItems = 128, CancellationToken cancellationToken = default)
    {
        return await RunAsync(ExecuteAsync, cancellationToken: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(scope);
            budget.Check();
            if (maximumItems is < 1 or > 4096 || scope.Address is not InfisicalRotationScope address ||
                !scope.BelongsTo(Authority) || !_administration.Matches(Authority, address))
            {
                return SecretOutcome<InfisicalNativeList<InfisicalRotationProgress>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ReadWireAsync(address, RuntimeWire.ListSecretRotations(address.ProjectId), scope,
                action: null, receipt: null, budget, static c => c.ListSecretRotationsResult, wire =>
                {
                    var items = wire.SecretRotations;
                    var result = new List<InfisicalRotationProgress>(Math.Min(val1: maximumItems, val2: items.Length));
                    var ids = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var item in items)
                    {
                        budget.Check();
                        var progress = RotationProjection.Project(item?.Metadata, address.ProjectId, null);
                        if (!ids.Add(progress.Address.RotationId)) throw new JsonException();
                        if (result.Count < maximumItems) result.Add(progress);
                    }
                    return new InfisicalNativeList<InfisicalRotationProgress>(result, items.Length <= maximumItems);
                }).ConfigureAwait(false);
        }
    }

    /// <summary>Observes the latest native state once, not an attributable operation completion.</summary>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> GetAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, action: null, receipt: null, InfisicalRotationPrecondition.None, cancellationToken);

    /// <summary>Triggers one native rotation with retained dispatch evidence; acceptance remains pending, not completion.</summary>
    /// <remarks>Cancellation or response loss preserves uncertainty. No automatic retry, polling or consumer activation occurs.</remarks>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> RotateSecretsAsync(SecretReference target,
        InfisicalRotationReceipt receipt, InfisicalRotationPrecondition precondition = InfisicalRotationPrecondition.None,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, InfisicalRotationAction.RotateSecrets, receipt, precondition, cancellationToken);

    /// <summary>Explicitly changes automatic rotation and requires the correlated response to report the requested setting.</summary>
    /// <remarks>Compare-and-swap and idempotency requirements are Unsupported; retain receipts rather than replaying uncertainty.</remarks>
    public ValueTask<SecretOutcome<InfisicalRotationProgress>> SetAutomaticRotationAsync(SecretReference target,
        bool enabled, InfisicalRotationReceipt receipt,
        InfisicalRotationPrecondition precondition = InfisicalRotationPrecondition.None,
        CancellationToken cancellationToken = default) =>
        OperationAsync(target, enabled ? InfisicalRotationAction.EnableAutomaticRotation :
            InfisicalRotationAction.DisableAutomaticRotation, receipt, precondition, cancellationToken);

    private ValueTask<SecretOutcome<InfisicalRotationProgress>> OperationAsync(SecretReference target,
        InfisicalRotationAction? action, InfisicalRotationReceipt? receipt,
        InfisicalRotationPrecondition precondition, CancellationToken cancellationToken) =>
        RunAsync(budget => ExecuteAsync(target, action, receipt, precondition, budget),
            () => receipt?.Dispatch switch
            {
                InfisicalRotationDispatch.ResponseUnknown => DispatchEvidence.PossiblyDispatched,
                InfisicalRotationDispatch.ResponseObserved => DispatchEvidence.Applied,
                InfisicalRotationDispatch.Rejected => DispatchEvidence.Rejected,
                _ => DispatchEvidence.NotDispatched
            }, cancellationToken);

    private async ValueTask<SecretOutcome<InfisicalRotationProgress>> ExecuteAsync(SecretReference target,
        InfisicalRotationAction? action, InfisicalRotationReceipt? receipt, InfisicalRotationPrecondition precondition,
        OperationBudget budget)
    {
        ArgumentNullException.ThrowIfNull(target);
        budget.Check();
        if (target.Address is not InfisicalRotationAddress address || !target.BelongsTo(Authority) ||
            !_administration.Matches(Authority, address) || !ReceiptMatches(target, action, receipt))
            return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
        if (!Enum.IsDefined(precondition))
            return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.Invalid));
        if (precondition != InfisicalRotationPrecondition.None)
            return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.UnsupportedContract));

        var detail = new RotationDetail(this, address, target, action, receipt, budget);
        var outcome = await detail.SendAsync().ConfigureAwait(false);
        return Observe(outcome, action, receipt, budget);
    }

    private static bool ReceiptMatches(SecretReference target, InfisicalRotationAction? action,
        InfisicalRotationReceipt? receipt) =>
        action is null || receipt is not null && receipt.Available(target, action.Value);

    private static SecretOutcome<InfisicalRotationProgress> Observe(SecretOutcome<InfisicalRotationProgress> outcome,
        InfisicalRotationAction? action, InfisicalRotationReceipt? receipt, OperationBudget budget)
    {
        if (!outcome.IsSuccess) return outcome;
        var progress = outcome.Value;
        bool? enabled = action switch
        {
            InfisicalRotationAction.EnableAutomaticRotation => true,
            InfisicalRotationAction.DisableAutomaticRotation => false,
            _ => null
        };
        if (enabled is not null && progress.AutoRotationEnabled != enabled)
            return SecretOutcome<InfisicalRotationProgress>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        budget.Check();
        receipt?.Observe(progress, enabled is null ? InfisicalRotationEffect.AcceptedPending :
            InfisicalRotationEffect.AutomaticRotationSettingApplied);
        return outcome;
    }

    private async ValueTask<SecretOutcome<T>> RunAsync<T>(
        Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute,
        Func<DispatchEvidence>? evidence = null, CancellationToken cancellationToken = default) where T : notnull
    {
        using var publication = InfisicalDiagnostics.HoldPublication();
        cancellationToken.ThrowIfCancellationRequested();
        IDisposable operationLease = _operations.Enter();
        try
        {
            // Shutdown applies to pre-dispatch admission only. Reserved sends keep their caller/deadline budget.
            return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock, InfisicalOperation.Rotation,
                execute, evidence, publication: publication, caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            operationLease.Dispose();
        }
    }

    internal async ValueTask<SecretOutcome<HttpResponseMessage>> SendConstructedAsync(InfisicalNativeAddress address,
        HttpRequestMessage request, SecretReference target, InfisicalRotationAction? action,
        InfisicalRotationReceipt? receipt, OperationBudget budget)
    {
        using var ownedRequest = request;
        var cancellationToken = budget.Token;
        using var admission = CancellationTokenSource.CreateLinkedTokenSource(token1: cancellationToken, token2: _shutdown.Token);
        bool reserved = false;
        try
        {
            if (IsClosed() || !RotationTransport.Intent(address, action).TryBind(request, _transport.Origin))
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            budget.Check();
            var tokenOutcome = await InfisicalDiagnostics.InvokeHostAsync(budget,
                () => _administration.Tokens.GetTokenAsync(admission.Token)).ConfigureAwait(false);
            using var token = tokenOutcome.IsSuccess ? tokenOutcome.Value : null;
            budget.Check();
            if (IsClosed()) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            if (token is null) return tokenOutcome.ConvertFailure<HttpResponseMessage>();
            if (token.ExpiresAt <= _timing.Clock.GetUtcNow())
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Expired));
            if (InfisicalBearer.CreateHeader(token.Material) is not { } authorization)
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            request.Headers.Authorization = authorization;
            budget.Check();
            reserved = TryReserve(target, action, receipt, budget);
            if (!reserved) return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
            return await RotationTransport.SendAsync(_transport, _timing.Clock, request, receipt, budget).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("Native rotation operation canceled.", cancellationToken);
        }
        catch (Exception exception) when (RotationTransport.IsTransportFailure(exception))
        {
            return TransportFailure(exception, reserved, budget);
        }
    }

    private bool IsClosed()
    {
        lock (_gate) return _disposed || _admission.IsClosed;
    }

    private SecretOutcome<HttpResponseMessage> TransportFailure(Exception exception, bool reserved, OperationBudget budget)
    {
        if (!reserved && exception is OperationCanceledException && _shutdown.IsCancellationRequested)
            return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
        budget.Check();
        if (!reserved && IsClosed())
            return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.Invalid));
        return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(exception is JsonException
            ? SecretErrorCode.UncertainResponse : SecretErrorCode.DispatchTransportFailure));
    }

    private bool TryReserve(SecretReference target, InfisicalRotationAction? action, InfisicalRotationReceipt? receipt,
        OperationBudget budget)
    {
        lock (_gate)
        {
            budget.Check();
            return !_disposed && !_admission.IsClosed && (action is null || receipt!.Begin(target, action.Value));
        }
    }

    internal async ValueTask<SecretOutcome<T>> ReadWireAsync<TWire, T>(InfisicalNativeAddress address,
        HttpRequestMessage request, SecretReference target, InfisicalRotationAction? action,
        InfisicalRotationReceipt? receipt, OperationBudget budget,
        Func<RotationWireContext, JsonTypeInfo<TWire>> metadata, Func<TWire, T> project)
        where TWire : class, IWireResponse where T : notnull
    {
        var sent = await SendConstructedAsync(address, request, target, action, receipt, budget).ConfigureAwait(false);
        if (!sent.IsSuccess) return sent.ConvertFailure<T>();
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
        using var response = sent.Value;
        using var custody = new RuntimeWireMaterialScope(32);
        var context = new RotationWireContext(new JsonSerializerOptions(custody.Context.Options));
        try
        {
            var wire = await WireMaterialScope.ReadAsync(response, _transport.ResponseLimit, metadata(context), budget.Token)
                .ConfigureAwait(false);
            budget.Check();
            return wire is null
                ? SecretOutcome<T>.Failure(new SecretError(action is null
                    ? SecretErrorCode.ResponseTooLarge : SecretErrorCode.UncertainResponseTooLarge))
                : SecretOutcome<T>.Success(project(wire));
        }
        catch (Exception exception) when (exception is JsonException or IOException or HttpRequestException or OperationCanceledException)
        {
            budget.Check();
            return SecretOutcome<T>.Failure(new SecretError(exception is JsonException
                ? SecretErrorCode.UncertainResponse : SecretErrorCode.DispatchTransportFailure));
        }
    }
}
