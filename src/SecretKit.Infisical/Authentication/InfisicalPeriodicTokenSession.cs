using System.Net;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Authentication;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

[assembly: InternalsVisibleTo("SecretKit.Hosting.Tests")]

namespace SecretKit.Infisical;

/// <summary>Host-verified lifetime model for the selected token and deployment.</summary>
public enum InfisicalTokenLifetime
{
    /// <summary>Policy is unestablished; a session cannot admit renewal.</summary>
    Unknown,
    /// <summary>A positive maximum TTL bounds lifetime from original issuance.</summary>
    Finite,
    /// <summary>Independently verified periodic renewal, optionally subject to an absolute ceiling.</summary>
    Periodic
}

/// <summary>
/// Host-asserted facts for this token and deployment, not defaults inferred from a login.
/// A finite ceiling is always measured from OriginalIssuedAt, including on renewal.
/// OriginalIssuedAt is verified original timing or an explicitly conservative lower bound;
/// a caller-observed request timestamp is not proof of server issuance.
/// Periodic semantics must have been independently verified; zero MaxTTL alone proves nothing.
/// </summary>
public sealed class InfisicalTokenLifetimeEvidence
{
    internal InfisicalUniversalLogin? Login { get; init; }
    /// <summary>Verified original issuance time or explicitly conservative lower bound; never reset by renewal.</summary>
    public required DateTimeOffset OriginalIssuedAt { get; init; }
    /// <summary>Expiry of the selected token, matching login evidence when bound to a login.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }
    /// <summary>The independently established finite or periodic policy.</summary>
    public required InfisicalTokenLifetime Lifetime { get; init; }
    /// <summary>Reported maximum TTL; finite policy requires a positive value.</summary>
    public required TimeSpan ReportedMaximumTtl { get; init; }
    /// <summary>Verified periodic interval, required only for periodic policy and longer than the renewal margin.</summary>
    public TimeSpan? Period { get; init; }
    /// <summary>Optional independently established absolute ceiling for periodic policy.</summary>
    public DateTimeOffset? AbsoluteLifetimeLimit { get; init; }
}

/// <summary>Local token usability and maintenance state; no remote readiness guarantee.</summary>
public enum InfisicalTokenSessionState
{
    /// <summary>The current token is locally usable before its renewal margin.</summary>
    Ready,
    /// <summary>The usable token has entered its explicit renewal margin.</summary>
    RenewalDue,
    /// <summary>One shared renewal request is in flight.</summary>
    Renewing,
    /// <summary>Observed expiry or absolute lifetime ceiling has elapsed.</summary>
    Expired,
    /// <summary>Explicitly authorized recovery is required; no fallback login occurs.</summary>
    RecoveryRequired,
    /// <summary>Admission is closed and the session's token generation has ended.</summary>
    Stopped
}

/// <summary>Evidence for one explicit renewal, independent of a waiter's cancellation.</summary>
public enum InfisicalRenewalEvidence
{
    /// <summary>No sending handoff has occurred.</summary>
    NotDispatched,
    /// <summary>Handoff occurred; the remote outcome may be unknown.</summary>
    PossiblyDispatched,
    /// <summary>A validated replacement token was published locally.</summary>
    Applied,
    /// <summary>The provider returned a recognized rejection.</summary>
    Rejected
}

/// <summary>Material-free, caller-retainable evidence; not an idempotency key.</summary>
public sealed class InfisicalTokenRenewal
{
    private int _evidence;
    /// <summary>Latest evidence retained even when a waiter cancels or shutdown begins.</summary>
    public InfisicalRenewalEvidence Evidence => (InfisicalRenewalEvidence)Volatile.Read(ref _evidence);
    internal void Record(InfisicalRenewalEvidence evidence) => Volatile.Write(location: ref _evidence, value: (int)evidence);
    internal DispatchEvidence Dispatch => Evidence switch
    {
        InfisicalRenewalEvidence.Applied => DispatchEvidence.Applied,
        InfisicalRenewalEvidence.Rejected => DispatchEvidence.Rejected,
        InfisicalRenewalEvidence.PossiblyDispatched => DispatchEvidence.PossiblyDispatched,
        _ => DispatchEvidence.NotDispatched
    };

    /// <summary>Returns evidence without token material.</summary>
    public override string ToString() => $"[InfisicalTokenRenewal:{Evidence}]";
}

/// <summary>
/// In-memory native renewal of one explicitly supplied token. Construction and token reads
/// start no worker. Loss, expiry, consumed bootstrap credentials or uncertain renewal require
/// a new explicitly authorized token/session; there is no login, persistence or mutation replay.
/// A null existing token explicitly represents token loss and starts recovery-required.
/// </summary>
public sealed class InfisicalPeriodicTokenSession : IInfisicalTokenSource, IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly HttpClient _transport;
    private readonly RuntimeWire _wire;
    private readonly TimeProvider _time;
    private readonly InfisicalTokenLifetimeEvidence _lifetime;
    private readonly TimeSpan _renewBefore;
    private readonly TimeSpan _requestTimeout;
    private readonly TimeSpan _shutdownTimeout;
    private readonly int _responseLimit;
    private readonly int _requestLimit;
    private readonly TimeSpan _operationTimeout;
    private readonly CancellationTokenSource _shutdown = new();
    private SecretMaterial? _token;
    private DateTimeOffset _expiresAt;
    private InfisicalTokenSessionState _state;
    private Task<SecretOutcome<InfisicalTokenRenewal>>? _renewalTask;
    private InfisicalTokenRenewal? _lastRenewal;
    private Task? _stopTask;
    private readonly TaskCompletionSource<Exception?> _retired = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task<Exception?> Retirement => _retired.Task;

    /// <summary>
    /// Copies this login's token using evidence bound by BindLifetimeEvidence. The login
    /// and session own independent material; disposing the login does not stop the session.
    /// </summary>
    public static InfisicalPeriodicTokenSession FromLogin(InfisicalUniversalLogin login,
        InfisicalTokenLifetimeEvidence verifiedEvidence, TimeSpan renewBefore,
        TimeSpan requestTimeout, InfisicalNetworkOptions? network = null, TimeProvider? timeProvider = null) =>
        new((login ?? throw new ArgumentNullException(nameof(login))).Origin,
            login.Token.Material, ValidateLoginEvidence(login, verifiedEvidence),
            renewBefore, requestTimeout, network ?? new(), timeProvider ?? login.TimeProvider, null, ownsTransport: true);

    private static InfisicalTokenLifetimeEvidence ValidateLoginEvidence(InfisicalUniversalLogin login,
        InfisicalTokenLifetimeEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (!ReferenceEquals(evidence.Login, login))
            throw new ArgumentException("Lifetime evidence must be bound to this login.", nameof(evidence));
        return evidence;
    }

    /// <summary>Copies an explicit token under host-verified lifetime evidence; null represents loss and requires recovery.</summary>
    /// <remarks>Construction acquires nothing and starts no worker. The host keeps its original material and borrowed pipeline.</remarks>
    public InfisicalPeriodicTokenSession(Uri origin, SecretMaterial? existingToken,
        InfisicalTokenLifetimeEvidence verifiedEvidence, TimeSpan renewBefore,
        TimeSpan requestTimeout, InfisicalNetworkOptions? network = null, TimeProvider? timeProvider = null)
        : this(origin, existingToken, verifiedEvidence, renewBefore, requestTimeout,
            network ?? new(), timeProvider, null, true)
    {
    }

    internal InfisicalPeriodicTokenSession(Uri origin, SecretMaterial? existingToken,
        InfisicalTokenLifetimeEvidence verifiedEvidence, TimeSpan renewBefore,
        TimeSpan requestTimeout, InfisicalNetworkOptions network, TimeProvider? timeProvider,
        HttpMessageHandler? transport, bool ownsTransport)
    {
        ArgumentNullException.ThrowIfNull(origin);
        ArgumentNullException.ThrowIfNull(verifiedEvidence);
        ArgumentNullException.ThrowIfNull(network);
        ValidateLoginBinding(origin, existingToken, verifiedEvidence);
        InfisicalTransportBinding.ValidateOrigin(origin, network);
        ValidateBudgets(renewBefore, requestTimeout, network);

        _time = timeProvider ?? TimeProvider.System;
        _lifetime = verifiedEvidence;
        _renewBefore = renewBefore;
        _requestTimeout = requestTimeout;
        _shutdownTimeout = network.ShutdownTimeout;
        _responseLimit = network.MaximumResponseBytes;
        _requestLimit = network.MaximumRequestBytes;
        _operationTimeout = network.OperationTimeout;
        _expiresAt = verifiedEvidence.ExpiresAt;
        _state = existingToken is not null && EstablishLifetime()
            ? InfisicalTokenSessionState.Ready : InfisicalTokenSessionState.RecoveryRequired;
        _binding = new(origin, network, transport, ownsTransport);
        try
        {
            if (_state == InfisicalTokenSessionState.Ready)
                _token = existingToken!.Copy();
            _transport = _binding.Client;
            _wire = new(_transport);
        }
        catch
        {
            // Construction failed after binding. Release local custody before propagating.
            _token?.Dispose();
            _binding.Dispose();
            throw;
        }
    }

    private readonly InfisicalTransportBinding _binding;

    private static void ValidateLoginBinding(Uri origin, SecretMaterial? existingToken,
        InfisicalTokenLifetimeEvidence verifiedEvidence)
    {
        if (verifiedEvidence.Login is { } login &&
            (!ReferenceEquals(existingToken, login.Token.Material) || origin != login.Origin))
            throw new ArgumentException("Lifetime evidence cannot authorize another token or origin.", nameof(verifiedEvidence));
    }

    private static void ValidateBudgets(TimeSpan renewBefore, TimeSpan requestTimeout, InfisicalNetworkOptions network)
    {
        if (renewBefore <= TimeSpan.Zero || renewBefore > TimeSpan.FromDays(1) ||
            !TransferLimits.IsValidTimeout(requestTimeout) ||
            !TransferLimits.IsValidByteBudget(network.MaximumResponseBytes) ||
            !TransferLimits.IsValidTimeout(network.ShutdownTimeout))
            throw new ArgumentException("Invalid renewal or network budget.");
    }

    private DateTimeOffset? LifetimeLimit => _lifetime.Lifetime == InfisicalTokenLifetime.Finite
        ? _lifetime.OriginalIssuedAt.ToUniversalTime() + _lifetime.ReportedMaximumTtl
        : _lifetime.AbsoluteLifetimeLimit;

    private bool EstablishLifetime()
    {
        DateTimeOffset now = _time.GetUtcNow();
        if (_lifetime.OriginalIssuedAt > now || _expiresAt <= _lifetime.OriginalIssuedAt ||
            _lifetime.ReportedMaximumTtl < TimeSpan.Zero ||
            _lifetime.ReportedMaximumTtl > TimeSpan.FromDays(36500))
            return false;
        if (!HasLifetimeEvidence(now)) return false;
        return (LifetimeLimit is not { } limit || (_expiresAt <= limit && limit > now)) &&
            _expiresAt > now;
    }

    private bool HasLifetimeEvidence(DateTimeOffset now) => _lifetime.Lifetime switch
    {
        InfisicalTokenLifetime.Finite => _lifetime.ReportedMaximumTtl > TimeSpan.Zero &&
            _lifetime.Period is null && _lifetime.AbsoluteLifetimeLimit is null &&
            _lifetime.ReportedMaximumTtl <= DateTimeOffset.MaxValue - _lifetime.OriginalIssuedAt,
        InfisicalTokenLifetime.Periodic => _lifetime.Period is { } period && period > _renewBefore &&
            period <= TimeSpan.FromDays(36500) && _expiresAt - now <= period,
        _ => false
    };

    /// <summary>The clock governing expiry, renewal and the original shutdown deadline.</summary>
    public TimeProvider TimeProvider => _time;

    /// <summary>The reported maximum TTL bound to this session's original lifetime evidence.</summary>
    /// <remarks>This is not a remote expiry observation. A zero maximum does not establish periodic policy.</remarks>
    [System.Text.Json.Serialization.JsonIgnore]
    public TimeSpan ReportedMaximumTtl => _lifetime.ReportedMaximumTtl;

    /// <summary>Current expiry minus the configured renewal margin; reading does not schedule work.</summary>
    public DateTimeOffset RenewalDueAt
    {
        get { lock (_gate) return _expiresAt - _renewBefore; }
    }

    /// <summary>The most recently started renewal receipt, or null before explicit renewal.</summary>
    public InfisicalTokenRenewal? LastRenewal
    {
        get { lock (_gate) return _lastRenewal; }
    }

    /// <summary>Current local state, updated against expiry and lifetime ceilings on access.</summary>
    public InfisicalTokenSessionState State
    {
        get
        {
            DateTimeOffset now = _time.GetUtcNow();
            lock (_gate)
            {
                UpdateDeadline(now);
                return _state;
            }
        }
    }

    private void UpdateDeadline(DateTimeOffset now)
    {
        if (_state is InfisicalTokenSessionState.Ready or InfisicalTokenSessionState.RenewalDue or
            InfisicalTokenSessionState.Renewing)
        {
            if (now >= _expiresAt || LifetimeLimit is { } limit && now >= limit)
            {
                _state = InfisicalTokenSessionState.Expired;
                _token?.Dispose();
                _token = null;
            }
            else if (_state != InfisicalTokenSessionState.Renewing && now >= _expiresAt - _renewBefore)
                _state = InfisicalTokenSessionState.RenewalDue;
        }
    }

    /// <summary>Returns a caller-owned copy without renewing; expired/lost sessions report RecoveryRequired.</summary>
    /// <exception cref="ObjectDisposedException">The session has stopped accepting token reads.</exception>
    public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset now = _time.GetUtcNow();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_state == InfisicalTokenSessionState.Stopped, this);
            UpdateDeadline(now);
            if (_state is InfisicalTokenSessionState.Expired or InfisicalTokenSessionState.RecoveryRequired)
                return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.RecoveryRequired)));
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new InfisicalAccessToken(_token!.Copy(), _expiresAt)));
        }
    }

    /// <summary>
    /// Concurrent waiters share the request, not their cancellation scopes. No automatic retries:
    /// the admitted operation establishes no safe replay, including after 429 or transport loss.
    /// LastRenewal is established before the send boundary and survives cancellation/shutdown.
    /// </summary>
    public async ValueTask<SecretOutcome<InfisicalTokenRenewal>> RenewAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        OperationDiagnosticStart? started = InfisicalDiagnostics.Capture(_time);
        DateTimeOffset now = _time.GetUtcNow();
        Task<SecretOutcome<InfisicalTokenRenewal>> task;
        TaskCompletionSource<SecretOutcome<InfisicalTokenRenewal>>? completion = null;
        SecretMaterial? ownedToken = null;
        DateTimeOffset expiresAt = default;
        InfisicalTokenRenewal? receipt = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_state == InfisicalTokenSessionState.Stopped, this);
            UpdateDeadline(now);
            if (_renewalTask is { IsCompleted: false })
                task = _renewalTask;
            else
            {
                if (_state is InfisicalTokenSessionState.Expired or InfisicalTokenSessionState.RecoveryRequired)
                    return SecretOutcome<InfisicalTokenRenewal>.Failure(new SecretError(SecretErrorCode.RecoveryRequired));
                receipt = _lastRenewal = new InfisicalTokenRenewal();
                ownedToken = _token!.Copy();
                expiresAt = _expiresAt;
                _state = InfisicalTokenSessionState.Renewing;
                completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
                task = _renewalTask = completion.Task;
            }
        }
        if (completion is not null)
            _ = CompleteRenewalAsync(completion, receipt!, ownedToken!, expiresAt, started);
        return await task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task CompleteRenewalAsync(TaskCompletionSource<SecretOutcome<InfisicalTokenRenewal>> completion,
        InfisicalTokenRenewal receipt, SecretMaterial ownedToken, DateTimeOffset expiresAt,
        OperationDiagnosticStart? started)
    {
        using var deferred = InfisicalDiagnostics.HoldPublication();
        var observation = new OperationObservation();
        var result = SecretOutcome<InfisicalTokenRenewal>.Failure(new SecretError(SecretErrorCode.Unknown));
        CancellationToken? canceled = null;
        Exception? fault = null;
        using (ownedToken)
        {
            try { result = await RenewCoreAsync(receipt, ownedToken, expiresAt, observation, deferred).ConfigureAwait(false); }
            catch (OperationCanceledException exception) { canceled = exception.CancellationToken; }
            catch (Exception error) { fault = InvalidateAfterFault(error); }
        }
        OperationTermination termination = fault is not null ? OperationTermination.Faulted :
            observation.Cancellation ?? OperationTermination.Completed;
        var diagnostic = new OperationCompletion(result.Error?.Code, receipt.Dispatch,
            termination, result.Error?.ResponseDetailLimitExceeded == true);
        OperationDiagnosticInterval? interval = InfisicalDiagnostics.Complete(started, _time, out var timingFailure);
        // Register export before signaling the shared asynchronous completion.
        // Even an inline transport must let the hosting worker leave RenewAsync
        // before a listener can synchronously wait for that worker to stop.
        Task export = ExportRenewalAsync(completion.Task, diagnostic, interval, deferred);
        SettleRenewal(completion, result, canceled, fault, timingFailure);
        await export.ConfigureAwait(false);
    }

    private static async Task ExportRenewalAsync(Task settled, OperationCompletion diagnostic,
        OperationDiagnosticInterval? interval, DiagnosticPublication.Scope deferred)
    {
        // Waiters retain the original result, cancellation or fault. Export only observes settlement.
        await settled.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        InfisicalDiagnostics.Emit(InfisicalOperation.Renewal, diagnostic, interval, deferred);
        deferred.Finish();
    }

    private static void SettleRenewal(TaskCompletionSource<SecretOutcome<InfisicalTokenRenewal>> completion,
        SecretOutcome<InfisicalTokenRenewal> result, CancellationToken? canceled, Exception? fault, Exception? timingFailure)
    {
        if (timingFailure is not null && (fault is null || SessionRetirement.Fatal(fault) is null))
            fault = timingFailure;
        if (canceled is { } token) completion.TrySetCanceled(token);
        else if (fault is not null) completion.TrySetException(fault);
        else completion.TrySetResult(result);
    }

    private Exception InvalidateAfterFault(Exception error)
    {
        // Do not consult a failing host clock again while invalidating the credential.
        lock (_gate)
        {
            _token?.Dispose();
            _token = null;
            if (_state is not InfisicalTokenSessionState.Stopped and not InfisicalTokenSessionState.Expired)
                _state = InfisicalTokenSessionState.RecoveryRequired;
        }
        return SessionRetirement.Fatal(error) ?? new InvalidOperationException("Token renewal failed.");
    }

    private async Task<SecretOutcome<InfisicalTokenRenewal>> RenewCoreAsync(InfisicalTokenRenewal receipt,
        SecretMaterial ownedToken, DateTimeOffset expiresAt, OperationObservation observation, DiagnosticPublication.Scope deferred)
    {
        DateTimeOffset sentAt = _time.GetUtcNow();
        TimeSpan remaining = expiresAt - sentAt;
        if (remaining <= TimeSpan.Zero) return FailRecovery(SecretErrorCode.Expired);
        TimeSpan timeout = remaining < _requestTimeout ? remaining : _requestTimeout;
        if (_operationTimeout < timeout) timeout = _operationTimeout;
        using var linked = new InfisicalOperationBudget(timeout, _time, caller: CancellationToken.None, shutdown: _shutdown.Token);
        try
        {
            using var custody = new RuntimeWireMaterialScope(8, credentialWrites: true);
            var serialized = SerializeRenewal(ownedToken, custody);
            if (!serialized.IsSuccess) return FailRecovery(serialized.Error!.Code);
            try
            {
                return await SendRenewalAsync(receipt, serialized.Value, custody, linked, sentAt, observation, deferred)
                    .ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(serialized.Value); }
        }
        catch (OperationCanceledException)
        {
            FailRecovery();
            observation.ObserveCancellation(linked.CancellationTermination());
            if (_shutdown.IsCancellationRequested) throw new OperationCanceledException(_shutdown.Token);
            return SecretOutcome<InfisicalTokenRenewal>.Failure(new SecretError(linked.CancellationCode(
                receipt.Evidence != InfisicalRenewalEvidence.NotDispatched)));
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException or JsonException or
            ArgumentOutOfRangeException or InvalidOperationException or NotSupportedException)
        {
            return FailRecovery(exception is HttpRequestException or IOException
                ? SecretErrorCode.DispatchTransportFailure : SecretErrorCode.UncertainResponse);
        }
    }

    private SecretOutcome<byte[]> SerializeRenewal(SecretMaterial token, RuntimeWireMaterialScope custody)
    {
        var input = new RenewIdentityAccessTokenInput { AccessToken = token };
        try
        {
            var serialized = BoundedJson.Serialize(writer =>
                JsonSerializer.Serialize(writer, input, custody.Context.RenewIdentityAccessTokenInput), _requestLimit);
            if (serialized.IsSuccess) return serialized;
            return SecretOutcome<byte[]>.Failure(new SecretError(serialized.Error?.Code == SecretErrorCode.RequestTooLarge
                ? SecretErrorCode.UncertainResponse : SecretErrorCode.Invalid));
        }
        catch (ArgumentException)
        {
            return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.CredentialUnavailable));
        }
    }

    private async Task<SecretOutcome<InfisicalTokenRenewal>> SendRenewalAsync(InfisicalTokenRenewal receipt,
        byte[] payload, RuntimeWireMaterialScope custody, InfisicalOperationBudget budget, DateTimeOffset sentAt,
        OperationObservation observation, DiagnosticPublication.Scope deferred)
    {
        using var content = new ByteArrayContent(payload);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var request = RuntimeWire.RenewIdentityAccessToken(content);
        HttpOperationMetadata.MarkMutation(request);
        _binding.BindRequest(request);
        budget.Check();
        receipt.Record(InfisicalRenewalEvidence.PossiblyDispatched);
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(deferred);
        using var response = await _wire.SendAsync(request, budget.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            return await RejectRenewalAsync(receipt, response, budget, observation).ConfigureAwait(false);
        var dto = await WireMaterialScope.ReadAsync(response, _responseLimit,
            custody.Context.RenewIdentityAccessTokenResult, budget.Token).ConfigureAwait(false);
        if (dto is null) return FailRecovery(SecretErrorCode.UncertainResponseTooLarge);
        if (!IsValidRenewal(dto)) return FailRecovery();
        DateTimeOffset expires = sentAt.AddSeconds(dto.ExpiresIn);
        if (LifetimeLimit is { } limit && expires > limit) expires = limit;
        if (expires - _time.GetUtcNow() <= _renewBefore) return FailRecovery();
        return PublishRenewal(receipt, dto.AccessToken, custody, budget, expires);
    }

    private async Task<SecretOutcome<InfisicalTokenRenewal>> RejectRenewalAsync(InfisicalTokenRenewal receipt,
        HttpResponseMessage response, InfisicalOperationBudget budget, OperationObservation observation)
    {
        // Even a rejection does not establish that the mutation can safely be replayed.
        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized or
            HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.UnprocessableEntity)
            receipt.Record(InfisicalRenewalEvidence.Rejected);
        var code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalAuthentication);
        FailRecovery();
        var failure = await InfisicalFailureResponse.ReadAsync<InfisicalTokenRenewal>(response,
            _responseLimit, _time, code, cancellationToken: budget.Token).ConfigureAwait(false);
        _shutdown.Token.ThrowIfCancellationRequested();
        if (budget.Expired) observation.ObserveCancellation(OperationTermination.DeadlineExceeded);
        return failure;
    }

    private bool IsValidRenewal(RenewIdentityAccessTokenResult dto)
    {
        double seconds = dto.ExpiresIn, maximumSeconds = dto.AccessTokenMaxTTL;
        if (dto.TokenType != "Bearer" ||
            !double.IsFinite(seconds) || seconds <= _renewBefore.TotalSeconds || seconds > 3153600000 ||
            !MatchesMaximumTtl(maximumSeconds) ||
            (_lifetime.Lifetime == InfisicalTokenLifetime.Periodic && seconds > _lifetime.Period!.Value.TotalSeconds))
            return false;
        return dto.AccessToken.Use(static text => text.Length is >= 1 and <= 16384 &&
            !text.ContainsAnyExcept(InfisicalOperationBudget.VisibleAsciiCharacters));
    }

    private bool MatchesMaximumTtl(double seconds) => double.IsFinite(seconds) && seconds >= 0 &&
        Math.Abs(seconds - _lifetime.ReportedMaximumTtl.TotalSeconds) <= 1e-6;

    private SecretOutcome<InfisicalTokenRenewal> PublishRenewal(InfisicalTokenRenewal receipt,
        SecretMaterial candidate, RuntimeWireMaterialScope custody, InfisicalOperationBudget budget, DateTimeOffset expires)
    {
        DateTimeOffset observedAt = _time.GetUtcNow();
        budget.Check();
        lock (_gate)
        {
            budget.Token.ThrowIfCancellationRequested();
            UpdateDeadline(observedAt);
            if (_state is not (InfisicalTokenSessionState.Expired or InfisicalTokenSessionState.RecoveryRequired or
                InfisicalTokenSessionState.Stopped))
            {
                _token!.Dispose();
                // The wire scope retains every rejected candidate. Only publication transfers it.
                custody.Transfer();
                _token = candidate;
                _expiresAt = expires;
                receipt.Record(InfisicalRenewalEvidence.Applied);
                _state = InfisicalTokenSessionState.Ready;
                return SecretOutcome<InfisicalTokenRenewal>.Success(receipt);
            }
        }
        return FailRecovery();
    }

    private SecretOutcome<InfisicalTokenRenewal> FailRecovery(SecretErrorCode code = SecretErrorCode.UncertainResponse)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_gate)
        {
            UpdateDeadline(now);
            _token?.Dispose();
            _token = null;
            if (_state is not InfisicalTokenSessionState.Stopped and not InfisicalTokenSessionState.Expired)
                _state = InfisicalTokenSessionState.RecoveryRequired;
        }
        return SecretOutcome<InfisicalTokenRenewal>.Failure(new SecretError(code));
    }

    /// <summary>Joins the same bounded stop result as StopAsync; does not revoke the remote token.</summary>
    public ValueTask DisposeAsync() => new(StopAsync());

    /// <summary>
    /// Ends this credential generation and cancels/drains its shared renewal within the
    /// configured shutdown bound. Does not dispose a host-owned transport or caller copies.
    /// </summary>
    /// <remarks>All callers share the original deadline and terminal result. Timeout does not kill
    /// host callbacks: cleanup remains owned and completes if pending work later returns.
    /// No late renewal can publish a token after stop.</remarks>
    /// <exception cref="TimeoutException">The public bound elapsed before owned cleanup completed.</exception>
    public Task StopAsync()
    {
        TaskCompletionSource completion;
        Task? pending;
        SecretMaterial? detached;
        lock (_gate)
        {
            if (_stopTask is not null) return _stopTask;
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _stopTask = completion.Task;
            _state = InfisicalTokenSessionState.Stopped;
            pending = _renewalTask;
            detached = _token;
            _token = null;
        }
        detached?.Dispose();
        _ = SessionRetirement.CompleteAsync(completion, () => DrainAsync(pending), _shutdownTimeout, _time, _retired);
        return completion.Task;
    }

    private async Task<Exception?> DrainAsync(Task? pending)
    {
        var cancellation = _shutdown.CancelAsync();
        try
        {
            var failure = await SessionRetirement.JoinAsync(cancellation).ConfigureAwait(false);
            failure = await SessionRetirement.JoinAsync(pending, failure, allowCancellation: true).ConfigureAwait(false);
            // A synchronous owned handler may block. Keep it inside the latched drain task.
            try { await Task.Run(_binding.Dispose).ConfigureAwait(false); }
            catch (Exception error) { failure = SessionRetirement.Combine(previous: failure, next: error); }
            return failure;
        }
        finally { _shutdown.Dispose(); }
    }

    /// <summary>Returns local state without token or deployment details.</summary>
    public override string ToString() => $"[InfisicalPeriodicTokenSession:{State}]";
}
