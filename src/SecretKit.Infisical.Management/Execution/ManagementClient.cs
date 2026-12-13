using System.Net;
using System.Net.Http.Headers;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical.Management;

/// <summary>
/// Executes typed administrative requests using explicitly selected credentials
/// and exact host grants. Borrows its transport and never chooses a fallback identity.
/// </summary>
public sealed class ManagementClient
{
    private readonly ManagementTransport _transport;
    private readonly TimeProvider _time;
    /// <summary>Gets this client's local binding identity for grants and receipts, not proof of provider permissions.</summary>
    public SecretAuthority Authority { get; } = new();

    /// <summary>Creates a client borrowing the transport; a null clock uses system UTC time for token expiry checks.</summary>
    public ManagementClient(ManagementTransport transport, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        _transport = transport;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Creates pre-dispatch evidence for this exact mutation request; retain it across cancellation or an unknown response.</summary>
    public ManagementReceipt CreateReceipt<T>(ManagementRequest<T> request) where T : notnull
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.IsMutation)
        {
            throw new ArgumentException("Only effectful requests have mutation receipts.");
        }
        return new ManagementReceipt(request, Authority);
    }

    /// <summary>
    /// Executes once after checking the selected authority, exact grant and mutation
    /// receipt. Null or mismatched grants deny access before token acquisition.
    /// Dispose successful material-bearing results and the caller-owned request.
    /// </summary>
    /// <remarks>
    /// Reads require no receipt; mutations require a fresh receipt from this client.
    /// Cancellation propagates and does not roll back remote effects. Keep the
    /// receipt when dispatch or response evidence is uncertain; execution never replays.
    /// </remarks>
    /// <exception cref="OperationCanceledException">The operation was canceled; inspect the retained receipt for known dispatch evidence.</exception>
    public async ValueTask<SecretOutcome<T>> ExecuteAsync<T>(ManagementRequest<T> request,
        ManagementAuthority authority, ManagementGrant? grant, ManagementReceipt? receipt = null,
        CancellationToken cancellationToken = default) where T : notnull
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(authority);
        using IDisposable export = InfisicalDiagnostics.Defer();
        var started = OperationTiming.Capture(_time);
        var observation = new OperationObservation();
        try
        {
            return await OperationBudget.RunAsync(_transport.OperationTimeout, _time,
                budget => ExecuteOnceAsync(request, authority, grant, receipt, budget.Token),
                observation,
                () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (observation.Completion is { } completion)
                ManagementDiagnostics.Emit(request.OperationId, completion,
                    OperationTiming.Complete(started, _time));
        }
    }

    private async ValueTask<SecretOutcome<T>> ExecuteOnceAsync<T>(ManagementRequest<T> request,
        ManagementAuthority authority, ManagementGrant? grant, ManagementReceipt? receipt,
        CancellationToken cancellationToken) where T : notnull
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (grant is null || !grant.Matches(Authority, authority, request.OperationId, request.Target))
        {
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Denied));
        }
        if (!AcceptsReceipt(request, receipt))
        {
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid));
        }

        byte[]? body = request.CopyBody(_transport.RequestLimit);
        if (body is { Length: 0 })
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.RequestTooLarge));
        try
        {
            using var content = body is null ? null : new ByteArrayContent(body);
            if (content is not null) content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using HttpRequestMessage message = await _transport.BuildAsync(request, content, cancellationToken).ConfigureAwait(false);
            return await DispatchAsync(request, authority, message, receipt, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (FatalException.Find(error) is { } fatal && !ReferenceEquals(error, fatal))
        {
            // Unwrap before the cancellation and transport translations discard the cause.
            ExceptionDispatchInfo.Throw(fatal);
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new OperationCanceledException("Management operation canceled.", cancellationToken);
        }
        catch (ManagementContractException error)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<T>.Failure(error.Error);
        }
        catch (Exception error) when (IsTransportFailure(error))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Unknown));
        }
        finally
        {
            if (body is not null) CryptographicOperations.ZeroMemory(body);
        }
    }

    private bool AcceptsReceipt<T>(ManagementRequest<T> request, ManagementReceipt? receipt) where T : notnull =>
        request.IsMutation
            ? receipt is not null && receipt.Matches(request, Authority) && receipt.Evidence == DispatchEvidence.NotDispatched
            : receipt is null;

    private static bool IsTransportFailure(Exception error) =>
        error is HttpRequestException or IOException or JsonException or InvalidOperationException or FormatException;

    private async ValueTask<SecretOutcome<T>> DispatchAsync<T>(ManagementRequest<T> request,
        ManagementAuthority authority, HttpRequestMessage message, ManagementReceipt? receipt,
        CancellationToken cancellationToken) where T : notnull
    {
        cancellationToken.ThrowIfCancellationRequested();
        SecretOutcome<InfisicalAccessToken> tokenOutcome =
            await authority.Tokens.GetTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!tokenOutcome.IsSuccess)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return tokenOutcome.ConvertFailure<T>();
        }
        using InfisicalAccessToken token = tokenOutcome.Value;
        cancellationToken.ThrowIfCancellationRequested();
        if (token.ExpiresAt is { } expiry && expiry <= _time.GetUtcNow())
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Expired));
        if (BearerHeader.CreateHeader(token.Material) is not { } authorization)
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid));
        message.Headers.Authorization = authorization;
        cancellationToken.ThrowIfCancellationRequested();
        if (receipt is not null && !receipt.TryBeginDispatch())
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid));
        HttpResponseMessage response = await _transport.SendAsync(message, cancellationToken).ConfigureAwait(false);
        return await ReadOwnedResponseAsync(request, response, receipt, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<SecretOutcome<T>> ReadOwnedResponseAsync<T>(ManagementRequest<T> request,
        HttpResponseMessage response, ManagementReceipt? receipt, CancellationToken cancellationToken) where T : notnull
    {
        SecretOutcome<T> outcome;
        try
        {
            outcome = await ReadResponseAsync(request, response, receipt, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception primary)
        {
            Exception? cleanup = OperationBudget.DisposeOwned(response);
            Exception? fatal = FatalException.Find(primary) ??
                (cleanup is null ? null : FatalException.Find(cleanup));
            if (fatal is not null) ExceptionDispatchInfo.Throw(fatal);
            throw;
        }

        if (OperationBudget.DisposeOwned(response) is { } failure)
        {
            Exception? fatal = FatalException.Find(failure);
            if (outcome.IsSuccess)
            {
                // Cleanup failed before publication. Release the result without losing known dispatch evidence.
                Exception? abandoned = OperationBudget.DisposeOwned(outcome.Value as IDisposable);
                ExceptionDispatchInfo.Throw(fatal ?? (abandoned is null ? null : FatalException.Find(abandoned)) ?? failure);
            }
            if (fatal is not null) ExceptionDispatchInfo.Throw(fatal);
        }
        return outcome;
    }

    private async ValueTask<SecretOutcome<T>> ReadResponseAsync<T>(ManagementRequest<T> request,
        HttpResponseMessage response, ManagementReceipt? receipt, CancellationToken cancellationToken) where T : notnull
    {
        if (response.StatusCode == HttpStatusCode.Accepted)
        {
            receipt?.Record(DispatchEvidence.Pending);
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Pending));
        }
        if ((int)response.StatusCode != request.SuccessStatus)
        {
            SecretErrorCode code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalManagement);
            RecordFailure(receipt, code, response.StatusCode);
            cancellationToken.ThrowIfCancellationRequested();
            return await HttpFailureResponse.ReadAsync<T>(response, _transport.ResponseLimit, _time,
                code, InfisicalErrorResponse.Project, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        T result = await request.ReadAsync(response, _transport.ResponseLimit, cancellationToken).ConfigureAwait(false);
        receipt?.Record(DispatchEvidence.Applied);
        // If cancellation wins after a complete response, preserve its known receipt,
        // but do not leak an owned material result that the caller cannot receive.
        if (cancellationToken.IsCancellationRequested)
        {
            if (OperationBudget.DisposeOwned(result as IDisposable) is { } cleanup &&
                FatalException.Find(cleanup) is { } fatal)
                ExceptionDispatchInfo.Throw(fatal);
            cancellationToken.ThrowIfCancellationRequested();
        }
        return SecretOutcome<T>.Success(result);
    }

    private static void RecordFailure(ManagementReceipt? receipt, SecretErrorCode code, HttpStatusCode status)
    {
        if (code == SecretErrorCode.Conflict)
            receipt?.Record(DispatchEvidence.Conflict);
        else if (code is SecretErrorCode.Invalid or SecretErrorCode.Denied or SecretErrorCode.Throttled ||
            status == HttpStatusCode.NotFound)
            receipt?.Record(DispatchEvidence.Rejected);
    }

    /// <summary>Returns a redacted marker without credentials or administrative scope.</summary>
    public override string ToString() => "[ManagementClient]";
}
