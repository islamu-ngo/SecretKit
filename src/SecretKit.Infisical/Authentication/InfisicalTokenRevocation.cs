using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

public sealed partial class InfisicalProofAuthentication
{
    /// <summary>Creates single-dispatch revocation evidence bound to this authentication client.</summary>
    public InfisicalTokenRevocationReceipt CreateRevocationReceipt()
    {
        _lease.ThrowIfDisposed(this);
        return new(this);
    }

    /// <summary>
    /// Revokes the explicitly supplied token through its native route. Success means
    /// provider acknowledgement, not an independently observed invalidation effect.
    /// No token source, fallback, renewal or replay is invoked.
    /// </summary>
    public async ValueTask<SecretOutcome<InfisicalTokenRevocationReceipt>> RevokeTokenAsync(SecretMaterial token,
        InfisicalTokenRevocationReceipt receipt, CancellationToken cancellationToken = default)
    {
        _lease.BeginOperation(this, cancellationToken);
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_operationTimeout, _time,
                InfisicalOperation.Revocation, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lease.EndOperation();
        }

        async ValueTask<SecretOutcome<InfisicalTokenRevocationReceipt>> ExecuteAsync(OperationBudget budget)
        {
            CancellationToken operationToken = budget.Token;
            ArgumentNullException.ThrowIfNull(token);
            ArgumentNullException.ThrowIfNull(receipt);
            operationToken.ThrowIfCancellationRequested();
            if (!ReferenceEquals(receipt.Owner, this) || receipt.Evidence != DispatchEvidence.NotDispatched)
                return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Invalid);
            byte[]? payload = InfisicalOperationBudget.SerializeAccessToken(token, _requestLimit);
            try
            {
                if (payload is null)
                    return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Invalid);
                if (payload.Length == 0)
                    return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.RequestTooLarge);
                using var content = new ByteArrayContent(payload);
                content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                using var request = RuntimeWire.RevokeIdentityAccessToken(content);
                _binding.BindRequest(request);
                budget.Check();
                request.Options.Set(SecretKitRequestOptions.NonIdempotentKey, true);
                if (!receipt.TryBeginDispatch()) return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Invalid);
                using var response = await _wire.SendAsync(request, operationToken).ConfigureAwait(false);
                if (response.StatusCode != HttpStatusCode.OK)
                {
                    SecretStatus status = response.StatusCode switch
                    {
                        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => SecretStatus.Denied,
                        HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity => SecretStatus.Invalid,
                        HttpStatusCode.TooManyRequests => SecretStatus.Throttled,
                        HttpStatusCode.ServiceUnavailable => SecretStatus.Unavailable,
                        _ => SecretStatus.Unknown
                    };
                    if ((int)response.StatusCode is >= 400 and < 500 && status != SecretStatus.Unknown)
                        receipt.Record(DispatchEvidence.Rejected);
                    return await InfisicalFailureResponse.ReadAsync<InfisicalTokenRevocationReceipt>(response,
                        _responseLimit, _time, status, resource: false, cancellationToken: operationToken).ConfigureAwait(false);
                }
                using var custody = new WireMaterialScope(8);
                var dto = await WireMaterialScope.ReadAsync(response, _responseLimit,
                    custody.Context.RevokeIdentityAccessTokenResult, operationToken).ConfigureAwait(false);
                if (dto is null)
                    return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.ResponseTooLarge);
                receipt.Record(DispatchEvidence.Applied);
                operationToken.ThrowIfCancellationRequested();
                return SecretOutcome<InfisicalTokenRevocationReceipt>.Success(receipt);
            }
            catch (OperationCanceledException) { throw new OperationCanceledException("Token revocation canceled.", operationToken); }
            catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException or NotSupportedException)
            {
                return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(SecretStatus.Unknown,
                    reason: error is HttpRequestException or IOException ? SecretFailureReason.TransportFailure : SecretFailureReason.InvalidResponse);
            }
            finally
            {
                if (payload is not null) CryptographicOperations.ZeroMemory(payload);
            }
        }
    }
}

/// <summary>Single-use dispatch evidence. No reconciliation or remote rollback is implied.</summary>
public sealed class InfisicalTokenRevocationReceipt
{
    internal InfisicalTokenRevocationReceipt(object owner) => Owner = owner;
    internal object Owner { get; }
    private int _evidence;
    /// <summary>Local dispatch or acknowledgement evidence; retain it after cancellation or transport loss.</summary>
    public DispatchEvidence Evidence => (DispatchEvidence)Volatile.Read(ref _evidence);
    internal bool TryBeginDispatch() => Interlocked.CompareExchange(ref _evidence,
        (int)DispatchEvidence.PossiblyDispatched, (int)DispatchEvidence.NotDispatched) == (int)DispatchEvidence.NotDispatched;
    internal void Record(DispatchEvidence evidence) => Volatile.Write(ref _evidence, (int)evidence);
    /// <summary>Returns evidence without token material.</summary>
    public override string ToString() => $"[InfisicalTokenRevocationReceipt:{Evidence}]";
}
