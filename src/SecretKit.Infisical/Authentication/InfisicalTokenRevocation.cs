using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Authentication;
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
                InfisicalOperation.Revocation, budget => ExecuteRevocationAsync(token, receipt, budget),
                () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lease.EndOperation();
        }
    }

    private async ValueTask<SecretOutcome<InfisicalTokenRevocationReceipt>> ExecuteRevocationAsync(
        SecretMaterial token, InfisicalTokenRevocationReceipt receipt, OperationBudget budget)
    {
        CancellationToken operationToken = budget.Token;
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(receipt);
        operationToken.ThrowIfCancellationRequested();
        if (!ReferenceEquals(receipt.Owner, this) || receipt.Evidence != DispatchEvidence.NotDispatched)
            return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(new SecretError(SecretErrorCode.Invalid));
        var serialized = InfisicalOperationBudget.SerializeAccessToken(token, _requestLimit);
        if (!serialized.IsSuccess) return serialized.ConvertFailure<InfisicalTokenRevocationReceipt>();
        byte[] payload = serialized.Value;
        try
        {
            return await DispatchRevocationAsync(payload, receipt, budget).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw new OperationCanceledException("Token revocation canceled.", operationToken);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or
            InvalidOperationException or NotSupportedException)
        {
            return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(new SecretError(
                error is HttpRequestException or IOException ? SecretErrorCode.DispatchTransportFailure : SecretErrorCode.UncertainResponse));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private async ValueTask<SecretOutcome<InfisicalTokenRevocationReceipt>> DispatchRevocationAsync(
        byte[] payload, InfisicalTokenRevocationReceipt receipt, OperationBudget budget)
    {
        CancellationToken operationToken = budget.Token;
        using var content = new ByteArrayContent(payload);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var request = RuntimeWire.RevokeIdentityAccessToken(content);
        _binding.BindRequest(request);
        budget.Check();
        HttpOperationMetadata.MarkMutation(request);
        if (!receipt.TryBeginDispatch())
            return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(new SecretError(SecretErrorCode.Invalid));
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
        using var response = await _wire.SendAsync(request, operationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            return await InfisicalAuthenticationResponse.ReadFailureAsync<InfisicalTokenRevocationReceipt>(
                response, _responseLimit, _time, receipt.Record, operationToken).ConfigureAwait(false);

        using var custody = new RuntimeWireMaterialScope(8);
        var dto = await WireMaterialScope.ReadAsync(response, _responseLimit,
            custody.Context.RevokeIdentityAccessTokenResult, operationToken).ConfigureAwait(false);
        if (dto is null)
            return SecretOutcome<InfisicalTokenRevocationReceipt>.Failure(new SecretError(SecretErrorCode.UncertainResponseTooLarge));
        receipt.Record(DispatchEvidence.Applied);
        operationToken.ThrowIfCancellationRequested();
        return SecretOutcome<InfisicalTokenRevocationReceipt>.Success(receipt);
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
    internal bool TryBeginDispatch() => Interlocked.CompareExchange(location1: ref _evidence,
        value: (int)DispatchEvidence.PossiblyDispatched, comparand: (int)DispatchEvidence.NotDispatched) == (int)DispatchEvidence.NotDispatched;
    internal void Record(DispatchEvidence evidence) => Volatile.Write(location: ref _evidence, value: (int)evidence);
    /// <summary>Returns evidence without token material.</summary>
    public override string ToString() => $"[InfisicalTokenRevocationReceipt:{Evidence}]";
}
