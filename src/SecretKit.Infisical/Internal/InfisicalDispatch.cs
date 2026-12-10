using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

internal sealed class InfisicalDispatch(InfisicalRequestChannel transport, IInfisicalTokenSource runtimeTokens,
    MutationReceiptIssuer receipts, SecretAuthority ownerAuthority, InfisicalOperationAdmission admission, InfisicalOperationTiming timing)
{
    internal async ValueTask<SecretOutcome<T>> ReadResponseAsync<T>(HttpRequestMessage request,
        OperationBudget budget, Func<HttpResponseMessage, int, CancellationToken, ValueTask<T?>> readBody,
        MutationReceipt? receipt = null, SecretReference? target = null,
        IInfisicalTokenSource? nativeTokens = null, InfisicalBulkReceipt? bulkReceipt = null,
        InfisicalInventoryContext? inventory = null, bool typedResponse = false) where T : class
    {
        CancellationToken cancellationToken = budget.Token;
        try
        {
            transport.Bind(request);
            budget.Check();
            SecretOutcome<InfisicalAccessToken> token = await InfisicalDiagnostics.InvokeHostAsync(budget,
                () => (nativeTokens ?? runtimeTokens).GetTokenAsync(cancellationToken)).ConfigureAwait(false);
            using InfisicalAccessToken? access = token.IsSuccess ? token.Value : null;
            budget.Check();
            if (!token.IsSuccess)
                return SecretOutcome<T>.Failure(token.Status, token.RetryAfter,
                    token.Reason == SecretFailureReason.None ? SecretFailureReason.CredentialUnavailable : token.Reason,
                    token.CorrelationId);
            if (access!.ExpiresAt <= timing.Clock.GetUtcNow())
                return SecretOutcome<T>.Failure(SecretStatus.Expired, reason: SecretFailureReason.CredentialUnavailable);
            if (InfisicalBearer.CreateHeader(access.Material) is not { } authorization)
                return SecretOutcome<T>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.CredentialUnavailable);
            request.Headers.Authorization = authorization;
            budget.Check();
            if (inventory is not null && !inventory.TryBeginRequest())
                return SecretOutcome<T>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.CollectionLimitExceeded);
            if (inventory is not null) request.Options.Set(HttpAttemptLimit.CountedByCaller, true);
            if (receipt is not null || bulkReceipt is not null) HttpOperationMetadata.MarkMutation(request);
            if (bulkReceipt is not null) bulkReceipt.BeginDispatch(receipts);
            else if (receipt is not null) receipts.BeginDispatch(receipt, target!);
            using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
            using HttpResponseMessage response = await (typedResponse
                ? transport.SendTypedAsync(request, cancellationToken) : transport.SendAsync(request, cancellationToken)).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                SecretStatus status = HttpStatusClassifier.Classify(response.StatusCode, HttpFailureProfile.InfisicalResource);
                if (receipt is not null)
                {
                    if ((int)response.StatusCode is >= 400 and < 500)
                        receipts.Record(receipt, status == SecretStatus.Conflict ? DispatchEvidence.Conflict : DispatchEvidence.Rejected);
                    else status = SecretStatus.Unknown;
                }
                budget.Check();
                int maximumBytes = Math.Min(transport.ResponseLimit, inventory?.RemainingBytes ?? transport.ResponseLimit);
                if (inventory is not null && response.Content.Headers.ContentLength > maximumBytes)
                {
                    inventory.Reasons.Add(InfisicalInventoryIncompleteReason.ByteLimit);
                    return ResponseFailure<T>(status, SecretFailureReason.ResponseTooLarge, receipt);
                }
                SecretOutcome<T> failure = await InfisicalFailureResponse.ReadAsync<T>(response, maximumBytes,
                    timing.Clock, status, consumeBytes: inventory is null ? null : count => { inventory.ConsumeBytes(count); },
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                return inventory?.ByteLimitExceeded == true
                    ? ResponseFailure<T>(status, SecretFailureReason.ResponseTooLarge, receipt) : failure;
            }
            if (response.Content.Headers.ContentLength > transport.ResponseLimit)
                return ResponseFailure<T>(SecretStatus.Invalid, SecretFailureReason.ResponseTooLarge, receipt);
            int effectiveLimit = inventory is null
                ? transport.ResponseLimit
                : Math.Max(0, Math.Min(transport.ResponseLimit, inventory.RemainingBytes));

            // Parse a late acknowledgement to retain any actual effect. The
            // operation owner checks the budget again before publication.
            T? value = await readBody(response, effectiveLimit, cancellationToken).ConfigureAwait(false);
            if (value is null)
                return ResponseFailure<T>(SecretStatus.Invalid, SecretFailureReason.ResponseTooLarge, receipt);
            return SecretOutcome<T>.Success(value);
        }
        catch (OperationCanceledException)
        {
            return ResponseFailure<T>(SecretStatus.Unavailable, budget.CancellationReason(), receipt);
        }
        catch (Exception error) when (error is HttpRequestException or IOException)
        {
            budget.Check();
            return ResponseFailure<T>(SecretStatus.Unavailable, SecretFailureReason.TransportFailure, receipt);
        }
        catch (JsonException error)
        {
            budget.Check();
            return ResponseFailure<T>(typedResponse && error is not StructuralJsonException
                ? SecretStatus.Unknown : SecretStatus.Invalid, SecretFailureReason.InvalidResponse, receipt);
        }
    }

    private static SecretOutcome<T> ResponseFailure<T>(SecretStatus status, SecretFailureReason reason,
        MutationReceipt? receipt) where T : notnull => SecretOutcome<T>.Failure(
            receipt?.Evidence == DispatchEvidence.PossiblyDispatched ? SecretStatus.Unknown : status, reason: reason);

    internal void RecordApplied(MutationReceipt receipt) => receipts.Record(receipt, DispatchEvidence.Applied);

    internal bool NativeTargetValid(SecretReference target, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt = null) =>
        target.BelongsTo(ownerAuthority) && target.Address is InfisicalNativeAddress address &&
        (authority is null || authority.Matches(ownerAuthority, address)) &&
        (receipt is null || (authority is not null && receipts.Owns(receipt) && receipt.IsFor(target) &&
            receipt.Evidence == DispatchEvidence.NotDispatched));

    internal async ValueTask<SecretOutcome<T>> NativeChildResponseAsync<T>(SecretReference target,
        InfisicalNativeOperation operation, Func<int, SecretOutcome<byte[]>>? serialize, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt,
        Func<HttpRequestMessage, OperationBudget, ValueTask<SecretOutcome<T>>> readResponse,
        OperationBudget parent) where T : class
    {
        using var budget = InfisicalOperationBudget.CreateChild(parent, timing.Timeout, timing.Clock, admission.Shutdown);
        return await NativeResponseAsync(target, operation, serialize, authority, receipt, readResponse, budget)
            .ConfigureAwait(false);
    }

    internal async ValueTask<SecretOutcome<T>> NativeResponseAsync<T>(SecretReference target,
        InfisicalNativeOperation operation, Func<int, SecretOutcome<byte[]>>? serialize, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt,
        Func<HttpRequestMessage, OperationBudget, ValueTask<SecretOutcome<T>>> readResponse,
        OperationBudget budget) where T : class
    {
        ArgumentNullException.ThrowIfNull(target);
        byte[]? payload = null;
        try
        {
            budget.Check();
            if (!NativeTargetValid(target, authority, receipt) ||
                (operation.Method != HttpMethod.Get && (authority is null || receipt is null)))
                return SecretOutcome<T>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
            var serialized = serialize?.Invoke(transport.RequestLimit);
            if (serialized is { IsSuccess: true }) payload = serialized.Value;
            budget.Check();
            if (serialized is { IsSuccess: false }) return serialized.ConvertFailure<T>();
            IDisposable operationLease = admission.Enter();
            try
            {
                using HttpRequestMessage request = NativeWireBindings.BuildNativeRequest(transport.Origin, (InfisicalNativeAddress)target.Address,
                    operation, payload, budget.Token);
                return await readResponse(request, budget).ConfigureAwait(false);
            }
            finally { operationLease.Dispose(); }
        }
        catch (OperationCanceledException)
        {
            return ResponseFailure<T>(SecretStatus.Unavailable, budget.CancellationReason(), receipt);
        }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }

    internal static void ValidateItemLimit(int count)
    {
        if (count is < 1 or > 1000) { throw new ArgumentOutOfRangeException(nameof(count)); }
    }
}
