using System.Net;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Secrets;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical.Internal;

internal sealed class InfisicalDispatch(InfisicalRequestChannel transport, IInfisicalTokenSource runtimeTokens,
    MutationReceiptIssuer receipts, SecretAuthority ownerAuthority, InfisicalOperationAdmission admission, InfisicalOperationTiming timing)
{
    internal ValueTask<SecretOutcome<T>> ReadResponseAsync<T>(HttpRequestMessage request,
        OperationBudget budget, Func<HttpResponseMessage, int, CancellationToken, ValueTask<T?>> readBody,
        MutationReceipt? receipt = null, SecretReference? target = null,
        IInfisicalTokenSource? nativeTokens = null, InfisicalBulkReceipt? bulkReceipt = null,
        InfisicalInventoryContext? inventory = null, bool typedResponse = false) where T : class =>
        ReadResponseAsync(request, budget, readBody, SecretOutcome<T>.Success, receipt, target, nativeTokens,
            bulkReceipt, inventory, typedResponse);

    internal async ValueTask<SecretOutcome<T>> ReadResponseAsync<TWire, T>(HttpRequestMessage request,
        OperationBudget budget, Func<HttpResponseMessage, int, CancellationToken, ValueTask<TWire?>> readBody,
        Func<TWire, SecretOutcome<T>> observe, MutationReceipt? receipt = null, SecretReference? target = null,
        IInfisicalTokenSource? nativeTokens = null, InfisicalBulkReceipt? bulkReceipt = null,
        InfisicalInventoryContext? inventory = null, bool typedResponse = false) where TWire : class where T : class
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
                return token.ConvertFailure<T>();
            if (Authorize(request, access!) is { } failure)
                return SecretOutcome<T>.Failure(failure);
            budget.Check();
            if (!TryBeginDispatch(request, receipt, target, bulkReceipt, inventory))
                return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.CollectionResultUnknown));
            using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
            HttpResponseMessage response = await (typedResponse
                ? transport.SendTypedAsync(request, cancellationToken) : transport.SendAsync(request, cancellationToken)).ConfigureAwait(false);
            return await SettleResponseAsync(response, budget, receipt, inventory, readBody, observe).ConfigureAwait(false);
        }
        catch (Exception error) when (FatalException.Find(error) is { } fatal)
        {
            ExceptionDispatchInfo.Throw(fatal);
            throw;
        }
        catch (OperationCanceledException)
        {
            return SecretOutcome<T>.Failure(new SecretError(budget.CancellationCode(Uncertain(receipt))));
        }
        catch (Exception error) when (error is HttpRequestException or IOException)
        {
            return TransportFailure<T>(budget, receipt);
        }
        catch (JsonException error)
        {
            budget.Check();
            return SecretOutcome<T>.Failure(JsonFailure(error, receipt, typedResponse));
        }
    }

    private SecretError? Authorize(HttpRequestMessage request, InfisicalAccessToken access)
    {
        if (access.ExpiresAt <= timing.Clock.GetUtcNow())
            return new SecretError(SecretErrorCode.CredentialExpired);
        if (InfisicalBearer.CreateHeader(access.Material) is not { } authorization)
            return new SecretError(SecretErrorCode.CredentialUnavailable);
        request.Headers.Authorization = authorization;
        return null;
    }

    private bool TryBeginDispatch(HttpRequestMessage request, MutationReceipt? receipt, SecretReference? target,
        InfisicalBulkReceipt? bulkReceipt, InfisicalInventoryContext? inventory)
    {
        if (inventory is not null && !inventory.TryBeginRequest())
            return false;
        if (inventory is not null) request.Options.Set(HttpAttemptLimit.CountedByCaller, value: true);
        if (receipt is not null || bulkReceipt is not null) HttpOperationMetadata.MarkMutation(request);
        if (bulkReceipt is not null) bulkReceipt.BeginDispatch(receipts);
        else if (receipt is not null) receipts.BeginDispatch(receipt, target!);
        return true;
    }

    private async ValueTask<SecretOutcome<T>> SettleResponseAsync<TWire, T>(HttpResponseMessage response,
        OperationBudget budget, MutationReceipt? receipt, InfisicalInventoryContext? inventory,
        Func<HttpResponseMessage, int, CancellationToken, ValueTask<TWire?>> readBody,
        Func<TWire, SecretOutcome<T>> observe) where TWire : class where T : class
    {
        SecretOutcome<T> outcome;
        try
        {
            outcome = response.IsSuccessStatusCode
                ? await DecodeSuccessAsync(response, receipt, inventory, readBody, observe, budget.Token).ConfigureAwait(false)
                : await DecodeFailureAsync<T>(response, budget, receipt, inventory).ConfigureAwait(false);
        }
        catch (Exception primary)
        {
            // Preserve the decoding exception unless cleanup alone encountered a fatal error.
            if (OperationBudget.DisposeOwned(response) is { } cleanup &&
                FatalException.Find(primary) is null && FatalException.Find(cleanup) is { } fatal)
                ExceptionDispatchInfo.Throw(fatal);
            throw;
        }

        return OperationBudget.DisposeOwned(response) is { } failure
            ? HandleCleanupFailure(failure, outcome, budget, receipt)
            : outcome;
    }

    private static SecretOutcome<T> HandleCleanupFailure<T>(Exception failure, SecretOutcome<T> outcome,
        OperationBudget budget, MutationReceipt? receipt) where T : class
    {
        Exception? fatalFailure = FatalException.Find(failure);
        if (!outcome.IsSuccess)
        {
            if (fatalFailure is not null) ExceptionDispatchInfo.Throw(fatalFailure);
            return outcome;
        }

        // Some readers transfer ownership to the result; others retain it in
        // their parsing scope unless this method successfully returns the DTO.
        Exception? abandoned = OperationBudget.DisposeOwned(outcome.Value as IDisposable);
        fatalFailure ??= abandoned is null ? null : FatalException.Find(abandoned);
        if (fatalFailure is not null) ExceptionDispatchInfo.Throw(fatalFailure);
        return TransportFailure<T>(budget, receipt);
    }

    private async ValueTask<SecretOutcome<T>> DecodeSuccessAsync<TWire, T>(HttpResponseMessage response,
        MutationReceipt? receipt, InfisicalInventoryContext? inventory,
        Func<HttpResponseMessage, int, CancellationToken, ValueTask<TWire?>> readBody,
        Func<TWire, SecretOutcome<T>> observe, CancellationToken cancellationToken) where TWire : class where T : class
    {
        if (response.Content.Headers.ContentLength > transport.ResponseLimit)
            return OversizedResponse<T>(receipt);
        int effectiveLimit = inventory is null
            ? transport.ResponseLimit
            : Math.Max(val1: 0, val2: Math.Min(val1: transport.ResponseLimit, val2: inventory.RemainingBytes));

        // Validate and record a late acknowledgement before response teardown.
        // The operation owner checks the budget again before publication.
        TWire? value = await readBody(response, effectiveLimit, cancellationToken).ConfigureAwait(false);
        return value is null ? OversizedResponse<T>(receipt) : observe(value);
    }

    private async ValueTask<SecretOutcome<T>> DecodeFailureAsync<T>(HttpResponseMessage response,
        OperationBudget budget, MutationReceipt? receipt, InfisicalInventoryContext? inventory) where T : class
    {
        SecretErrorCode code = ClassifyFailure(response.StatusCode, receipt);
        budget.Check();
        int maximumBytes = Math.Min(val1: transport.ResponseLimit, val2: inventory?.RemainingBytes ?? transport.ResponseLimit);
        var failure = await InfisicalFailureResponse.ReadAsync<T>(response, maximumBytes,
            timing.Clock, code, consumeBytes: inventory is null ? null : count => { inventory.ConsumeBytes(count); },
            cancellationToken: budget.Token).ConfigureAwait(false);
        if (failure.Error?.ResponseDetailLimitExceeded == true) inventory?.MarkByteLimit();
        return failure;
    }

    private SecretErrorCode ClassifyFailure(HttpStatusCode status, MutationReceipt? receipt)
    {
        SecretErrorCode code = HttpStatusClassifier.ClassifyCode(status, HttpFailureProfile.InfisicalResource);
        if (receipt is null) return code;
        if ((int)status is < 400 or >= 500) return SecretErrorCode.Unknown;
        receipts.Record(receipt, code == SecretErrorCode.Conflict ? DispatchEvidence.Conflict : DispatchEvidence.Rejected);
        return code;
    }

    private static SecretError JsonFailure(JsonException error, MutationReceipt? receipt, bool typedResponse) =>
        new(Uncertain(receipt) || typedResponse && error is not StructuralJsonException
            ? SecretErrorCode.UncertainResponse : SecretErrorCode.InvalidResponse);

    private static SecretOutcome<T> TransportFailure<T>(OperationBudget budget, MutationReceipt? receipt) where T : class
    {
        budget.Check();
        return SecretOutcome<T>.Failure(new SecretError(Uncertain(receipt)
            ? SecretErrorCode.DispatchTransportFailure : SecretErrorCode.TransportFailure));
    }

    private static bool Uncertain(MutationReceipt? receipt) => receipt?.Evidence == DispatchEvidence.PossiblyDispatched;

    private static SecretOutcome<T> OversizedResponse<T>(MutationReceipt? receipt) where T : notnull =>
        SecretOutcome<T>.Failure(new SecretError(Uncertain(receipt)
            ? SecretErrorCode.UncertainResponseTooLarge : SecretErrorCode.ResponseTooLarge));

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
                return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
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
            return SecretOutcome<T>.Failure(new SecretError(budget.CancellationCode(Uncertain(receipt))));
        }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }

    internal static void ValidateItemLimit(int count)
    {
        if (count is < 1 or > 1000) { throw new ArgumentOutOfRangeException(nameof(count)); }
    }
}
