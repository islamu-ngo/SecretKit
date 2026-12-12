using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicWire(InfisicalDynamicScope scope, DynamicClientState state,
    InfisicalRequestChannel transport, IInfisicalTokenSource runtimeTokens, TimeProvider clock)
{
    private const int MaximumSchemaMembers = 1024;
    internal const string DefinitionPath = "/api/v1/dynamic-secrets";
    internal const string LeasePath = DefinitionPath + "/leases";

    internal Func<int, SecretOutcome<byte[]>> Body(Action<Utf8JsonWriter> fields) => maximum =>
        InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectSlug", value: scope.ProjectSlug);
            writer.WriteString(propertyName: "environmentSlug", value: scope.EnvironmentSlug);
            writer.WriteString(propertyName: "path", value: scope.Path);
            fields(writer);
            writer.WriteEndObject();
        }, maximum);

    internal InfisicalNativeRequestIntent ReadIntent(string path) => new(HttpMethod.Get, path,
        new Dictionary<string, string>
        {
            ["projectSlug"] = scope.ProjectSlug,
            ["environmentSlug"] = scope.EnvironmentSlug,
            ["path"] = scope.Path
        });

    internal ValueTask<SecretOutcome<T>> SendTypedAsync<T>(InfisicalNativeRequestIntent intent,
        Func<HttpContent?, HttpRequestMessage> operation, Func<int, SecretOutcome<byte[]>>? serialize,
        InfisicalDynamicMutationReceipt? receipt, OperationBudget budget, JsonTypeInfo<T> metadata)
        where T : class, IWireResponse
    {
        return SendCoreAsync(intent, operation, serialize, receipt, budget, ReadBodyAsync);

        // Read through EOF before mutation evidence is interpreted by the owner.
        async ValueTask<SecretOutcome<T>> ReadBodyAsync(HttpResponseMessage response, CancellationToken token)
        {
            try
            {
                var limits = new StreamingJsonLimits(MaximumMembers: MaximumSchemaMembers, MaximumPropertyLength: 1024, MaximumStringLength: 65536);
                T? parsed = receipt is null
                    ? await WireMaterialScope.ReadAsync(response, transport.ResponseLimit, metadata, token, limits).ConfigureAwait(false)
                    : await WireMaterialScope.ReadAcknowledgementAsync(response, transport.ResponseLimit, metadata, token, limits).ConfigureAwait(false);
                return parsed is null
                    ? Failure<T>(receipt, code: SecretErrorCode.ResponseTooLarge, uncertainCode: SecretErrorCode.UncertainResponseTooLarge)
                    : SecretOutcome<T>.Success(parsed);
            }
            catch (JsonException error) when (error is not StructuralJsonException &&
                (int)response.StatusCode == T.SuccessStatus)
            {
                return receipt is null
                    ? SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid))
                    : Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
            }
        }
    }

    internal async ValueTask<SecretOutcome<T>> SendCoreAsync<T>(InfisicalNativeRequestIntent intent,
        Func<HttpContent?, HttpRequestMessage> operation,
        Func<int, SecretOutcome<byte[]>>? serialize, InfisicalDynamicMutationReceipt? receipt, OperationBudget linked,
        Func<HttpResponseMessage, CancellationToken, ValueTask<SecretOutcome<T>>> readBody) where T : notnull
    {
        byte[]? payload = null;
        try
        {
            linked.Check();
            state.PrepareSend();
            var serialized = serialize?.Invoke(transport.RequestLimit);
            if (serialized is { IsSuccess: true }) payload = serialized.Value;
            linked.Check();
            if (serialized is { IsSuccess: false }) return serialized.ConvertFailure<T>();
            return await SendPayloadAsync(intent, operation, payload, receipt, linked, readBody).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return SecretOutcome<T>.Failure(new SecretError(linked.CancellationCode(Uncertain(receipt))));
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            linked.Check();
            return Failure<T>(receipt, code: SecretErrorCode.TransportFailure, uncertainCode: SecretErrorCode.DispatchTransportFailure);
        }
        catch (JsonException)
        {
            linked.Check();
            return Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
        }
        finally
        {
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }

    private async ValueTask<SecretOutcome<T>> SendPayloadAsync<T>(InfisicalNativeRequestIntent intent,
        Func<HttpContent?, HttpRequestMessage> operation, byte[]? payload,
        InfisicalDynamicMutationReceipt? receipt, OperationBudget linked,
        Func<HttpResponseMessage, CancellationToken, ValueTask<SecretOutcome<T>>> readBody) where T : notnull
    {
        using ByteArrayContent? content = payload is null ? null : new ByteArrayContent(payload);
        if (payload is not null)
        {
            content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        linked.Check();
        using HttpRequestMessage request = operation(content);
        if (!intent.TryBind(request, transport.Origin))
            return Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
        SecretOutcome<InfisicalAccessToken> supplied =
            await InfisicalDiagnostics.InvokeHostAsync(linked, () => runtimeTokens.GetTokenAsync(linked.Token)).ConfigureAwait(false);
        if (!supplied.IsSuccess)
        {
            linked.Check();
            return supplied.ConvertFailure<T>();
        }
        using InfisicalAccessToken access = supplied.Value;
        linked.Check();
        if (access.ExpiresAt <= clock.GetUtcNow())
            return Failure<T>(receipt, code: SecretErrorCode.Expired, uncertainCode: SecretErrorCode.Unknown);
        if (InfisicalBearer.CreateHeader(access.Material) is not { } authorization)
            return Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
        request.Headers.Authorization = authorization;
        linked.Check();
        if (receipt is not null)
        {
            HttpOperationMetadata.MarkMutation(request);
            if (!receipt.Begin())
                return Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
        }
        return await DispatchAsync(request, receipt, linked, readBody).ConfigureAwait(false);
    }

    private async ValueTask<SecretOutcome<T>> DispatchAsync<T>(HttpRequestMessage request,
        InfisicalDynamicMutationReceipt? receipt, OperationBudget linked,
        Func<HttpResponseMessage, CancellationToken, ValueTask<SecretOutcome<T>>> readBody) where T : notnull
    {
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(linked.CallbackObservations);
        using HttpResponseMessage response = await transport.SendAsync(request, linked.Token).ConfigureAwait(false);
        if (response.RequestMessage?.RequestUri is { } returnedUri &&
            returnedUri != request.RequestUri)
        {
            return Failure<T>(receipt, code: SecretErrorCode.InvalidResponse, uncertainCode: SecretErrorCode.UncertainResponse);
        }
        if (!response.IsSuccessStatusCode)
        {
            SecretErrorCode code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalDynamic);
            if (receipt is not null && (int)response.StatusCode is >= 400 and < 500)
            {
                receipt.Record(code == SecretErrorCode.Conflict ? DispatchEvidence.Conflict : DispatchEvidence.Rejected);
            }
            if (Uncertain(receipt)) code = SecretErrorCode.Unknown;
            return await InfisicalFailureResponse.ReadAsync<T>(response, transport.ResponseLimit, clock,
                code, cancellationToken: linked.Token).ConfigureAwait(false);
        }
        return await readBody(response, linked.Token).ConfigureAwait(false);
    }

    private static bool Uncertain(InfisicalDynamicMutationReceipt? receipt) =>
        receipt?.Evidence == DispatchEvidence.PossiblyDispatched;

    private static SecretOutcome<T> Failure<T>(InfisicalDynamicMutationReceipt? receipt,
        SecretErrorCode code, SecretErrorCode uncertainCode) where T : notnull =>
        SecretOutcome<T>.Failure(new SecretError(Uncertain(receipt) ? uncertainCode : code));
}
