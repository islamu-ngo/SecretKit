using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Dynamic;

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
            writer.WriteString("projectSlug", scope.ProjectSlug);
            writer.WriteString("environmentSlug", scope.EnvironmentSlug);
            writer.WriteString("path", scope.Path);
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
                var limits = new StreamingJsonLimits(MaximumSchemaMembers, 1024, 65536);
                T? parsed = receipt is null
                    ? await WireMaterialScope.ReadAsync(response, transport.ResponseLimit, metadata, token, limits).ConfigureAwait(false)
                    : await WireMaterialScope.ReadAcknowledgementAsync(response, transport.ResponseLimit, metadata, token, limits).ConfigureAwait(false);
                return parsed is null
                    ? Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.ResponseTooLarge)
                    : SecretOutcome<T>.Success(parsed);
            }
            catch (JsonException error) when (error is not StructuralJsonException &&
                (int)response.StatusCode == T.SuccessStatus)
            {
                return receipt is null
                    ? SecretOutcome<T>.Failure(SecretStatus.Invalid)
                    : Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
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
            using ByteArrayContent? content = payload is null ? null : new ByteArrayContent(payload);
            if (payload is not null)
            {
                content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }
            linked.Check();
            using HttpRequestMessage request = operation(content);
            if (!intent.TryBind(request, transport.Origin))
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            SecretOutcome<InfisicalAccessToken> supplied =
                await InfisicalDiagnostics.InvokeHostAsync(linked, () => runtimeTokens.GetTokenAsync(linked.Token)).ConfigureAwait(false);
            if (!supplied.IsSuccess)
            {
                linked.Check();
                return SecretOutcome<T>.Failure(supplied.Status, supplied.RetryAfter,
                    supplied.Reason == SecretFailureReason.None ? SecretFailureReason.CredentialUnavailable : supplied.Reason,
                    supplied.CorrelationId);
            }
            using InfisicalAccessToken access = supplied.Value;
            linked.Check();
            if (access.ExpiresAt <= clock.GetUtcNow())
                return Failure<T>(SecretStatus.Expired, receipt);
            if (InfisicalBearer.CreateHeader(access.Material) is not { } authorization)
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            request.Headers.Authorization = authorization;
            linked.Check();
            if (receipt is not null) HttpOperationMetadata.MarkMutation(request);
            if (receipt is not null && !receipt.Begin())
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(linked.CallbackObservations);
            using HttpResponseMessage response = await transport.SendAsync(request, linked.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } returnedUri &&
                returnedUri != request.RequestUri)
            {
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            }
            if (!response.IsSuccessStatusCode)
            {
                SecretStatus status = HttpStatusClassifier.Classify(response.StatusCode, HttpFailureProfile.InfisicalDynamic);
                if (receipt is not null && (int)response.StatusCode is >= 400 and < 500)
                {
                    receipt.Record(status == SecretStatus.Conflict ? DispatchEvidence.Conflict : DispatchEvidence.Rejected);
                }
                if (receipt?.Evidence == DispatchEvidence.PossiblyDispatched) status = SecretStatus.Unknown;
                return await InfisicalFailureResponse.ReadAsync<T>(response, transport.ResponseLimit, clock,
                    status, cancellationToken: linked.Token).ConfigureAwait(false);
            }
            return await readBody(response, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Failure<T>(SecretStatus.Unavailable, receipt, linked.CancellationReason());
        }
        catch (HttpRequestException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Unavailable, receipt, SecretFailureReason.TransportFailure);
        }
        catch (IOException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Unavailable, receipt, SecretFailureReason.TransportFailure);
        }
        catch (JsonException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
        }
        finally
        {
            if (payload is not null)
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    private static SecretOutcome<T> Failure<T>(SecretStatus status, InfisicalDynamicMutationReceipt? receipt,
        SecretFailureReason reason = SecretFailureReason.None, TimeSpan? retryAfter = null) where T : notnull
    {
        if (receipt?.Evidence == DispatchEvidence.PossiblyDispatched) status = SecretStatus.Unknown;
        return SecretOutcome<T>.Failure(status,
            status is SecretStatus.Throttled or SecretStatus.Unavailable ? retryAfter : null, reason);
    }
}
