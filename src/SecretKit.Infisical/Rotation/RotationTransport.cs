using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Rotation;

internal static class RotationTransport
{
    internal static InfisicalNativeRequestIntent Intent(InfisicalNativeAddress address, InfisicalRotationAction? action)
    {
        const string collection = "/api/v2/secret-rotations";
        if (address is InfisicalRotationScope scope)
            return new(HttpMethod.Get, collection, new Dictionary<string, string> { ["projectId"] = scope.ProjectId });

        var rotation = (InfisicalRotationAddress)address;
        string path = collection + "/" + Uri.EscapeDataString(RotationProjection.WireProfile(rotation.Profile)) +
            "/" + Uri.EscapeDataString(rotation.RotationId);
        return action switch
        {
            InfisicalRotationAction.RotateSecrets => new(HttpMethod.Post, path + "/rotate-secrets"),
            InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation =>
                new(HttpMethod.Patch, path),
            null => new(HttpMethod.Get, path),
            _ => throw new ArgumentOutOfRangeException(nameof(action))
        };
    }

    internal static bool IsTransportFailure(Exception exception) =>
        exception is HttpRequestException or IOException or JsonException or FormatException or OperationCanceledException;

    internal static async ValueTask<SecretOutcome<HttpResponseMessage>> SendAsync(InfisicalRequestChannel transport,
        TimeProvider clock, HttpRequestMessage request, InfisicalRotationReceipt? receipt, OperationBudget budget)
    {
        if (receipt is not null) HttpOperationMetadata.MarkMutation(request);
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
        HttpResponseMessage? response = null;
        try
        {
            response = await transport.SendAsync(request, budget.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } final && final != request.RequestUri)
                return SecretOutcome<HttpResponseMessage>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
            if (!response.IsSuccessStatusCode)
                return await InfisicalFailureResponse.ReadAsync<HttpResponseMessage>(response, transport.ResponseLimit,
                    clock, Classify(response, receipt), cancellationToken: budget.Token).ConfigureAwait(false);

            // The generated response type checks the exact success code before body ingress.
            var completed = SecretOutcome<HttpResponseMessage>.Success(response);
            response = null;
            return completed;
        }
        finally
        {
            response?.Dispose();
        }
    }

    private static SecretErrorCode Classify(HttpResponseMessage response, InfisicalRotationReceipt? receipt)
    {
        var code = HttpStatusClassifier.ClassifyCode(response.StatusCode, HttpFailureProfile.InfisicalRotation);
        if (code is SecretErrorCode.Invalid or SecretErrorCode.Denied or
            SecretErrorCode.Conflict or SecretErrorCode.NotFoundOrInaccessible)
            receipt?.Reject();
        return receipt?.Dispatch == InfisicalRotationDispatch.ResponseUnknown ? SecretErrorCode.Unknown : code;
    }
}
