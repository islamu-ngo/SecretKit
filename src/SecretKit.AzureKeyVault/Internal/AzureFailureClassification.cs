using Azure;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal static class AzureFailureClassification
{
    internal static bool CanTranslate(Exception error) => SecretKit.Telemetry.Internal.FatalException.Find(error) is null;

    internal static bool IsDefinitiveMutationRejection(int status) => status is
        (int)System.Net.HttpStatusCode.BadRequest or (int)System.Net.HttpStatusCode.Forbidden or
        (int)System.Net.HttpStatusCode.NotFound or (int)System.Net.HttpStatusCode.Conflict;

    internal static SecretErrorCode Code(Exception exception) => exception switch
    {
        RequestFailedException failure => Code(failure.Status),
        HttpRequestException => SecretErrorCode.TransportFailure,
        _ => SecretErrorCode.Unknown
    };

    internal static SecretErrorCode Code(int status) => HttpStatusClassifier.ClassifyCode(status, HttpFailureProfile.Azure);
}
