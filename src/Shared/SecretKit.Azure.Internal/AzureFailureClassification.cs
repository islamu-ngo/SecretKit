using System.Net;
using Azure;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal static class AzureFailureClassification
{
    internal static bool CanTranslate(Exception error) => SecretKit.Telemetry.Internal.FatalException.Find(error) is null;

    internal static bool IsDefinitiveMutationRejection(HttpStatusCode status) => status is
        HttpStatusCode.BadRequest or HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Conflict;

    internal static SecretErrorCode Code(Exception exception) => exception switch
    {
        RequestFailedException failure => HttpStatusClassifier.ClassifyCode(failure.Status, HttpFailureProfile.Azure),
        HttpRequestException => SecretErrorCode.TransportFailure,
        _ => SecretErrorCode.Unknown
    };

    internal static SecretErrorCode Code(HttpStatusCode status) => HttpStatusClassifier.ClassifyCode(status, HttpFailureProfile.Azure);
}
