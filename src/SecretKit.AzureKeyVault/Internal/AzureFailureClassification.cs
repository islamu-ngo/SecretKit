using Azure;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault;

internal static class AzureFailureClassification
{
    internal static bool IsDefinitiveMutationRejection(int status) => status is
        (int)System.Net.HttpStatusCode.BadRequest or (int)System.Net.HttpStatusCode.Forbidden or
        (int)System.Net.HttpStatusCode.NotFound or (int)System.Net.HttpStatusCode.Conflict;

    internal static SecretStatus Status(Exception exception) => exception switch
    {
        RequestFailedException failure => Status(failure.Status),
        HttpRequestException => SecretStatus.Unavailable,
        _ => SecretStatus.Unknown
    };

    internal static SecretStatus Status(int status) => HttpStatusClassifier.Classify(status, HttpFailureProfile.Azure);
}
