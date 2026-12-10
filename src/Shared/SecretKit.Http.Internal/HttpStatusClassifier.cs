using System.Net;
using SecretKit.Core;

namespace SecretKit.Internal;

internal enum HttpFailureProfile
{
    Azure,
    InfisicalResource,
    InfisicalDynamic,
    InfisicalRotation,
    InfisicalAuthentication,
    InfisicalManagement
}

// Classifies failure responses only. Callers own success, absence proof, retry
// advice and whether a dispatched mutation has definitive evidence.
internal static class HttpStatusClassifier
{
    internal static SecretStatus Classify(HttpStatusCode code, HttpFailureProfile profile) =>
        Classify((int)code, profile);

    internal static SecretStatus Classify(int code, HttpFailureProfile profile) => code switch
    {
        400 => SecretStatus.Invalid,
        401 or 403 => SecretStatus.Denied,
        404 when profile == HttpFailureProfile.Azure => SecretStatus.Absent,
        404 => SecretStatus.Unknown,
        409 when profile != HttpFailureProfile.InfisicalAuthentication => SecretStatus.Conflict,
        412 when profile == HttpFailureProfile.InfisicalManagement => SecretStatus.Conflict,
        422 when profile != HttpFailureProfile.Azure => SecretStatus.Invalid,
        429 => SecretStatus.Throttled,
        503 => SecretStatus.Unavailable,
        >= 500 when profile is not (HttpFailureProfile.InfisicalAuthentication or HttpFailureProfile.InfisicalManagement) =>
            SecretStatus.Unavailable,
        0 when profile == HttpFailureProfile.Azure => SecretStatus.Unavailable,
        >= 300 and < 400 when profile == HttpFailureProfile.InfisicalResource => SecretStatus.Invalid,
        _ when profile == HttpFailureProfile.InfisicalDynamic => SecretStatus.Invalid,
        _ => SecretStatus.Unknown
    };
}
