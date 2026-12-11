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
    internal static SecretErrorCode ClassifyCode(HttpStatusCode code, HttpFailureProfile profile) =>
        ClassifyCode((int)code, profile);

    internal static SecretErrorCode ClassifyCode(int code, HttpFailureProfile profile) => code switch
    {
        400 => SecretErrorCode.Invalid,
        401 or 403 => SecretErrorCode.Denied,
        404 when profile == HttpFailureProfile.Azure => SecretErrorCode.Absent,
        404 when profile == HttpFailureProfile.InfisicalAuthentication => SecretErrorCode.Unknown,
        404 => SecretErrorCode.NotFoundOrInaccessible,
        409 when profile != HttpFailureProfile.InfisicalAuthentication => SecretErrorCode.Conflict,
        412 when profile == HttpFailureProfile.InfisicalManagement => SecretErrorCode.Conflict,
        422 when profile != HttpFailureProfile.Azure => SecretErrorCode.Invalid,
        429 => SecretErrorCode.Throttled,
        503 => SecretErrorCode.Unavailable,
        >= 500 when profile is not (HttpFailureProfile.InfisicalAuthentication or HttpFailureProfile.InfisicalManagement) =>
            SecretErrorCode.Unavailable,
        0 when profile == HttpFailureProfile.Azure => SecretErrorCode.Unavailable,
        >= 300 and < 400 when profile == HttpFailureProfile.InfisicalResource => SecretErrorCode.Invalid,
        _ when profile == HttpFailureProfile.InfisicalDynamic => SecretErrorCode.Invalid,
        _ => SecretErrorCode.Unknown
    };
}
