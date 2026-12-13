using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class HttpStatusClassifierTests
{
    [Test]
    [Arguments(302, SecretErrorCode.Unknown, SecretErrorCode.Invalid, SecretErrorCode.Invalid, SecretErrorCode.Unknown, SecretErrorCode.Unknown, SecretErrorCode.Unknown)]
    [Arguments(404, SecretErrorCode.Absent, SecretErrorCode.NotFoundOrInaccessible, SecretErrorCode.NotFoundOrInaccessible, SecretErrorCode.NotFoundOrInaccessible, SecretErrorCode.Unknown, SecretErrorCode.NotFoundOrInaccessible)]
    [Arguments(409, SecretErrorCode.Conflict, SecretErrorCode.Conflict, SecretErrorCode.Conflict, SecretErrorCode.Conflict, SecretErrorCode.Unknown, SecretErrorCode.Conflict)]
    [Arguments(412, SecretErrorCode.Unknown, SecretErrorCode.Unknown, SecretErrorCode.Invalid, SecretErrorCode.Unknown, SecretErrorCode.Unknown, SecretErrorCode.Conflict)]
    [Arguments(422, SecretErrorCode.Unknown, SecretErrorCode.Invalid, SecretErrorCode.Invalid, SecretErrorCode.Invalid, SecretErrorCode.Invalid, SecretErrorCode.Invalid)]
    [Arguments(502, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unknown, SecretErrorCode.Unknown)]
    [Arguments(503, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable, SecretErrorCode.Unavailable)]
    public async Task ClassificationKeepsTheProviderAndOperationDistinctions(int code,
        SecretErrorCode azure, SecretErrorCode resource, SecretErrorCode dynamic, SecretErrorCode rotation,
        SecretErrorCode authentication, SecretErrorCode management)
    {
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.Azure)).IsEqualTo(azure);
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.InfisicalResource)).IsEqualTo(resource);
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.InfisicalDynamic)).IsEqualTo(dynamic);
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.InfisicalRotation)).IsEqualTo(rotation);
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.InfisicalAuthentication)).IsEqualTo(authentication);
        await Assert.That(HttpStatusClassifier.ClassifyCode(code, HttpFailureProfile.InfisicalManagement)).IsEqualTo(management);
    }
}
