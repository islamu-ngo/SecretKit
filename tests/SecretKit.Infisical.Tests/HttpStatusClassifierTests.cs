using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class HttpStatusClassifierTests
{
    [Test]
    [Arguments(302, SecretStatus.Unknown, SecretStatus.Invalid, SecretStatus.Invalid, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Unknown)]
    [Arguments(404, SecretStatus.Absent, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Unknown)]
    [Arguments(409, SecretStatus.Conflict, SecretStatus.Conflict, SecretStatus.Conflict, SecretStatus.Conflict, SecretStatus.Unknown, SecretStatus.Conflict)]
    [Arguments(412, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Invalid, SecretStatus.Unknown, SecretStatus.Unknown, SecretStatus.Conflict)]
    [Arguments(422, SecretStatus.Unknown, SecretStatus.Invalid, SecretStatus.Invalid, SecretStatus.Invalid, SecretStatus.Invalid, SecretStatus.Invalid)]
    [Arguments(502, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unknown, SecretStatus.Unknown)]
    [Arguments(503, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable, SecretStatus.Unavailable)]
    public async Task ClassificationKeepsTheProviderAndOperationDistinctions(int code,
        SecretStatus azure, SecretStatus resource, SecretStatus dynamic, SecretStatus rotation,
        SecretStatus authentication, SecretStatus management)
    {
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.Azure)).IsEqualTo(azure);
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.InfisicalResource)).IsEqualTo(resource);
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.InfisicalDynamic)).IsEqualTo(dynamic);
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.InfisicalRotation)).IsEqualTo(rotation);
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.InfisicalAuthentication)).IsEqualTo(authentication);
        await Assert.That(HttpStatusClassifier.Classify(code, HttpFailureProfile.InfisicalManagement)).IsEqualTo(management);
    }
}
