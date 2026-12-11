using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.ProviderContract.Tests;

public sealed class AbsenceCharacterizationTests
{
    [Test]
    [Arguments(typeof(SecretReaderExtensions))]
    [Arguments(typeof(InfisicalSecretScope))]
    public async Task PublicReadSurfaceDoesNotOfferNullOnAbsence(Type owner)
    {
        await Assert.That(owner.GetMethod("TryGetSecretAsync")).IsNull();
    }

    [Test]
    [Arguments(true, SecretErrorCode.Absent)]
    [Arguments(false, SecretErrorCode.NotFoundOrInaccessible)]
    public async Task RequiredReadThrowsWithTheProviderSpecific404Status(bool azure, SecretErrorCode expected)
    {
        await using IProviderFixture fixture = PortableReadTests.Create(azure);
        fixture.Wire.Respond = (_, _) => Task.FromResult(FixtureHandler.Json("{}", 404));

        SecretUnavailableException? failure = null;
        try { using SecretRead result = await fixture.Reader.GetSecretAsync(fixture.Reference); }
        catch (SecretUnavailableException error) { failure = error; }

        await Assert.That(failure?.Error?.Code).IsEqualTo(expected);
    }
}
