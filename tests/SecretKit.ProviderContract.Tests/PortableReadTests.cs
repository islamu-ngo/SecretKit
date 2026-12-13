using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.ProviderContract.Tests;

public sealed class PortableReadTests
{
    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task SameCoordinatesNeverCrossAuthorityEvenDuringConcurrentReads(ProviderCase provider)
    {
        await using IProviderFixture first = ProviderCases.Create(provider);
        await using IProviderFixture second = ProviderCases.Create(provider);
        first.RejectUse = second.RejectUse = true;
        SecretOutcome<SecretRead> foreignFirst = await first.Reader.ReadAsync(second.Reference);
        SecretOutcome<SecretRead> foreignSecond = await second.Reader.ReadAsync(first.Reference);
        await Assert.That(foreignFirst.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(foreignSecond.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => foreignFirst.Value).Throws<InvalidOperationException>();
        await Assert.That(() => foreignSecond.Value).Throws<InvalidOperationException>();
        first.RejectUse = second.RejectUse = false;

        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        first.Wire.Respond = async (_, token) =>
        {
            firstEntered.TrySetResult();
            await release.Task.WaitAsync(token);
            return first.ReadResponse("first-material");
        };
        second.Wire.Respond = async (_, token) =>
        {
            secondEntered.TrySetResult();
            await release.Task.WaitAsync(token);
            return second.ReadResponse("second-material");
        };
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<SecretOutcome<SecretRead>> firstPending = first.Reader.ReadAsync(first.Reference, deadline.Token).AsTask();
        Task<SecretOutcome<SecretRead>> secondPending = second.Reader.ReadAsync(second.Reference, deadline.Token).AsTask();
        await Task.WhenAll(firstEntered.Task, secondEntered.Task).WaitAsync(deadline.Token);
        first.RejectUse = second.RejectUse = true;
        await Assert.That((await first.Reader.ReadAsync(second.Reference, deadline.Token)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That((await second.Reader.ReadAsync(first.Reference, deadline.Token)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        first.RejectUse = second.RejectUse = false;
        release.SetResult();
        SecretOutcome<SecretRead>[] results = await Task.WhenAll(firstPending, secondPending);
        using SecretRead firstRead = results[0].Value;
        using SecretRead secondRead = results[1].Value;
        await Assert.That(firstRead.Material.Reveal()).IsEqualTo("first-material");
        await Assert.That(secondRead.Material.Reveal()).IsEqualTo("second-material");
        firstRead.Dispose();
        await Assert.That(secondRead.Material.Reveal()).IsEqualTo("second-material");
        await Assert.That(JsonSerializer.Serialize(results).Contains("material", StringComparison.Ordinal)).IsFalse();
        await Assert.That(JsonSerializer.Serialize(first.Reference).Contains("name-canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(ProviderCase.Infisical, "")]
    [Arguments(ProviderCase.AzureKeyVault, "")]
    [Arguments(ProviderCase.Infisical, " \r\n\n ")]
    [Arguments(ProviderCase.AzureKeyVault, " \r\n\n ")]
    public async Task SuccessfulMaterialIsExactAndIndependentlyOwned(ProviderCase provider, string material)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        fixture.Wire.Respond = (_, _) => Task.FromResult(fixture.ReadResponse(material));
        using SecretRead first = (await fixture.Reader.ReadAsync(fixture.Reference)).Value;
        using SecretRead second = (await fixture.Reader.ReadAsync(fixture.Reference)).Value;
        await Assert.That(first.Material.Reveal()).IsEqualTo(material);
        first.Dispose();
        await Assert.That(second.Material.Reveal()).IsEqualTo(material);
    }

    [Test]
    [Arguments(ProviderCase.Infisical, 404, SecretErrorCategory.Unknown, SecretErrorCode.NotFoundOrInaccessible)]
    [Arguments(ProviderCase.AzureKeyVault, 404, SecretErrorCategory.Absent, SecretErrorCode.Absent)]
    [Arguments(ProviderCase.Infisical, 403, SecretErrorCategory.Denied, SecretErrorCode.Denied)]
    [Arguments(ProviderCase.AzureKeyVault, 403, SecretErrorCategory.Denied, SecretErrorCode.Denied)]
    [Arguments(ProviderCase.Infisical, 503, SecretErrorCategory.Unavailable, SecretErrorCode.Unavailable)]
    [Arguments(ProviderCase.AzureKeyVault, 503, SecretErrorCategory.Unavailable, SecretErrorCode.Unavailable)]
    public async Task NativeFailuresExposeNoMaterial(ProviderCase provider, int status, SecretErrorCategory expected, SecretErrorCode expectedCode)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        fixture.Wire.Respond = (_, _) => Task.FromResult(FixtureHandler.Json("{}", status));
        SecretOutcome<SecretRead> result = await fixture.Reader.ReadAsync(fixture.Reference);
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
        await Assert.That(() => result.Value).Throws<InvalidOperationException>();
        await Assert.That(result.Error?.Code).IsEqualTo(expectedCode);
    }

    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task CoordinateSubstitutionAndBudgetOverflowFailClosed(ProviderCase provider)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        fixture.Wire.Respond = (_, _) => Task.FromResult(fixture.ReadResponse("material", wrongCoordinates: true));
        await Assert.That((await fixture.Reader.ReadAsync(fixture.Reference)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        fixture.Wire.Respond = (_, _) => Task.FromResult(fixture.ReadResponse(new string('x', 2048)));
        SecretOutcome<SecretRead> oversized = await fixture.Reader.ReadAsync(fixture.Reference);
        await Assert.That(oversized.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => oversized.Value).Throws<InvalidOperationException>();
        fixture.Wire.Respond = (_, _) => Task.FromResult(FixtureHandler.Json("{"));
        SecretOutcome<SecretRead> malformed = await fixture.Reader.ReadAsync(fixture.Reference);
        await Assert.That(malformed.IsSuccess).IsFalse();
        await Assert.That(() => malformed.Value).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(ProviderCase.Infisical)]
    [Arguments(ProviderCase.AzureKeyVault)]
    public async Task CancellationPropagatesBeforeAndDuringNativeSend(ProviderCase provider)
    {
        await using IProviderFixture fixture = ProviderCases.Create(provider);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        fixture.RejectUse = true;
        await Assert.That(async () => await fixture.Reader.ReadAsync(fixture.Reference, cancellation.Token))
            .Throws<OperationCanceledException>();
        fixture.RejectUse = false;
        using var inFlight = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Wire.Respond = async (_, token) =>
        {
            entered.TrySetResult();
            return await response.Task.WaitAsync(token);
        };
        Task<SecretOutcome<SecretRead>> pending = fixture.Reader.ReadAsync(fixture.Reference, inFlight.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        inFlight.Cancel();
        await Assert.That(async () => await pending.WaitAsync(TimeSpan.FromSeconds(5)))
            .Throws<OperationCanceledException>();
    }
}
