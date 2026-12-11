using SecretKit.Core;

namespace SecretKit.Core.Tests;

public sealed class SecretOutcomeErgonomicsTests
{
    [Test]
    public async Task SuccessfulProjectionsRetainTheSameOwnedValue()
    {
        using SecretMaterial material = SecretMaterial.FromText("value-canary");
        var outcome = SecretOutcome<SecretMaterial>.Success(material);
        await Assert.That(outcome.TryGetValue(out var value)).IsTrue();
        await Assert.That(ReferenceEquals(value, material)).IsTrue();
        await Assert.That(ReferenceEquals(outcome.GetValueOrThrow(), material)).IsTrue();
        await Assert.That(outcome.Match(value => ReferenceEquals(value, material), _ => false)).IsTrue();
    }

    [Test]
    public async Task FailureProjectionsPreserveEveryDefinedError()
    {
        foreach (SecretErrorCode code in Enum.GetValues<SecretErrorCode>())
        {
            var failure = new SecretError(code);
            var outcome = SecretOutcome<string>.Failure(failure);
            await Assert.That(outcome.IsSuccess).IsFalse();
            await Assert.That(outcome.TryGetValue(out var value)).IsFalse();
            await Assert.That(value is null).IsTrue();
            await Assert.That(outcome.Match<SecretError?>(_ => null, actual => actual)).IsSameReferenceAs(failure);
            SecretUnavailableException? error = null;
            try { outcome.GetValueOrThrow(); }
            catch (SecretUnavailableException caught) { error = caught; }
            await Assert.That(error?.Error).IsSameReferenceAs(failure);
            await Assert.That(error?.InnerException is null).IsTrue();
        }
    }

    [Test]
    public async Task ReaderProjectionDistinguishesAbsenceFromFailureAndDoesNotLeakCoordinates()
    {
        var reader = new TestReader();
        var reference = new SecretReference(reader.Authority, new CanaryAddress());
        using SecretRead read = await reader.GetSecretAsync(reference);
        await Assert.That(ReferenceEquals(read.Observation.Reference, reference)).IsTrue();
        await Assert.That(read.Material.Reveal()).IsEqualTo("material-canary");
        foreach (SecretErrorCode code in new[] { SecretErrorCode.Absent, SecretErrorCode.NotFoundOrInaccessible, SecretErrorCode.Denied, SecretErrorCode.Unavailable })
        {
            reader.Failure = new SecretError(code);
            SecretUnavailableException? error = null;
            try { using var ignored = await reader.GetSecretAsync(reference); }
            catch (SecretUnavailableException caught) { error = caught; }
            await Assert.That(error?.Error).IsSameReferenceAs(reader.Failure);
            foreach (string canary in new[] { "canary-project-id", "canary-env", "canary-key", "material-canary" })
                await Assert.That(error!.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
        }
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.That(async () => await reader.GetSecretAsync(reference, cancelled.Token)).Throws<OperationCanceledException>();
    }

    [Test]
    public async Task BoundedExceptionRejectsMissingFailureEvidence()
    {
        await Assert.That(() => new SecretUnavailableException(null!)).Throws<ArgumentNullException>();
    }

    private sealed class CanaryAddress : SecretAddress
    {
        public string Project => "canary-project-id";
        public string Environment => "canary-env";
        public string Key => "canary-key";
    }

    private sealed class TestReader : ISecretReader
    {
        public SecretAuthority Authority { get; } = new();
        public SecretError? Failure { get; set; }
        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Failure is { } error
                ? SecretOutcome<SecretRead>.Failure(error)
                : SecretOutcome<SecretRead>.Success(new(SecretMaterial.FromText("material-canary"),
                    new(reference, null, DateTimeOffset.UnixEpoch, SecretValidity.Valid))));
        }
    }
}
