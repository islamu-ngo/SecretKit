using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Core.Tests;

public sealed class OutcomeContractTests
{
    [Test]
    public async Task CapabilitySupportDoesNotImplyPermissionOrDiscloseTheAdapterIdentifier()
    {
        const string canary = "adapter.capability.canary";
        var evidence = new SecretCapabilityEvidence
        {
            CapabilityId = canary,
            Availability = CapabilityAvailability.Implemented,
            Effect = SecretEffect.Administrative
        };

        await Assert.That(evidence.Permission).IsEqualTo(PermissionEvidence.NotChecked);
        await Assert.That(evidence.RemotelyVerified).IsFalse();
        await Assert.That(evidence.CapabilityId).IsEqualTo(canary);
        await Assert.That(evidence.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(SecretErrorCode.Absent, SecretErrorCategory.Absent, false)]
    [Arguments(SecretErrorCode.Throttled, SecretErrorCategory.Throttled, true)]
    [Arguments(SecretErrorCode.DeadlineExceeded, SecretErrorCategory.Unavailable, true)]
    [Arguments(SecretErrorCode.DispatchDeadlineExceeded, SecretErrorCategory.Unknown, false)]
    [Arguments(SecretErrorCode.NotFoundOrInaccessible, SecretErrorCategory.Unknown, false)]
    [Arguments(SecretErrorCode.ResponseTooLarge, SecretErrorCategory.Invalid, false)]
    [Arguments(SecretErrorCode.UncertainResponseTooLarge, SecretErrorCategory.Unknown, false)]
    [Arguments(SecretErrorCode.AuthenticationRejected, SecretErrorCategory.Denied, false)]
    [Arguments(SecretErrorCode.CredentialUnavailable, SecretErrorCategory.Invalid, false)]
    [Arguments(SecretErrorCode.CredentialExpired, SecretErrorCategory.Expired, false)]
    [Arguments(SecretErrorCode.EntitlementUnavailable, SecretErrorCategory.EntitlementUnavailable, false)]
    [Arguments(SecretErrorCode.CollectionLimitExceeded, SecretErrorCategory.Invalid, false)]
    [Arguments(SecretErrorCode.CollectionResultUnknown, SecretErrorCategory.Unknown, false)]
    [Arguments(SecretErrorCode.CollectionCapacityUnavailable, SecretErrorCategory.Unavailable, true)]
    public async Task ClosedCodeDeterminesCategoryAndRetryClassification(
        SecretErrorCode code, SecretErrorCategory category, bool retryable)
    {
        var error = new SecretError(code);

        await Assert.That(error.Category).IsEqualTo(category);
        await Assert.That(error.IsRetryable).IsEqualTo(retryable);
    }

    [Test]
    public async Task ClosedFailureRejectsInvalidCodeAndIncompatibleAdvice()
    {
        await Assert.That(() => new SecretError(default)).Throws<ArgumentOutOfRangeException>();
        await Assert.That(() => new SecretError((SecretErrorCode)int.MaxValue)).Throws<ArgumentOutOfRangeException>();
        await Assert.That(() => new SecretError(SecretErrorCode.Absent, TimeSpan.Zero)).Throws<ArgumentException>();
        await Assert.That(() => new SecretError(SecretErrorCode.DispatchDeadlineExceeded, TimeSpan.Zero)).Throws<ArgumentException>();
        await Assert.That(() => new SecretError(SecretErrorCode.Throttled, TimeSpan.FromTicks(-1))).Throws<ArgumentException>();
        await Assert.That(new SecretError(SecretErrorCode.Throttled, TimeSpan.Zero).RetryAfter).IsEqualTo(TimeSpan.Zero);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ClosedFailureProjectionsRetainTheSameProtectedError(bool detailOverflow)
    {
        const string canary = "closed-correlation.canary";
        var correlation = new SecretCorrelationId(canary);
        var ordinary = new SecretError(SecretErrorCode.Throttled, TimeSpan.FromSeconds(7), correlation);
        var error = detailOverflow ? ordinary.WithResponseDetailLimitExceeded() : ordinary;
        var outcome = SecretOutcome<string>.Failure(error);

        var converted = outcome.ConvertFailure<int>();
        var matched = converted.Match<SecretError?>(_ => null, failure => failure);
        SecretKitException? bounded = null;
        try { _ = converted.GetValueOrThrow(); }
        catch (SecretKitException failure) { bounded = failure; }

        await Assert.That(outcome.Error).IsSameReferenceAs(error);
        await Assert.That(converted.Error).IsSameReferenceAs(error);
        await Assert.That(matched).IsSameReferenceAs(error);
        await Assert.That(bounded?.Error).IsSameReferenceAs(error);
        await Assert.That(bounded?.GetType()).IsEqualTo(typeof(SecretUnavailableException));
        await Assert.That(ordinary.ResponseDetailLimitExceeded).IsFalse();
        await Assert.That(error.ResponseDetailLimitExceeded).IsEqualTo(detailOverflow);
        await Assert.That(error.RetryAfter).IsEqualTo(TimeSpan.FromSeconds(7));
        await Assert.That(bounded?.CorrelationId).IsSameReferenceAs(correlation);
        await Assert.That(bounded?.Error.RetryAfter).IsEqualTo(TimeSpan.FromSeconds(7));
        await Assert.That(bounded?.InnerException).IsNull();
        await Assert.That(bounded?.Data.Count).IsEqualTo(0);
        await Assert.That(correlation.Reveal()).IsEqualTo(canary);
        await Assert.That(bounded?.TargetSite is not null).IsTrue();
        await Assert.That(bounded!.Message.Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(bounded.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That($"{outcome}{error}".Contains(canary, StringComparison.Ordinal)).IsFalse();
        string json = JsonSerializer.Serialize(new { outcome, error = bounded.Error });
        await Assert.That(json.Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(SecretErrorCode.Invalid)]
    [Arguments(SecretErrorCode.Denied)]
    [Arguments(SecretErrorCode.NotFoundOrInaccessible)]
    [Arguments(SecretErrorCode.Conflict)]
    [Arguments(SecretErrorCode.Throttled)]
    [Arguments(SecretErrorCode.Unavailable)]
    [Arguments(SecretErrorCode.Unknown)]
    public async Task MarkingOptionalRejectionDetailPreservesClassification(SecretErrorCode code)
    {
        var ordinary = new SecretError(code);
        var marked = ordinary.WithResponseDetailLimitExceeded();

        await Assert.That(ordinary.ResponseDetailLimitExceeded).IsFalse();
        await Assert.That(marked.ResponseDetailLimitExceeded).IsTrue();
        await Assert.That(marked.Code).IsEqualTo(code);
        await Assert.That(marked.Category).IsEqualTo(ordinary.Category);
        await Assert.That(marked.IsRetryable).IsEqualTo(ordinary.IsRetryable);
        await Assert.That(marked.WithResponseDetailLimitExceeded()).IsSameReferenceAs(marked);
    }

    [Test]
    [Arguments(SecretErrorCode.ResponseTooLarge)]
    [Arguments(SecretErrorCode.UncertainResponseTooLarge)]
    [Arguments(SecretErrorCode.UncertainResponse)]
    [Arguments(SecretErrorCode.DispatchDeadlineExceeded)]
    [Arguments(SecretErrorCode.ValidationFailed)]
    [Arguments(SecretErrorCode.EntitlementUnavailable)]
    public async Task NonRejectionDetailCodesCannotBeMarked(SecretErrorCode code)
    {
        var error = new SecretError(code);

        await Assert.That(() => error.WithResponseDetailLimitExceeded()).Throws<InvalidOperationException>();
        await Assert.That(error.ResponseDetailLimitExceeded).IsFalse();
    }

    [Test]
    public async Task SuccessHasNoErrorAndFailureRequiresOne()
    {
        using var material = SecretMaterial.FromText("closed-value-canary");
        var success = SecretOutcome<SecretMaterial>.Success(material);
        await Assert.That(success.Error).IsNull();
        await Assert.That(success.IsSuccess).IsTrue();
        await Assert.That(success.Match<SecretMaterial?>(value => value, _ => null)).IsSameReferenceAs(material);
        await Assert.That(() => SecretOutcome<string>.Failure(null!)).Throws<ArgumentNullException>();
    }

    [Test]
    public async Task ProtectedCorrelationSurvivesConversionWithoutImplicitDisclosure()
    {
        const string canary = "private-request.canary_123";
        var correlation = new SecretCorrelationId(canary);
        var original = SecretOutcome<string>.Failure(new(SecretErrorCode.Unavailable, TimeSpan.FromSeconds(42), correlation));

        var converted = original.ConvertFailure<SecretRead>();

        await Assert.That(converted.Error?.Code).IsEqualTo(SecretErrorCode.Unavailable);
        await Assert.That(converted.Error?.RetryAfter).IsEqualTo(TimeSpan.FromSeconds(42));
        await Assert.That(converted.Error?.CorrelationId).IsSameReferenceAs(correlation);
        await Assert.That(converted.Error?.CorrelationId?.Reveal()).IsEqualTo(canary);
        string implicitOutput = $"{original}{converted}{correlation}" +
            JsonSerializer.Serialize(new { original, converted, correlation });
        await Assert.That(implicitOutput.Contains(canary, StringComparison.Ordinal)).IsFalse();
        try { converted.GetValueOrThrow(); }
        catch (SecretUnavailableException error)
        {
            await Assert.That(error.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
            await Assert.That(error.InnerException).IsNull();
        }
    }

    [Test]
    public async Task FailureConversionRejectsSuccessWithoutDisposingItsValue()
    {
        using var material = SecretMaterial.FromText("still-owned");
        var success = SecretOutcome<SecretMaterial>.Success(material);
        await Assert.That(() => success.ConvertFailure<string>()).Throws<InvalidOperationException>();
        await Assert.That(material.Reveal()).IsEqualTo("still-owned");
        await Assert.That(success.Error).IsNull();
    }

    [Test]
    [Arguments("")]
    [Arguments("coordinate/secret")]
    [Arguments("a\nb")]
    [Arguments("caf\u00e9")]
    public async Task InvalidCorrelationNeverLeaksThroughArgumentErrors(string value)
    {
        await Assert.That(() => new SecretCorrelationId(value)).Throws<ArgumentException>();
        await Assert.That(() => new SecretCorrelationId(new string('a', 129))).Throws<ArgumentException>();
        await Assert.That(new SecretCorrelationId(new string('a', 128)).Reveal().Length).IsEqualTo(128);
        await Assert.That(SecretCorrelationId.TryCreate(null, out _)).IsFalse();
        await Assert.That(SecretCorrelationId.TryCreate(value, out _)).IsFalse();
        await Assert.That(SecretCorrelationId.TryCreate(new string('a', 129), out _)).IsFalse();
        await Assert.That(SecretCorrelationId.TryCreate("req-AZ_09.canary", out SecretCorrelationId? valid)).IsTrue();
        await Assert.That(valid?.Reveal()).IsEqualTo("req-AZ_09.canary");
    }

    [Test]
    public async Task DefinedErrorsCannotCreateSuccessfulValues()
    {
        foreach (SecretErrorCode code in Enum.GetValues<SecretErrorCode>())
        {
            var failure = SecretOutcome<SecretMaterial>.Failure(new(code));
            await Assert.That(failure.Error?.Code).IsEqualTo(code);
            await Assert.That(failure.IsSuccess).IsFalse();
            await Assert.That(() => failure.Value).Throws<InvalidOperationException>();
        }
    }

    [Test]
    [Arguments(SecretErrorCode.Throttled)]
    [Arguments(SecretErrorCode.Unavailable)]
    [Arguments(SecretErrorCode.TransportFailure)]
    public async Task RetryableFailuresRetainPositiveAdvice(SecretErrorCode code)
    {
        var failure = SecretOutcome<string>.Failure(new(code, TimeSpan.FromSeconds(3)));
        await Assert.That(failure.Error?.RetryAfter).IsEqualTo(TimeSpan.FromSeconds(3));
        await Assert.That(failure.Error?.Code).IsEqualTo(code);
    }

    [Test]
    public async Task SuccessRetainsOwnedValueWithoutFailureDetailOrDisclosure()
    {
        const string canary = "outcome-credential-canary";
        using SecretMaterial value = SecretMaterial.FromText(canary);
        var success = SecretOutcome<SecretMaterial>.Success(value);
        await Assert.That(ReferenceEquals(success.Value, value)).IsTrue();
        await Assert.That(success.Error).IsNull();
        await Assert.That(JsonSerializer.Serialize(success).Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(success.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(JsonSerializer.Serialize(new { ExplicitDisclosure = value.Reveal() })
            .Contains(canary, StringComparison.Ordinal)).IsTrue();
        await Assert.That(() => SecretOutcome<string>.Success(null!)).Throws<ArgumentNullException>();
        await Assert.That(value.Reveal()).IsEqualTo(canary);
    }
}
