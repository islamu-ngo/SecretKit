using SecretKit.Core;
using SecretKit.Extensions.Configuration;
using SecretKit.Samples.RuntimeConfiguration;

namespace SecretKit.Consumer.Tests;

public sealed class StalePolicyTests
{
    [Test]
    [Arguments(SecretGenerationStalePolicy.FailClosed)]
    [Arguments(SecretGenerationStalePolicy.BoundedLastKnown)]
    public async Task FailedValidationKeepsStatusVisibleAndCannotExtendAcceptedDeadline(SecretGenerationStalePolicy policy)
    {
        var fixture = new RuntimeFixture { Value = "accepted" };
        await using var coordinator = fixture.Create(policy);
        SecretGenerationObservation initial = await coordinator.EnableAsync();
        fixture.Time.Now += TimeSpan.FromMinutes(4);
        fixture.ValidationFailure = SecretErrorCode.Invalid;

        SecretGenerationObservation rejected = await coordinator.EnableAsync();

        await Assert.That(rejected.LastErrorCode).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(rejected.Active).IsEqualTo(policy == SecretGenerationStalePolicy.BoundedLastKnown);
        await Assert.That(fixture.Clients.Count).IsEqualTo(1);
        if (policy == SecretGenerationStalePolicy.BoundedLastKnown)
        {
            await Assert.That(rejected.UsableUntil).IsEqualTo(initial.UsableUntil);
            await Assert.That(rejected.Freshness).IsEqualTo(SecretGenerationFreshness.Stale);
        }
        fixture.Time.Now += TimeSpan.FromMinutes(1);
        await Assert.That(coordinator.Acquire()).IsNull();
    }

    [Test]
    [Arguments(SecretGenerationStalePolicy.FailClosed)]
    [Arguments(SecretGenerationStalePolicy.BoundedLastKnown)]
    public async Task CancelledExplicitRefreshFollowsStalePolicyWithoutReplacingPinnedClient(SecretGenerationStalePolicy policy)
    {
        var fixture = new RuntimeFixture { Value = "test-pinned" };
        await using var coordinator = fixture.Create(policy);
        SecretGenerationObservation initial = await coordinator.EnableAsync();
        await using SecretGenerationLease<IRuntimeIntegrationClient> pinned = coordinator.Acquire()!;
        var entered = RuntimeFixture.Signal();
        var release = RuntimeFixture.Signal();
        fixture.Reader.BeforeRead = async token =>
        {
            entered.SetResult();
            await release.Task.WaitAsync(token);
        };
        using var cancellation = new CancellationTokenSource();
        Task<SecretGenerationObservation> refresh = coordinator.EnableAsync(cancellation.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));

        cancellation.Cancel();
        await Assert.That(async () => await refresh.WaitAsync(TimeSpan.FromSeconds(10)))
            .Throws<OperationCanceledException>();

        SecretGenerationObservation current = coordinator.Observe();
        await Assert.That(current.Active).IsEqualTo(policy == SecretGenerationStalePolicy.BoundedLastKnown);
        await Assert.That(current.ObservedRevision).IsEqualTo(initial.ObservedRevision);
        await Assert.That(await pinned.ExecuteAsync(static (client, token) => client.ExecuteAsync(token))).IsEqualTo("test-pinned");
        await Assert.That(fixture.Clients.Count).IsEqualTo(1);
    }

    [Test]
    public async Task FailClosedRetiresClientAfterRefreshFailure()
    {
        var fixture = new RuntimeFixture { Value = "test-known" };
        await using var coordinator = fixture.Create();
        await coordinator.EnableAsync();
        fixture.Failure = SecretErrorCode.Denied;
        SecretGenerationObservation denied = await coordinator.CheckAgainAsync();
        await Assert.That(denied.LastErrorCode).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(denied.Active).IsFalse();
        await Assert.That(fixture.Clients.Single().Disposed).IsTrue();
    }

    [Test]
    public async Task BoundedStaleDeadlineDoesNotSlideOnAcquisitionOrFailedRefresh()
    {
        var fixture = new RuntimeFixture { Value = "test-known" };
        await using var coordinator = fixture.Create(SecretGenerationStalePolicy.BoundedLastKnown);
        SecretGenerationObservation initial = await coordinator.EnableAsync();
        fixture.Time.Now += TimeSpan.FromMinutes(4);
        fixture.Failure = SecretErrorCode.Unavailable;
        SecretGenerationObservation stale = await coordinator.CheckAgainAsync();
        await Assert.That(stale.Freshness).IsEqualTo(SecretGenerationFreshness.Stale);
        await Assert.That(stale.UsableUntil).IsEqualTo(initial.UsableUntil);
        await using SecretGenerationLease<IRuntimeIntegrationClient> pinned = coordinator.Acquire()!;
        await Assert.That(await pinned.ExecuteAsync(static (client, token) => client.ExecuteAsync(token))).IsEqualTo("test-known");
        fixture.Time.Now += TimeSpan.FromMinutes(1);
        await Assert.That(coordinator.Acquire()).IsNull();
        await Assert.That(coordinator.Observe().Freshness).IsEqualTo(SecretGenerationFreshness.DeadlineElapsed);
        await Assert.That(async () => await pinned.ExecuteAsync(static (client, token) => client.ExecuteAsync(token))).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task KnownExpiryOverridesMaximumStaleAndPinnedLease()
    {
        var fixture = new RuntimeFixture { Value = "test-expiring" };
        fixture.Expiry = fixture.Time.Now + TimeSpan.FromSeconds(30);
        await using var coordinator = fixture.Create(SecretGenerationStalePolicy.BoundedLastKnown);
        SecretGenerationObservation initial = await coordinator.EnableAsync();
        await Assert.That(initial.UsableUntil).IsEqualTo(fixture.Expiry);
        await using SecretGenerationLease<IRuntimeIntegrationClient> lease = coordinator.Acquire()!;
        fixture.Time.Now = fixture.Expiry.Value;
        await Assert.That(coordinator.Acquire()).IsNull();
        await Assert.That(async () => await lease.ExecuteAsync(static (client, token) => client.ExecuteAsync(token))).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task CandidateExpiringDuringValidationIsNeverActivated()
    {
        var fixture = new RuntimeFixture { Value = "test-expiring" };
        fixture.Expiry = fixture.Time.Now + TimeSpan.FromSeconds(30);
        fixture.BeforeValidation = _ =>
        {
            fixture.Time.Now = fixture.Expiry.Value;
            return Task.CompletedTask;
        };
        await using var coordinator = fixture.Create();
        SecretGenerationObservation expired = await coordinator.EnableAsync();
        await Assert.That(expired.LastErrorCode).IsEqualTo(SecretErrorCode.Expired);
        await Assert.That(coordinator.Acquire()).IsNull();
        await Assert.That(fixture.Clients.Single().Disposed).IsTrue();
    }

    [Test]
    public async Task FreshSuccessReplacesStaleClientAndDeadline()
    {
        var fixture = new RuntimeFixture { Value = "test-first" };
        await using var coordinator = fixture.Create(SecretGenerationStalePolicy.BoundedLastKnown);
        SecretGenerationObservation first = await coordinator.EnableAsync();
        fixture.Time.Now += TimeSpan.FromMinutes(4);
        fixture.Failure = SecretErrorCode.Unknown;
        await coordinator.CheckAgainAsync();
        fixture.Failure = null;
        fixture.Value = "test-fresh";
        SecretGenerationObservation fresh = await coordinator.EnableAsync();
        await Assert.That(fresh.Freshness).IsEqualTo(SecretGenerationFreshness.Fresh);
        await Assert.That(fresh.UsableUntil > first.UsableUntil).IsTrue();
        await Assert.That(fixture.Clients.First().Disposed).IsTrue();
        await using SecretGenerationLease<IRuntimeIntegrationClient> lease = coordinator.Acquire()!;
        await Assert.That(await lease.ExecuteAsync(static (client, token) => client.ExecuteAsync(token))).IsEqualTo("test-fresh");
    }
}
