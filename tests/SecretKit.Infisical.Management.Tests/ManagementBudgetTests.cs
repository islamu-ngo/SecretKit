using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ManagementBudgetTests
{
    private const string Organization = "11111111-1111-4111-8111-111111111111";
    private const string Group = "22222222-2222-4222-8222-222222222222";
    private const string GroupBody = """
        {"id":"22222222-2222-4222-8222-222222222222","orgId":"11111111-1111-4111-8111-111111111111","name":"created","slug":"created","customRoleSlug":null,"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}
        """;

    [Test]
    public async Task SelectedExecutionLimitRejectsEncodedBodyBeforeCredentials()
    {
        using var wire = new Wire();
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var tokens = new Tokens();
        var authority = new ManagementAuthority(client.Authority, tokens, Organization);
        using var password = SecretMaterial.FromText(new string('x', 2000));
        using var request = SharingOperations.AccessShare(organizationId: Organization, shareId: "share", password);
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId,
                SharingOperations.AccessShareTarget(organizationId: Organization, shareId: "share", password)), receipt);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(tokens.Material is null).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    [Arguments("credentials", false, false)]
    [Arguments("send", false, false)]
    [Arguments("body", false, false)]
    [Arguments("credentials", true, false)]
    [Arguments("send", true, false)]
    [Arguments("body", true, false)]
    [Arguments("build", false, false)]
    [Arguments("build", true, false)]
    [Arguments("credentials", false, true)]
    [Arguments("send", false, true)]
    [Arguments("body", false, true)]
    public async Task OneBudgetRejectsLateCompletionAndPreservesCallerCancellation(string stage, bool cancelCaller, bool cooperative)
    {
        var clock = new Clock();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var wire = new Wire { Stage = stage, Entered = entered, Release = release, Cooperative = cooperative };
        var tokens = new Tokens { Entered = stage == "credentials" ? entered : null, Release = release, Cooperative = cooperative };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport, clock);
        var authority = new ManagementAuthority(client.Authority, tokens, Organization);
        using var original = ScopedAccessOperations.GetGroup(organizationId: Organization, groupId: Group);
        using var request = new ManagementRequest<GroupMetadata>(original.OperationId, async (body, token) =>
        {
            var message = await original.Build(body, token);
            if (stage == "build")
            {
                entered.SetResult();
                await release.Task;
            }
            return message;
        }, original.Method, original.Path, original.Target, null, original.ReadAsync, original.SuccessStatus,
            mutation: original.IsMutation, repeatedQueryKeys: original.RepeatedQueryKeys.ToArray());
        using var caller = new CancellationTokenSource();
        var pending = client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new(organizationId: Organization, resourceId: Group)),
            cancellationToken: caller.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(3));
        if (cancelCaller) caller.Cancel();
        release.SetResult();
        if (cancelCaller)
            await Assert.That(async () => await pending.WaitAsync(TimeSpan.FromSeconds(10)))
                .Throws<OperationCanceledException>();
        else
        {
            var result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        }
        if (stage == "build" || cooperative && stage == "credentials")
            await Assert.That(tokens.Material is null).IsTrue();
        else
            await Assert.That(() => tokens.Material!.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CommittedMutationWithLostResponseNeverReplaysAfterDeadlineOrCancellation(bool cancelCaller)
    {
        var clock = new Clock();
        using var wire = new Wire { Stage = "lost" };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport, clock);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Organization);
        using var request = ScopedAccessOperations.CreateGroup(organizationId: Organization, name: "created", slug: "created");
        var grant = authority.IssueGrant(request.OperationId,
            ScopedAccessOperations.GroupCreationTarget(organizationId: Organization, name: "created", slug: "created"));
        var receipt = client.CreateReceipt(request);
        using var caller = new CancellationTokenSource();
        var pending = client.ExecuteAsync(request, authority, grant, receipt, caller.Token).AsTask();
        await wire.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(3));
        if (cancelCaller) caller.Cancel();
        wire.Release.SetResult();
        if (cancelCaller)
            await Assert.That(async () => await pending.WaitAsync(TimeSpan.FromSeconds(10)))
                .Throws<OperationCanceledException>();
        else
        {
            var lost = await pending.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(lost.Error?.Code).IsEqualTo(SecretErrorCode.DispatchDeadlineExceeded);
        }
        var replay = await client.ExecuteAsync(request, authority, grant, receipt);
        await Assert.That(replay.Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(wire.CreatedGroups.ToArray()).IsEquivalentTo(new[] { "created" });
    }

    [Test]
    [Arguments(3600)]
    [Arguments(-3600)]
    public async Task UtcAdjustmentsDoNotConsumeRelativeOperationBudget(int seconds)
    {
        var clock = new Clock();
        using var wire = new Wire { Stage = "send" };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport, clock);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Organization);
        using var request = ScopedAccessOperations.GetGroup(organizationId: Organization, groupId: Group);
        var pending = client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new(organizationId: Organization, resourceId: Group))).AsTask();
        await wire.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.UtcOffset = TimeSpan.FromSeconds(seconds);
        wire.Release.SetResult();
        var result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(result.Value.Id).IsEqualTo(Group);
    }

    [Test]
    [Arguments(0, 1024, 1024)]
    [Arguments(61, 1024, 1024)]
    [Arguments(2, 1023, 1024)]
    [Arguments(2, 16777217, 1024)]
    [Arguments(2, 1024, 1023)]
    [Arguments(2, 1024, 16777217)]
    public async Task InvalidSelectedBudgetsRejectConstruction(int seconds, int request, int response)
    {
        await Assert.That(() => new ManagementTransport(new("https://management.test"), new()
        {
            OperationTimeout = TimeSpan.FromSeconds(seconds),
            MaximumRequestBytes = request,
            MaximumResponseBytes = response
        })).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(429, "30", 30)]
    [Arguments(503, "30", 30)]
    [Arguments(503, "Wed, 01 Jan 2025 00:00:00 GMT", 86400)]
    [Arguments(429, "Thu, 01 Jan 1970 00:00:12 GMT", 12)]
    [Arguments(429, "Wed, 31 Dec 1969 23:59:59 GMT", 0)]
    [Arguments(429, "999999", 86400)]
    [Arguments(429, "invalid", -1)]
    [Arguments(503, "", -1)]
    public async Task RetryAdvicePreservesSchedulingEvidenceWithoutReplayingMutation(int status, string advice, int seconds)
    {
        using var wire = new Wire { ReplyStatus = status, Advice = advice };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport, new Clock());
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Organization);
        using var request = ScopedAccessOperations.CreateGroup(organizationId: Organization, name: "created", slug: "created");
        var receipt = client.CreateReceipt(request);
        var grant = authority.IssueGrant(request.OperationId,
            ScopedAccessOperations.GroupCreationTarget(organizationId: Organization, name: "created", slug: "created"));
        var result = await client.ExecuteAsync(request, authority, grant, receipt);
        var replay = await client.ExecuteAsync(request, authority, grant, receipt);
        await Assert.That(result.Error?.Code).IsEqualTo(status == 429 ? SecretErrorCode.Throttled : SecretErrorCode.Unavailable);
        await Assert.That(result.Error?.RetryAfter).IsEqualTo(seconds < 0 ? null : TimeSpan.FromSeconds(seconds));
        await Assert.That(replay.Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(wire.CreatedGroups.Count).IsEqualTo(0);
    }

    [Test]
    public async Task TokenFailureRetainsOriginalErrorWithoutDispatchingMutation()
    {
        using var wire = new Wire();
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        _ = SecretCorrelationId.TryCreate("offline-correlation", out var correlation);
        var error = new SecretError(SecretErrorCode.TransportFailure, TimeSpan.FromSeconds(7), correlation);
        var tokens = new Tokens { Failure = SecretOutcome<InfisicalAccessToken>.Failure(error) };
        var authority = new ManagementAuthority(client.Authority, tokens, Organization);
        using var request = ScopedAccessOperations.CreateGroup(organizationId: Organization, name: "created", slug: "created");
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId,
                ScopedAccessOperations.GroupCreationTarget(organizationId: Organization, name: "created", slug: "created")), receipt);
        await Assert.That(ReferenceEquals(error, result.Error)).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    [Arguments(true, true, SecretErrorCode.TransportFailure)]
    [Arguments(false, true, SecretErrorCode.Unknown)]
    [Arguments(true, false, SecretErrorCode.TransportFailure)]
    [Arguments(false, false, SecretErrorCode.Unknown)]
    public async Task ThrowingTokenSourcePreservesFatalCauseButBoundsOrdinaryFailures(
        bool cancellation, bool wrapsFatal, SecretErrorCode ordinaryCode)
    {
        using var wire = new Wire();
        using var transport = Transport(wire);
        var client = new ManagementClient(transport, new Clock());
        var fatal = new OutOfMemoryException("Synthetic fatal cause");
        Exception cause = wrapsFatal ? fatal : new Exception("Synthetic private cause");
        Exception failure = cancellation
            ? new OperationCanceledException("Synthetic private cancellation", cause)
            : new InvalidOperationException("Synthetic private failure", cause);
        var authority = new ManagementAuthority(client.Authority, new ThrowingTokens(failure), Organization);
        using var request = ScopedAccessOperations.CreateGroup(organizationId: Organization, name: "created", slug: "created");
        var receipt = client.CreateReceipt(request);
        var grant = authority.IssueGrant(request.OperationId,
            ScopedAccessOperations.GroupCreationTarget(organizationId: Organization, name: "created", slug: "created"));
        using var caller = new CancellationTokenSource();

        if (wrapsFatal)
        {
            var observed = await Assert.That(async () =>
                    await client.ExecuteAsync(request, authority, grant, receipt, caller.Token))
                .Throws<OutOfMemoryException>();
            await Assert.That(ReferenceEquals(observed, fatal)).IsTrue();
        }
        else
        {
            var outcome = await client.ExecuteAsync(request, authority, grant, receipt, caller.Token);
            await Assert.That(outcome.Error?.Code).IsEqualTo(ordinaryCode);
        }
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    [Arguments(404, null, SecretErrorCode.NotFoundOrInaccessible, DispatchEvidence.Rejected)]
    [Arguments(412, null, SecretErrorCode.Conflict, DispatchEvidence.Conflict)]
    [Arguments(422, "ValidationFailure", SecretErrorCode.ValidationFailed, DispatchEvidence.Rejected)]
    [Arguments(500, null, SecretErrorCode.Unknown, DispatchEvidence.PossiblyDispatched)]
    public async Task HttpFailureKeepsClosedCodeAndIndependentReceiptEvidence(
        int status, string? detail, SecretErrorCode code, DispatchEvidence evidence)
    {
        using var wire = new Wire { ReplyStatus = status, ErrorDetail = detail };
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Organization);
        using var request = ScopedAccessOperations.CreateGroup(organizationId: Organization, name: "created", slug: "created");
        var receipt = client.CreateReceipt(request);
        var grant = authority.IssueGrant(request.OperationId,
            ScopedAccessOperations.GroupCreationTarget(organizationId: Organization, name: "created", slug: "created"));

        var result = await client.ExecuteAsync(request, authority, grant, receipt);

        await Assert.That(result.Error?.Code).IsEqualTo(code);
        await Assert.That(receipt.Evidence).IsEqualTo(evidence);
    }

    [Test]
    [NotInParallel]
    public async Task SmallResponseDoesNotEagerlyAllocateResponseLimitBuffer()
    {
        using var wire = new Wire();
        using var transport = new ManagementTransport(new("https://management.test"), new()
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            OperationTimeout = TimeSpan.FromSeconds(2),
            MaximumRequestBytes = 1024,
            MaximumResponseBytes = 4 * 1024 * 1024
        });
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Organization);
        using var request = ScopedAccessOperations.GetGroup(organizationId: Organization, groupId: Group);
        _ = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new(organizationId: Organization, resourceId: Group)));

        long before = GC.GetTotalAllocatedBytes(precise: true);
        for (int i = 0; i < 16; i++)
        {
            var result = await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, new(organizationId: Organization, resourceId: Group)));
            await Assert.That(result.IsSuccess).IsTrue();
        }
        long allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        await Assert.That(allocated).IsLessThan(8 * 1024 * 1024);
    }

    private static ManagementTransport Transport(Wire wire) => new(new("https://management.test"), new()
    {
        Transport = InfisicalTransportOptions.HostControlled(wire),
        OperationTimeout = TimeSpan.FromSeconds(2),
        MaximumRequestBytes = 1024
    });

    private sealed class ThrowingTokens(Exception failure) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            throw failure;
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        internal SecretOutcome<InfisicalAccessToken>? Failure { get; init; }
        internal bool Cooperative { get; init; }
        internal TaskCompletionSource? Entered { get; init; }
        internal TaskCompletionSource Release { get; init; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal SecretMaterial? Material { get; private set; }
        public async ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            if (Failure is not null) return Failure;
            if (Entered is not null)
            {
                Entered.SetResult();
                await Release.Task.WaitAsync(Cooperative ? cancellationToken : CancellationToken.None);
            }
            Material = SecretMaterial.FromText("token");
            return SecretOutcome<InfisicalAccessToken>.Success(new(Material));
        }
    }

    private sealed class Wire : HttpMessageHandler
    {
        internal int ReplyStatus { get; init; } = 200;
        internal string Advice { get; init; } = "";
        internal string? ErrorDetail { get; init; }
        private bool _adviceSent;
        internal bool Cooperative { get; init; }
        internal string Stage { get; init; } = "";
        internal TaskCompletionSource Entered { get; init; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; init; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal List<string> CreatedGroups { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (ReplyStatus != 200 && !_adviceSent)
            {
                _adviceSent = true;
                var response = new HttpResponseMessage((HttpStatusCode)ReplyStatus);
                if (Advice.Length != 0) response.Headers.TryAddWithoutValidation(name: "Retry-After", value: Advice);
                if (ErrorDetail is { } detail) response.Content = new StringContent($$"""{"error":"{{detail}}"}""");
                return response;
            }
            if (_adviceSent && request.Method == HttpMethod.Post) CreatedGroups.Add("created");
            if (Stage == "lost") CreatedGroups.Add("created");
            if (Stage is "send" or "lost")
            {
                Entered.SetResult();
                await Release.Task.WaitAsync(Cooperative ? cancellationToken : CancellationToken.None);
            }
            if (Stage == "lost") throw new HttpRequestException("Synthetic committed response loss.");
            return new(HttpStatusCode.OK)
            {
                Content = Stage == "body"
                    ? new StreamContent(new HeldBody(Entered, Release, Cooperative))
                    : new StringContent(GroupBody)
            };
        }
    }

    private sealed class HeldBody(TaskCompletionSource entered, TaskCompletionSource release, bool cooperative)
        : MemoryStream(Encoding.UTF8.GetBytes(GroupBody))
    {
        public override bool CanSeek => false;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(cooperative ? cancellationToken : CancellationToken.None);
            return await base.ReadAsync(buffer, CancellationToken.None);
        }
    }

    private sealed class Clock : TimeProvider
    {
        private long _elapsed;
        private readonly List<ClockTimer> _timers = [];
        internal TimeSpan UtcOffset { get; set; }
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch + UtcOffset;
        public override long GetTimestamp() => _elapsed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        internal void Advance(TimeSpan amount)
        {
            _elapsed += amount.Ticks;
            foreach (var timer in _timers.Where(timer => timer.Due <= _elapsed).ToArray())
            {
                timer.Due = long.MaxValue;
                timer.Fire();
            }
        }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ClockTimer(this, callback, state);
            _timers.Add(timer);
            timer.Change(dueTime, period);
            return timer;
        }
        private sealed class ClockTimer(Clock owner, TimerCallback callback, object? state) : ITimer
        {
            internal long Due { get; set; }
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                Due = dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : owner._elapsed + dueTime.Ticks;
                return owner._timers.Contains(this);
            }
            internal void Fire() => callback(state);
            public void Dispose() => owner._timers.Remove(this);
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }
}
