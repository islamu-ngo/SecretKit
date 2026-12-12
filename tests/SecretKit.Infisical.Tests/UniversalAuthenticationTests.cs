using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class UniversalAuthenticationTests
{
    [Test]
    public async Task LoginHandoffPreservesRequestBoundAndExpiryAfterLoginDisposal()
    {
        var clock = new Clock();
        DateTimeOffset requestStarted = clock.GetUtcNow();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new Wire(onResponse: () => clock.Now = requestStarted.AddSeconds(20)), timeProvider: clock);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        using var login = (await client.LoginAsync("client-canary", secret, client.CreateReceipt())).Value;
        var evidence = login.BindLifetimeEvidence(PeriodicEvidence(login));
        clock.Now = requestStarted.AddSeconds(115);

        await using var session = InfisicalPeriodicTokenSession.FromLogin(login, evidence,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5));
        login.Dispose();
        secret.Dispose();
        using var token = (await session.GetTokenAsync(CancellationToken.None)).Value;

        await Assert.That(login.RequestStartedAt).IsEqualTo(requestStarted);
        await Assert.That(evidence.OriginalIssuedAt).IsEqualTo(requestStarted);
        await Assert.That(token.ExpiresAt).IsEqualTo(requestStarted.AddSeconds(120));
        await Assert.That(token.Material.Reveal()).IsEqualTo("issued-canary");
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RenewalDue);
        await Assert.That(session.LastRenewal).IsNull();
        clock.Now = requestStarted.AddSeconds(120);
        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(token.Material.Reveal()).IsEqualTo("issued-canary");
    }

    [Test]
    public async Task BoundPolicyCannotBeCrossWiredAcrossLoginsTokensOrOrigins()
    {
        var clock = new Clock();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), new Wire(), timeProvider: clock);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        using var first = (await client.LoginAsync("client-canary", secret, client.CreateReceipt())).Value;
        using var second = (await client.LoginAsync("client-canary", secret, client.CreateReceipt())).Value;
        var bound = first.BindLifetimeEvidence(PeriodicEvidence(first));

        await Assert.That(() => InfisicalPeriodicTokenSession.FromLogin(second, bound,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5))).Throws<ArgumentException>();
        await Assert.That(() => second.BindLifetimeEvidence(bound)).Throws<ArgumentException>();
        await Assert.That(() => InfisicalPeriodicTokenSession.FromLogin(first, PeriodicEvidence(first),
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5))).Throws<ArgumentException>();
        using var foreign = SecretMaterial.FromText("other-token");
        await Assert.That(() => new InfisicalPeriodicTokenSession(new("https://auth.test"), foreign, bound,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5))).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalPeriodicTokenSession(new("https://other.test"), first.Token.Material, bound,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5))).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("expiry")]
    [Arguments("issue")]
    [Arguments("maximum")]
    public async Task HandoffCannotReplaceReportedExpiryOrResetOriginalTiming(string mismatch)
    {
        var clock = new Clock();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), new Wire(), timeProvider: clock);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        using var login = (await client.LoginAsync("client-canary", secret, client.CreateReceipt())).Value;
        var evidence = new InfisicalTokenLifetimeEvidence
        {
            OriginalIssuedAt = login.RequestStartedAt.AddSeconds(mismatch == "issue" ? 1 : 0),
            ExpiresAt = login.Token.ExpiresAt!.Value.AddSeconds(mismatch == "expiry" ? 1 : 0),
            Lifetime = InfisicalTokenLifetime.Periodic,
            Period = TimeSpan.FromSeconds(120),
            ReportedMaximumTtl = TimeSpan.FromSeconds(mismatch == "maximum" ? 31 : 30)
        };

        await Assert.That(() => login.BindLifetimeEvidence(evidence)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(InfisicalTokenLifetime.Unknown)]
    [Arguments(InfisicalTokenLifetime.Finite)]
    public async Task HandoffNeverInfersPeriodicPolicyFromMaximumTtl(InfisicalTokenLifetime lifetime)
    {
        var clock = new Clock();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), new Wire(), timeProvider: clock);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        using var login = (await client.LoginAsync("client-canary", secret, client.CreateReceipt())).Value;
        var evidence = login.BindLifetimeEvidence(new InfisicalTokenLifetimeEvidence
        {
            OriginalIssuedAt = login.RequestStartedAt,
            ExpiresAt = login.Token.ExpiresAt!.Value,
            Lifetime = lifetime,
            ReportedMaximumTtl = login.AccessTokenMaxTtl
        });
        await using var session = InfisicalPeriodicTokenSession.FromLogin(login, evidence,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5));

        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsNull();
    }

    [Test]
    public async Task FiniteLifetimePositiveOffsetNearMaxValueDoesNotOverflow()
    {
        var issued = new DateTimeOffset(year: 9999, month: 12, day: 31, hour: 23, minute: 0, second: 0, TimeSpan.FromHours(2));
        var clock = new Clock { Now = issued.AddMinutes(10) };
        using var material = SecretMaterial.FromText("offset-canary");

        var withinMax = new InfisicalTokenLifetimeEvidence
        {
            OriginalIssuedAt = issued,
            ExpiresAt = issued.AddMinutes(30),
            Lifetime = InfisicalTokenLifetime.Finite,
            ReportedMaximumTtl = TimeSpan.FromHours(2)
        };
        await using var ready = new InfisicalPeriodicTokenSession(new("https://auth.test"), material, withinMax,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), timeProvider: clock);
        await Assert.That(ready.State).IsEqualTo(InfisicalTokenSessionState.Ready);
        var read = await ready.GetTokenAsync(CancellationToken.None);
        await Assert.That(read.IsSuccess).IsTrue();
        read.Value.Dispose();

        var pastMax = new InfisicalTokenLifetimeEvidence
        {
            OriginalIssuedAt = issued,
            ExpiresAt = issued.AddMinutes(30),
            Lifetime = InfisicalTokenLifetime.Finite,
            ReportedMaximumTtl = TimeSpan.FromHours(4)
        };
        await using var recovery = new InfisicalPeriodicTokenSession(new("https://auth.test"), material, pastMax,
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), timeProvider: clock);
        await Assert.That(recovery.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
    }

    private static InfisicalTokenLifetimeEvidence PeriodicEvidence(InfisicalUniversalLogin login) => new()
    {
        OriginalIssuedAt = login.RequestStartedAt,
        ExpiresAt = login.Token.ExpiresAt!.Value,
        Lifetime = InfisicalTokenLifetime.Periodic,
        Period = TimeSpan.FromSeconds(120),
        ReportedMaximumTtl = login.AccessTokenMaxTtl
    };

    [Test]
    public async Task ExplicitLoginProtectsMaterialAndPreservesReportedExpiryWithoutFiniteCap()
    {
        var handler = new Wire();
        var clock = new Clock();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), handler, timeProvider: clock);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        var receipt = client.CreateReceipt();
        var result = await client.LoginAsync("client-canary", secret, receipt, "selected-org");
        await Assert.That(result.IsSuccess).IsTrue();
        using var login = result.Value;
        await Assert.That(login.ExpiresIn).IsEqualTo(TimeSpan.FromSeconds(120));
        await Assert.That(login.AccessTokenMaxTtl).IsEqualTo(TimeSpan.FromSeconds(30));
        await Assert.That(login.Token.ExpiresAt).IsEqualTo(clock.GetUtcNow().AddSeconds(120));
        using var copy = login.Token.Material.Copy();
        login.Dispose();
        await Assert.That(copy.Reveal()).IsEqualTo("issued-canary");
        await Assert.That(secret.Reveal()).IsEqualTo("bootstrap-canary");
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(JsonSerializer.Serialize(login).Contains("canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(handler.Observed).IsTrue();
        var replay = await client.LoginAsync("client-canary", secret, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(handler.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments("lost")]
    [Arguments("malformed")]
    [Arguments("duplicate")]
    [Arguments("extra")]
    [Arguments("denied")]
    [Arguments("oversize")]
    public async Task FailedResponsesRetainEvidenceWithoutReplay(string mode)
    {
        var handler = new Wire(mode);
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), handler);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        var receipt = client.CreateReceipt();
        var result = await client.LoginAsync("client-canary", secret, receipt);
        if (result.IsSuccess) result.Value.Dispose();
        await Assert.That(result.Error?.Category).IsEqualTo(mode == "extra" ? null :
            mode == "denied" ? SecretErrorCategory.Denied : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(mode == "extra" ? DispatchEvidence.Applied :
            mode == "denied" ? DispatchEvidence.Rejected : DispatchEvidence.PossiblyDispatched);
        await Assert.That(handler.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task CanceledBeforeSendAndForeignReceiptNeverDispatch()
    {
        var handler = new Wire();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), handler);
        using var other = new InfisicalUniversalAuthentication(new("https://other.test"), new Wire());
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        var result = await client.LoginAsync("client-canary", secret, other.CreateReceipt());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.That(async () => await client.LoginAsync("client-canary", secret,
            client.CreateReceipt(), cancellationToken: canceled.Token)).Throws<OperationCanceledException>();
        await Assert.That(handler.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task CommittedCancellationRetainsReceiptAndConcurrentAttemptCannotReplay()
    {
        var handler = new CommittedWire();
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), handler);
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        using var cancellation = new CancellationTokenSource();
        var receipt = client.CreateReceipt();
        Task observed = handler.Committed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Task<SecretOutcome<InfisicalUniversalLogin>> pending = client.LoginAsync("client-canary", secret,
            receipt, cancellationToken: cancellation.Token).AsTask();
        await observed;
        var replay = await client.LoginAsync("client-canary", secret, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        cancellation.Cancel();
        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(handler.Requests).IsEqualTo(1);
        await Assert.That(secret.Reveal()).IsEqualTo("bootstrap-canary");
    }

    [Test]
    public async Task FixedOriginAndHostTransportRulesRejectCredentialEgress()
    {
        await Assert.That(() => new InfisicalUniversalAuthentication(new("https://auth.test/redirect"))).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalUniversalAuthentication(new("http://auth.test"))).Throws<ArgumentException>();
        using var unsafeTransport = new SocketsHttpHandler();
        using var explicitHost = new InfisicalUniversalAuthentication(new("http://auth.test"),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(unsafeTransport) });
        using var safeTransport = new SocketsHttpHandler
        { AllowAutoRedirect = false, UseCookies = false, ActivityHeadersPropagator = null };
        using (var client = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(safeTransport) }))
            await Assert.That(client.ToString()).IsEqualTo("[InfisicalUniversalAuthentication]");
        // Disposal of the client did not dispose or freeze its host-owned handler.
        safeTransport.MaxConnectionsPerServer = 3;
        await Assert.That(safeTransport.MaxConnectionsPerServer).IsEqualTo(3);
    }

    private sealed class CommittedWire : HttpMessageHandler
    {
        internal TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _never = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            await request.Content!.ReadAsStringAsync(cancellationToken);
            Committed.TrySetResult();
            await _never.Task.WaitAsync(cancellationToken);
            throw new InvalidOperationException("The response barrier must be canceled.");
        }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(year: 2026, month: 10, day: 10, hour: 12, minute: 0, second: 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Wire(string mode = "success", Action? onResponse = null) : HttpMessageHandler
    {
        public bool Observed { get; private set; }
        public int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            await Assert.That(request.Method).IsEqualTo(HttpMethod.Post);
            await Assert.That(request.RequestUri!.AbsoluteUri).IsEqualTo("https://auth.test/api/v1/auth/universal-auth/login");
            await Assert.That(request.Headers.Authorization is null).IsTrue();
            string text = await request.Content!.ReadAsStringAsync(cancellationToken);
            using var body = JsonDocument.Parse(text);
            await Assert.That(body.RootElement.GetProperty("clientId").GetString()).IsEqualTo("client-canary");
            await Assert.That(body.RootElement.GetProperty("clientSecret").GetString()).IsEqualTo("bootstrap-canary");
            if (body.RootElement.TryGetProperty("organizationSlug", out var slug))
                await Assert.That(slug.GetString()).IsEqualTo("selected-org");
            Observed = true;
            if (mode == "lost") throw new HttpRequestException("private-canary");
            onResponse?.Invoke();
            string response = mode switch
            {
                "malformed" => """{"accessToken":"issued-canary","expiresIn":0,"accessTokenMaxTTL":30,"tokenType":"Bearer"}""",
                "duplicate" => """{"accessToken":"issued-canary","accessToken":"other","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer"}""",
                "extra" => """{"accessToken":"issued-canary","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer","notDeclared":"private-extra"}""",
                "oversize" => new string('x', 1024 * 1024 + 1),
                _ => """{"accessToken":"issued-canary","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer"}"""
            };
            return new(mode == "denied" ? HttpStatusCode.Unauthorized : HttpStatusCode.OK)
            { Content = new StringContent(response, Encoding.UTF8, "application/json") };
        }
    }
}
