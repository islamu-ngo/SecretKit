using System.Net;
using System.Net.Http.Headers;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ManagementFailureDetailTests
{
    private const string Org = "11111111-1111-4111-8111-111111111111";

    [Test]
    [Arguments(HttpStatusCode.TooManyRequests, false, SecretErrorCode.Throttled, DispatchEvidence.Rejected)]
    [Arguments(HttpStatusCode.ServiceUnavailable, false, SecretErrorCode.Unavailable, DispatchEvidence.PossiblyDispatched)]
    [Arguments(HttpStatusCode.TooManyRequests, true, SecretErrorCode.Throttled, DispatchEvidence.Rejected)]
    public async Task RetryAdviceKeepsStatusWhenUtcClockIsUnavailable(HttpStatusCode status, bool relative,
        SecretErrorCode code, DispatchEvidence evidence)
    {
        var clock = new UtcFaultClock();
        using var scenario = new ResponseScenario(() =>
        {
            clock.Faulted = true;
            var response = new HttpResponseMessage(status) { Content = new StringContent("{}") };
            response.Headers.RetryAfter = relative
                ? new RetryConditionHeaderValue(TimeSpan.FromSeconds(7))
                : new RetryConditionHeaderValue(DateTimeOffset.UnixEpoch.AddSeconds(12));
            return response;
        }, clock);

        var outcome = await scenario.ExecuteAsync();

        await Assert.That(outcome.Error?.Code).IsEqualTo(code);
        await Assert.That(outcome.Error?.RetryAfter).IsEqualTo(relative ? TimeSpan.FromSeconds(7) : null);
        await Assert.That(scenario.Receipt.Evidence).IsEqualTo(evidence);
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(false, true)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task DeniedResponsePreservesOnlyFatalCausesFromOptionalDetail(bool cancellation, bool wrapsFatal)
    {
        var fatal = new OutOfMemoryException("Synthetic fatal cause");
        Exception cause = wrapsFatal ? fatal : new Exception("Synthetic private cause");
        Exception failure = cancellation
            ? new OperationCanceledException("Synthetic detail cancellation", cause)
            : new IOException("Synthetic detail read failure", cause);
        using var caller = new CancellationTokenSource();
        using var scenario = new ResponseScenario(() => Denied(() => throw failure));

        if (wrapsFatal)
        {
            var observed = await Assert.That(async () => await scenario.ExecuteAsync(caller.Token))
                .Throws<OutOfMemoryException>();
            await Assert.That(ReferenceEquals(observed, fatal)).IsTrue();
        }
        else
        {
            var outcome = await scenario.ExecuteAsync(caller.Token);
            await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        }
        await Assert.That(scenario.Receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
    }

    [Test]
    public async Task CallerCancellationDuringOptionalDetailKeepsTokenAndRejection()
    {
        using var caller = new CancellationTokenSource();
        using var scenario = new ResponseScenario(() => Denied(() =>
        {
            caller.Cancel();
            throw new OperationCanceledException("Synthetic detail cancellation");
        }));

        var canceled = await Assert.That(async () => await scenario.ExecuteAsync(caller.Token))
            .Throws<OperationCanceledException>();

        await Assert.That(canceled?.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(scenario.Receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
    }

    private static HttpResponseMessage Denied(Func<int> read) =>
        new(HttpStatusCode.Forbidden) { Content = new StreamContent(new DetailStream(read)) };

    private sealed class ResponseScenario : IDisposable
    {
        private readonly Wire _wire;
        private readonly ManagementTransport _transport;
        private readonly ManagementClient _client;
        private readonly ManagementAuthority _authority;
        private readonly ManagementGrant _grant;
        private readonly ManagementRequest<SharedValue> _request = SharingOperations.AccessShare(organizationId: Org, shareId: "share");
        internal ManagementReceipt Receipt { get; }

        internal ResponseScenario(Func<HttpResponseMessage> respond, TimeProvider? clock = null)
        {
            _wire = new Wire(respond);
            _transport = new(new Uri("https://management.test"), new()
            {
                Transport = InfisicalTransportOptions.HostControlled(_wire)
            });
            _client = new ManagementClient(_transport, clock);
            _authority = new ManagementAuthority(_client.Authority, new Tokens(), Org);
            _grant = _authority.IssueGrant(_request.OperationId, SharingOperations.AccessShareTarget(organizationId: Org, shareId: "share"));
            Receipt = _client.CreateReceipt(_request);
        }

        internal ValueTask<SecretOutcome<SharedValue>> ExecuteAsync(CancellationToken token = default) =>
            _client.ExecuteAsync(_request, _authority, _grant, Receipt, token);

        public void Dispose()
        {
            _request.Dispose();
            _transport.Dispose();
            _wire.Dispose();
        }
    }

    private sealed class UtcFaultClock : TimeProvider
    {
        internal bool Faulted { get; set; }
        public override DateTimeOffset GetUtcNow() =>
            Faulted ? throw new IOException("Synthetic UTC clock fault") : DateTimeOffset.UnixEpoch;
    }

    private sealed class DetailStream(Func<int> read) : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(read());
    }

    private sealed class Wire(Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond());
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("offline-token"))));
    }
}
