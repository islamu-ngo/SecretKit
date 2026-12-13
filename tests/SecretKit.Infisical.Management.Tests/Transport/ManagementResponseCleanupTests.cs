using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class ManagementResponseCleanupTests
{
    private const string Org = "11111111-1111-4111-8111-111111111111";
    private const string Share = "share";
    private const string Material = "synthetic-shared-value";
    private const string CleanupDetail = "synthetic-private-cleanup-detail";
    private const string ShareBody = """
        {"id":"share","orgId":"11111111-1111-4111-8111-111111111111","expiresAt":"2026-12-01T00:00:00Z",
         "createdAt":"2026-10-10T00:00:00Z","updatedAt":"2026-10-10T00:00:00Z",
         "secretValue":"synthetic-shared-value"}
        """;

    [Test]
    public async Task DeniedResponseKeepsRejectionWhenOwnedContentCleanupFails()
    {
        var content = new ResponseContent("{}", () => throw new InvalidOperationException(CleanupDetail));
        using var wire = new Wire(HttpStatusCode.Forbidden, content);
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), Org);
        using var request = SharingOperations.AccessShare(organizationId: Org, shareId: Share);
        var grant = authority.IssueGrant(request.OperationId, SharingOperations.AccessShareTarget(organizationId: Org, shareId: Share));
        var receipt = client.CreateReceipt(request);

        var result = await client.ExecuteAsync(request, authority, grant, receipt);

        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(content.Released).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AppliedShareTransfersMaterialOnlyAfterSuccessfulResponseCleanup(bool cleanupFails)
    {
        using var scenario = new AppliedShare(() =>
        {
            if (cleanupFails) throw new NotSupportedException(CleanupDetail);
        });

        var result = await scenario.ExecuteAsync();

        await Assert.That(scenario.Receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(scenario.Content.Released).IsTrue();
        if (cleanupFails)
        {
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.Unknown);
            await Assert.That(() => scenario.Projected!.Material.Reveal()).Throws<ObjectDisposedException>();
        }
        else
        {
            using SharedValue value = result.Value;
            await Assert.That(value.Material.Reveal()).IsEqualTo(Material);
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancellationAfterProjectionKeepsAppliedEvidenceAndReleasesUnpublishedMaterial(bool fatalCleanup)
    {
        using var caller = new CancellationTokenSource();
        var fatal = new OutOfMemoryException("Synthetic fatal cleanup");
        using var scenario = new AppliedShare(cleanup: () =>
        {
            if (fatalCleanup) throw new AggregateException(fatal);
            throw new NotSupportedException(CleanupDetail);
        }, afterProjection: caller.Cancel);

        if (fatalCleanup)
        {
            var failure = await Assert.That(async () => await scenario.ExecuteAsync(caller.Token))
                .Throws<OutOfMemoryException>();
            await Assert.That(ReferenceEquals(fatal, failure)).IsTrue();
        }
        else
        {
            var canceled = await Assert.That(async () => await scenario.ExecuteAsync(caller.Token))
                .Throws<OperationCanceledException>();
            await Assert.That(canceled?.CancellationToken).IsEqualTo(caller.Token);
            await Assert.That(canceled?.InnerException is null).IsTrue();
        }
        await Assert.That(scenario.Receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(scenario.Content.Released).IsTrue();
        await Assert.That(() => scenario.Projected!.Material.Reveal()).Throws<ObjectDisposedException>();
    }

    private static ManagementTransport Transport(Wire wire) =>
        new(new Uri("https://management.test"), new() { Transport = InfisicalTransportOptions.HostControlled(wire) });

    private sealed class AppliedShare : IDisposable
    {
        private readonly Wire _wire;
        private readonly ManagementTransport _transport;
        private readonly ManagementClient _client;
        private readonly ManagementRequest<SharedValue> _original = SharingOperations.AccessShare(organizationId: Org, shareId: Share);
        private readonly ManagementRequest<SharedValue> _observed;
        private readonly ManagementAuthority _authority;
        private readonly ManagementGrant _grant;
        internal ResponseContent Content { get; }
        internal ManagementReceipt Receipt { get; }
        internal SharedValue? Projected { get; private set; }

        internal AppliedShare(Action cleanup, Action? afterProjection = null)
        {
            Content = new ResponseContent(ShareBody, cleanup);
            _wire = new Wire(HttpStatusCode.OK, Content);
            _transport = Transport(_wire);
            _client = new ManagementClient(_transport);
            _authority = new ManagementAuthority(_client.Authority, new Tokens(), Org);
            _grant = _authority.IssueGrant(_original.OperationId, SharingOperations.AccessShareTarget(organizationId: Org, shareId: Share));
            // Observe custody without substituting a fake projection or changing the approved operation.
            _observed = new(_original.OperationId, _original.Build, _original.Method, _original.Path, _original.Target,
                writer => { writer.WriteStartObject(); writer.WriteEndObject(); },
                async (response, limit, token) =>
                {
                    SharedValue value = await _original.ReadAsync(response, limit, token);
                    Projected = value;
                    afterProjection?.Invoke();
                    return value;
                }, _original.SuccessStatus, mutation: _original.IsMutation, repeatedQueryKeys: null);
            Receipt = _client.CreateReceipt(_observed);
        }

        internal ValueTask<SecretOutcome<SharedValue>> ExecuteAsync(CancellationToken token = default) =>
            _client.ExecuteAsync(_observed, _authority, _grant, Receipt, token);

        public void Dispose()
        {
            Projected?.Dispose();
            _observed.Dispose();
            _original.Dispose();
            _transport.Dispose();
            _wire.Dispose();
        }
    }

    private sealed class Wire(HttpStatusCode status, ResponseContent content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = content });
    }

    private sealed class ResponseContent(string body, Action cleanup) : StringContent(body, Encoding.UTF8, "application/json")
    {
        internal bool Released { get; private set; }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing) return;
            Released = true;
            cleanup();
        }
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("offline-token"))));
    }
}
