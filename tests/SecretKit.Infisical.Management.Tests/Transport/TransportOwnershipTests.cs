using System.Net;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Infisical.Management.Tests;

public sealed class TransportOwnershipTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DisposingManagementTransportPreservesBorrowedPipeline(bool borrowClient)
    {
        using var handler = new HostHandler();
        using var http = new HttpClient(handler, disposeHandler: false)
        {
            BaseAddress = new Uri("https://host.example/"),
            Timeout = TimeSpan.FromSeconds(19)
        };
        http.DefaultRequestHeaders.Add(name: "X-Host-Setting", value: "retained");
        using (var transport = new ManagementTransport(new Uri("https://provider.example/"), new()
        {
            Transport = borrowClient
                ? InfisicalTransportOptions.HostControlled(http)
                : InfisicalTransportOptions.HostControlled(handler)
        }))
        {
            using var supplied = SecretMaterial.FromText("host-fixture");
            using var tokens = new InfisicalSuppliedTokenSource(supplied);
            var client = new ManagementClient(transport);
            var authority = new ManagementAuthority(client.Authority, tokens, "organization");
            using var request = ProjectOperations.ListProjects("organization");
            var grant = authority.IssueGrant(request.OperationId, ProjectOperations.ProjectListTarget("organization"));
            await Assert.That((await client.ExecuteAsync(request, authority, grant)).IsSuccess).IsTrue();
        }

        using HttpResponseMessage response = await http.GetAsync("alive");
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.NoContent);
        await Assert.That(handler.AuthorizedRequests).IsEqualTo(1);
        await Assert.That(handler.Disposed).IsFalse();
        await Assert.That(http.BaseAddress).IsEqualTo(new Uri("https://host.example/"));
        await Assert.That(http.Timeout).IsEqualTo(TimeSpan.FromSeconds(19));
        await Assert.That(http.DefaultRequestHeaders.GetValues("X-Host-Setting").Single()).IsEqualTo("retained");
    }

    private sealed class HostHandler : HttpMessageHandler
    {
        public bool Disposed { get; private set; }
        public int AuthorizedRequests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (request.Headers.Authorization is not null)
            {
                AuthorizedRequests++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"projects":[],"totalCount":0}""")
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
