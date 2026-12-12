using System.Net;
using System.Text;
using Azure.Core;
using Azure.Core.Pipeline;
using SecretKit.Extensions.Hosting.AzureKeyVault;

namespace SecretKit.Hosting.Tests;

internal sealed class AzureHostingWire : HttpPipelineTransport, IDisposable
{
    private readonly HttpClient _http;
    private readonly HttpClientTransport _transport;
    internal readonly Uri Origin;
    internal readonly SelectedCredential Credential;
    internal int Requests { get; private set; }
    internal bool Disposed { get; private set; }

    internal AzureHostingWire(string tenant)
    {
        Origin = new($"https://{tenant}.vault.azure.net");
        Credential = new(tenant);
        _http = new(new Handler(Respond));
        _transport = new(_http);
    }

    internal void Configure(AzureKeyVaultHostingOptions options)
    {
        options.VaultUri = Origin;
        options.Credential = Credential;
        options.Transport = this;
    }

    public override Request CreateRequest() => _transport.CreateRequest();
    public override void Process(HttpMessage message) => throw new InvalidOperationException("Async only.");
    public override ValueTask ProcessAsync(HttpMessage message) => _transport.ProcessAsync(message);

    private HttpResponseMessage Respond(HttpRequestMessage request)
    {
        Requests++;
        if (request.RequestUri!.GetLeftPart(UriPartial.Authority) != Origin.GetLeftPart(UriPartial.Authority))
            return new(HttpStatusCode.BadRequest);
        if (request.Headers.Authorization is null)
        {
            var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
            return challenge;
        }
        if (request.Headers.Authorization.ToString() != $"Bearer {Credential.Bearer}")
            return new(HttpStatusCode.Forbidden);
        string id = $"{Origin}secrets/item/0123456789abcdef0123456789abcdef";
        return new(HttpStatusCode.OK)
        {
            Content = new StringContent($$$"""{"value":"{{{Origin.Host}}}","id":"{{{id}}}","attributes":{"enabled":true}}""",
                Encoding.UTF8, "application/json")
        };
    }

    public void Dispose()
    {
        Disposed = true;
        _http.Dispose();
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(respond(request));
        }
    }

    internal sealed class SelectedCredential(string tenant) : TokenCredential, IDisposable
    {
        internal string Bearer { get; } = $"fixture-{tenant}";
        internal int Acquisitions { get; private set; }
        internal bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
            => throw new InvalidOperationException("Async only.");
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            Acquisitions++;
            return ValueTask.FromResult(new AccessToken(Bearer, DateTimeOffset.MaxValue));
        }
    }
}
