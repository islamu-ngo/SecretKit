using System.Net;
using System.Text;
using Azure.Core;
using Azure.Core.Pipeline;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SecretKit.AzureKeyVault;
using SecretKit.Core;

var vault = new Uri("https://azure-hosting-fixture.vault.azure.net");
const string version = "0123456789abcdef0123456789abcdef";
const string value = "installed-azure-hosting-value";
const string token = "installed-azure-hosting-token";
using var credential = new FixtureCredential(token);
using var transport = new FixtureTransport(vault, version, token, value);
var services = new ServiceCollection();
services.AddLogging();
services.AddSecretKitAzureKeyVault(options =>
{
    options.VaultUri = vault;
    options.Credential = credential;
    options.Transport = transport;
}).WithHealthChecks();
Require(!transport.Contacted && !credential.Acquired);

using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
AzureKeyVaultClient retired;
services.AddKeyedSecretKitAzureKeyVault("isolated", options =>
{
    options.VaultUri = vault;
    options.Credential = credential;
    options.Transport = transport;
});
AzureKeyVaultClient keyed;
await using (ServiceProvider provider = services.BuildServiceProvider())
{
    HealthReport health = await provider.GetRequiredService<HealthCheckService>().CheckHealthAsync(timeout.Token);
    Require(health.Entries.Count == 1 &&
        health.Entries["secretkit-azure-keyvault"].Status == HealthStatus.Healthy);
    Require(!transport.Contacted && !credential.Acquired);

    var client = provider.GetRequiredService<AzureKeyVaultClient>();
    retired = client;
    keyed = provider.GetRequiredKeyedService<AzureKeyVaultClient>("isolated");
    Require(!ReferenceEquals(keyed, retired) && ReferenceEquals(keyed, provider.GetRequiredKeyedService<ISecretReader>("isolated")));
    var reader = provider.GetRequiredService<ISecretReader>();
    Require(ReferenceEquals(client, reader));
    Require(ReferenceEquals(client, provider.GetRequiredService<ISecretInventory>()));

    var reference = new SecretReference(client.Authority, new AzureSecretAddress("fixture", version));
    using SecretRead read = (await reader.ReadAsync(reference, timeout.Token)).Value;
    Require(read.Material.Reveal() == value && transport.Contacted && credential.Acquired);
}

Require(!credential.Disposed && !transport.Disposed);
foreach (var closed in new[] { retired, keyed })
{
    try { closed.CreateReceipt(new(closed.Authority, new AzureSecretAddress("fixture"))); }
    catch (ObjectDisposedException) { continue; }
    throw new InvalidOperationException("DI did not retire the client.");
}
Console.WriteLine("AZURE_HOSTING_CONSUMER_OK");

static void Require(bool condition)
{
    if (!condition)
        throw new InvalidOperationException("Installed Azure Hosting contract failed.");
}

sealed class FixtureCredential(string token) : TokenCredential, IDisposable
{
    public bool Acquired { get; private set; }
    public bool Disposed { get; private set; }

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Disposed, this);
        Acquired = true;
        return new AccessToken(token, DateTimeOffset.MaxValue);
    }

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext,
        CancellationToken cancellationToken) => ValueTask.FromResult(GetToken(requestContext, cancellationToken));

    public void Dispose() => Disposed = true;
}

sealed class FixtureTransport : HttpPipelineTransport, IDisposable
{
    private readonly HttpClient _client;
    private readonly HttpClientTransport _wire;

    internal FixtureTransport(Uri vault, string version, string token, string value)
    {
        _client = new(new FixtureWire(vault, version, token, value));
        _wire = new(_client);
    }

    public bool Contacted { get; private set; }
    public bool Disposed { get; private set; }

    public override Request CreateRequest() => _wire.CreateRequest();

    public override void Process(HttpMessage message) => throw new InvalidOperationException("Async only.");

    public override ValueTask ProcessAsync(HttpMessage message)
    {
        ObjectDisposedException.ThrowIf(Disposed, this);
        Contacted = true;
        return _wire.ProcessAsync(message);
    }

    public void Dispose()
    {
        Disposed = true;
        _wire.Dispose();
        _client.Dispose();
    }

    private sealed class FixtureWire(Uri vault, string version, string token, string value) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var secret = new Uri(vault, $"/secrets/fixture/{version}");
            if (request.Method != HttpMethod.Get || request.RequestUri is not { } uri ||
                uri.GetLeftPart(UriPartial.Path) != secret.AbsoluteUri)
                throw new InvalidOperationException("Unexpected installed Azure Hosting request.");

            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StringContent("{}", Encoding.UTF8, "application/json")
                };
                challenge.Headers.TryAddWithoutValidation("WWW-Authenticate",
                    "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return Task.FromResult(challenge);
            }

            if (request.Headers.Authorization.Scheme != "Bearer" || request.Headers.Authorization.Parameter != token)
                throw new InvalidOperationException("Unexpected installed Azure Hosting authority.");

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$$"""{"value":"{{{value}}}","id":"{{{secret}}}","attributes":{"enabled":true}}""", Encoding.UTF8, "application/json")
            });
        }
    }
}
