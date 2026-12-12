using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Extensions.Configuration;
using SecretKit.Extensions.Hosting;
using SecretKit.Infisical;

var handler = new RuntimeHandler();
using var pipeline = new SecretKitHttpPipeline("runtime-aot", () => handler);
var clock = new FixedTime();
var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(pipeline.BorrowHandler()) };
var attempt = new InfisicalRuntimeOpenAttempt();
using var bootstrap = SecretMaterial.FromText("synthetic-bootstrap");
await using var session = (await InfisicalRuntimeSession.OpenUniversalAsync(new()
{
    Origin = new("https://aot.invalid"), ClientId = "client", ProjectId = "project",
    Lifetime = InfisicalTokenLifetime.Finite, OriginalIssuedAt = clock.GetUtcNow(),
    RenewBefore = TimeSpan.FromSeconds(10), RequestTimeout = TimeSpan.FromSeconds(5),
    Network = network, TimeProvider = clock
}, bootstrap, attempt)).Value;
if (attempt.LoginReceipt?.Evidence != DispatchEvidence.Applied) return 1;
var renewal = await session.TokenSession.RenewAsync();
if (!renewal.IsSuccess || session.TokenSession.LastRenewal?.Evidence != InfisicalRenewalEvidence.Applied) return 2;
var reference = new SecretReference(session.Connection.Authority, new InfisicalSecretAddress("project", "test", "/", "key"));
using var read = (await new InfisicalSecretClient(session.Connection).ReadNativeAsync(reference)).Value;
if (!read.Material.Use(static text => text.SequenceEqual("synthetic-value")) || read.Revision.Version != 1 ||
    handler.Steps != 3 || System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported ||
    JsonSerializer.IsReflectionEnabledByDefault) return 3;
await using var services = new ServiceCollection().AddInfisicalRuntime(session).BuildServiceProvider();
if (handler.Steps != 3 || services.GetRequiredService<InfisicalConnection>() != session.Connection) return 4;
using var prepared = (await PreparedSecretConfiguration.PrepareAsync(
    [new("primary", services.GetRequiredService<ISecretReader>(), reference)], clock)).Value;
using var configured = prepared.Read("primary");
if (handler.Steps != 4 || !configured.Material.Use(static text => text.SequenceEqual("synthetic-value"))) return 5;
Console.WriteLine("Installed NativeAOT login, renewal, named read and hosted configuration passed.");
return 0;

internal sealed class FixedTime : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddYears(55);
}

internal sealed class RuntimeHandler : HttpMessageHandler
{
    internal int Steps { get; private set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        string json;
        switch (++Steps, request.Method.Method, request.RequestUri!.AbsolutePath)
        {
            case (1, "POST", "/api/v1/auth/universal-auth/login"):
            case (2, "POST", "/api/v1/auth/token/renew"):
                using (var input = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token),
                    cancellationToken: token))
                {
                    var body = input.RootElement;
                    if (request.Headers.Authorization != null || (Steps == 1
                        ? body.GetProperty("clientSecret").GetString() != "synthetic-bootstrap" ||
                          body.GetProperty("clientId").GetString() != "client" || body.TryGetProperty("organizationSlug", out _)
                        : body.GetProperty("accessToken").GetString() != "initial-token"))
                        throw new InvalidOperationException("Wrong authentication request.");
                }
                string value = Steps == 1 ? "initial-token" : "renewed-token";
                json = $$"""{"accessToken":"{{value}}","expiresIn":60,"accessTokenMaxTTL":120,"tokenType":"Bearer"}""";
                break;
            case (3 or 4, "GET", "/api/v4/secrets/key") when request.Headers.Authorization is { Scheme: "Bearer", Parameter: "renewed-token" }:
                json = """{"secret":{"id":"resource","_id":"resource","workspace":"project","environment":"test","type":"shared","secretKey":"key","secretValue":"synthetic-value","secretComment":"","secretPath":"/","version":1,"secretValueHidden":false,"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}}""";
                break;
            default: throw new InvalidOperationException("Unexpected dispatch.");
        }
        return new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
