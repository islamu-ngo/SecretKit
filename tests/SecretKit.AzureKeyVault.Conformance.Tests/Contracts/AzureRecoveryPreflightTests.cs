using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureRecoveryPreflightTests
{
    [Test]
    [Arguments("exact", "missing-prerequisite", 1, false)]
    [Arguments("concealed", "observer-unavailable", 0, false)]
    [Arguments("wrong-version", "effect-mismatch", 0, false)]
    [Arguments("foreign-recovery", "effect-mismatch", 0, false)]
    [Arguments("wrong-version", "effect-mismatch", 0, true)]
    public async Task SelectedRecoveryRequiresAnExactDeletedSeed(
        string observation, string reason, int attempts, bool retainedInInventory)
    {
        using var fixture = new RecoveryWire(observation, retainedInInventory);
        using var settings = JsonDocument.Parse("""
            {
              "vaultUri": "https://preflight.vault.azure.net/",
              "setup": {"token":"synthetic-setup","expiresAt":"2099-01-01T00:00:00Z"},
              "runtime": {"token":"synthetic-runtime","expiresAt":"2099-01-01T00:00:00Z"},
              "denied": {"token":"synthetic-denied","expiresAt":"2099-01-01T00:00:00Z"},
              "administrative": {"token":"synthetic-admin","expiresAt":"2099-01-01T00:00:00Z"},
              "observer": {"token":"synthetic-observer","expiresAt":"2099-01-01T00:00:00Z"},
              "families": {"C08-AR-AzureNativeLifecycle":{"statusNamespace":"fixture"}}
            }
            """);
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.runtime.AzureKeyVaultClient.CheckLifecycleStatusAsync",
            Variant = "kind.Recover.Pending",
            Scope = "owned",
            Case = "selected-contract"
        },
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.CheckLifecycleStatusAsync(SecretKit.AzureKeyVault.AzureLifecycleOperation,System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) =>
            AzureNativeLifecycleEffects.LifecycleStatus(environment, definition, probe, token, fixture)));

        NativeCaseResult result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();

        await Assert.That(fixture.RecoveryAttempts).IsEqualTo(attempts);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retainedInInventory);
    }

    private sealed class RecoveryWire(string observation, bool retainedInInventory) : HttpMessageHandler
    {
        private const string Host = "preflight.vault.azure.net";
        private const string First = "11111111111111111111111111111111";
        private const string Latest = "22222222222222222222222222222222";
        private string? name;
        private int seeds;
        private bool deleted;
        public int RecoveryAttempts { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (request.RequestUri is not { Host: Host } uri) throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return Task.FromResult(challenge);
            }
            return Task.FromResult(Respond(request.Method, path: uri.AbsolutePath.TrimEnd('/'), role: request.Headers.Authorization.Parameter));
        }

        private HttpResponseMessage Respond(HttpMethod method, string path, string? role)
        {
            if (role == "synthetic-setup" && method == HttpMethod.Put &&
                path.StartsWith("/secrets/fixture-", StringComparison.Ordinal))
            {
                name ??= path["/secrets/".Length..];
                if (path == $"/secrets/{name}" && seeds < 2)
                {
                    string version = seeds++ == 0 ? First : Latest;
                    return Json(HttpStatusCode.OK, $$"""{"id":"https://{{Host}}{{path}}/{{version}}","value":"synthetic"}""");
                }
            }
            if (name is not null && role == "synthetic-setup" && method == HttpMethod.Delete && path == $"/secrets/{name}")
            {
                if (deleted) return Json(HttpStatusCode.NotFound, "{}");
                deleted = true;
                return Deleted(version: Latest, recoveryHost: Host);
            }
            if (name is not null && deleted && role == "synthetic-observer" && method == HttpMethod.Get)
            {
                if (path == $"/deletedsecrets/{name}")
                    return observation == "concealed" ? Json(HttpStatusCode.NotFound, "{}") :
                        Deleted(version: observation == "wrong-version" ? First : Latest,
                            recoveryHost: observation == "foreign-recovery" ? "foreign.vault.azure.net" : Host);
                if (path == $"/secrets/{name}") return Json(HttpStatusCode.NotFound, "{}");
                if (path == "/secrets")
                    return Json(HttpStatusCode.OK, retainedInInventory
                        ? $$"""{"value":[{"id":"https://{{Host}}/secrets/{{name}}"}]}"""
                        : """{"value":[]}""");
            }
            if (name is not null && deleted && role == "synthetic-runtime" && method == HttpMethod.Post &&
                path == $"/deletedsecrets/{name}/recover")
            {
                RecoveryAttempts++;
                return Json(HttpStatusCode.Forbidden, "{}");
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private HttpResponseMessage Deleted(string version, string recoveryHost) => Json(HttpStatusCode.OK,
            $$"""{"id":"https://{{Host}}/secrets/{{name}}/{{version}}","recoveryId":"https://{{recoveryHost}}/deletedsecrets/{{name}}","deletedDate":1800000000}""");

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
