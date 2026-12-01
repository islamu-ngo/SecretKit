using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureClientObserverCoordinatesTests
{
    [Test]
    [Arguments("exact", "observed", 1)]
    [Arguments("inventory-vault", "missing-prerequisite", 0)]
    [Arguments("inventory-name", "missing-prerequisite", 0)]
    [Arguments("read-vault", "effect-mismatch", 1)]
    [Arguments("read-name", "effect-mismatch", 1)]
    [Arguments("read-version", "effect-mismatch", 1)]
    public async Task ExactReadRequiresIndependentObserverCoordinates(string observation, string reason, int selectedReads)
        => await RunAsync("ReadAsync", "version.exact", observation, reason, selectedReads);

    [Test]
    [Arguments("validity.disabled-denied", "success", "contract-mismatch")]
    [Arguments("validity.not-yet-valid", "success", "contract-mismatch")]
    [Arguments("validity.expired", "success", "contract-mismatch")]
    [Arguments("validity.disabled-denied", "denied", "observed")]
    [Arguments("validity.not-yet-valid", "accurate", "observed")]
    [Arguments("validity.expired", "accurate", "observed")]
    public async Task InvalidSeedMustNotReturnSelectedMaterial(string variant, string observation, string reason)
        => await RunAsync("ReadAsync", variant, observation, reason, 1);

    [Test]
    [Arguments("exact", "observed")]
    [Arguments("list-vault", "effect-mismatch")]
    [Arguments("list-query", "effect-mismatch")]
    [Arguments("list-fragment", "effect-mismatch")]
    [Arguments("list-user-info", "effect-mismatch")]
    public async Task VaultInventoryRequiresExactIndependentBaseIdentifiers(string observation, string reason)
        => await RunAsync("InspectAsync", "selector.exact", observation, reason, 1);

    private static async Task RunAsync(string operation, string variant, string observation, string reason, int selectedReads)
    {
        using var fixture = new ReadWire(observation);
        using var settings = JsonDocument.Parse("""
            {
              "vaultUri":"https://client.vault.azure.net/",
              "setup":{"token":"synthetic-setup","expiresAt":"2099-01-01T00:00:00Z"},
              "runtime":{"token":"synthetic-runtime","expiresAt":"2099-01-01T00:00:00Z"},
              "denied":{"token":"synthetic-denied","expiresAt":"2099-01-01T00:00:00Z"},
              "administrative":{"token":"synthetic-admin","expiresAt":"2099-01-01T00:00:00Z"},
              "observer":{"token":"synthetic-observer","expiresAt":"2099-01-01T00:00:00Z"},
              "families":{"C08-AR-AzureKeyVaultClient":{"namespace":"fixture",
                "inventory":{"maximumPages":5,"maximumItems":25}}}
            }
            """);
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        string parameter = operation == "ReadAsync" ? "SecretReference" : "SecretInventoryScope";
        var definition = new NativeCaseDefinition(new("AzureKeyVault", "a.runtime.AzureKeyVaultClient." + operation,
            variant, "owned", "selected-contract"),
            $"SecretKit.AzureKeyVault.AzureKeyVaultClient.{operation}(SecretKit.Core.{parameter},System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) =>
            AzureKeyVaultClientEffects.Execute(environment, definition, probe, token, fixture)));

        var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(fixture.SelectedReads).IsEqualTo(selectedReads);
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    private sealed class ReadWire(string observation) : HttpMessageHandler
    {
        private const string Host = "client.vault.azure.net";
        private const string Foreign = "foreign.vault.azure.net";
        private static readonly string[] Versions = ["11111111111111111111111111111111", "22222222222222222222222222222222"];
        private readonly List<string> values = [];
        private readonly List<string> attributes = [];
        private string? secretPath;
        private bool removed;
        internal int SelectedReads { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri is not { Host: Host } uri)
                throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation("WWW-Authenticate",
                    "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            string role = request.Headers.Authorization.Parameter ?? "";
            string path = uri.AbsolutePath.TrimEnd('/');
            if (request.Method == HttpMethod.Put && role == "synthetic-setup" &&
                path.StartsWith("/secrets/fixture-", StringComparison.Ordinal) && values.Count < Versions.Length)
            {
                secretPath ??= path;
                if (path != secretPath) throw new InvalidOperationException("Unexpected setup coordinate");
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                int index = values.Count;
                values.Add(body.RootElement.GetProperty("value").GetString()!);
                attributes.Add(body.RootElement.GetProperty("attributes").GetRawText());
                return Bundle(Host, path, index, index);
            }
            if (request.Method == HttpMethod.Delete && role == "synthetic-setup" && path == secretPath)
            {
                removed = true;
                return Json(HttpStatusCode.NotFound, "{}");
            }
            if (request.Method == HttpMethod.Get && role == "synthetic-observer")
            {
                if (removed && path == secretPath) return Json(HttpStatusCode.NotFound, "{}");
                if (path == secretPath + "/versions")
                {
                    string vault = observation == "inventory-vault" ? Foreign : Host;
                    string name = observation == "inventory-name" ? "/secrets/other" : secretPath!;
                    return Json(HttpStatusCode.OK, $$"""
                        {"value":[{"id":"https://{{vault}}{{name}}/{{Versions[0]}}","attributes":{{attributes[0]}}},
                        {"id":"https://{{Host}}{{secretPath}}/{{Versions[1]}}","attributes":{{attributes[1]}}}]}
                        """);
                }
                if (path == "/secrets")
                {
                    string authority = observation switch
                    {
                        "list-vault" => Foreign,
                        "list-user-info" => $"observer@{Host}",
                        _ => Host
                    };
                    string suffix = observation switch { "list-query" => "?other=1", "list-fragment" => "#other", _ => "" };
                    return Inventory($"https://{authority}{secretPath}{suffix}");
                }
                if (path == $"{secretPath}/{Versions[0]}")
                    return Bundle(observation == "read-vault" ? Foreign : Host,
                        observation == "read-name" ? "/secrets/other" : secretPath!,
                        observation == "read-version" ? 1 : 0, 0);
                if (path == secretPath) return Bundle(Host, secretPath!, 1, 1);
            }
            if (request.Method == HttpMethod.Get && role == "synthetic-runtime" &&
                (path == $"{secretPath}/{Versions[0]}" || path == secretPath || path == "/secrets"))
            {
                SelectedReads++;
                if (path == "/secrets") return Inventory($"https://{Host}{secretPath}");
                if (path != secretPath) return Bundle(Host, secretPath!, 0, 0);
                return observation == "denied" ? Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden"}}""") :
                    Bundle(Host, secretPath!, 1, 1, observation == "success" ? """{"enabled":true}""" : null);
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private HttpResponseMessage Bundle(string host, string path, int version, int value, string? responseAttributes = null) =>
            Json(HttpStatusCode.OK, $$"""{"id":"https://{{host}}{{path}}/{{Versions[version]}}","value":"{{values[value]}}","attributes":{{responseAttributes ?? attributes[value]}} }""");

        private static HttpResponseMessage Inventory(string id) =>
            Json(HttpStatusCode.OK, $$"""{"value":[{"id":"{{id}}","attributes":{"enabled":true} }]}""");

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
