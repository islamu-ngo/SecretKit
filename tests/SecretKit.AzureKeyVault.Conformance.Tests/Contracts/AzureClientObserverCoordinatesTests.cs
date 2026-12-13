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
        => await RunAsync(operation: "ReadAsync", variant: "version.exact", observation, reason, selectedReads);

    [Test]
    [Arguments("validity.disabled-denied", "success", "contract-mismatch")]
    [Arguments("validity.not-yet-valid", "success", "contract-mismatch")]
    [Arguments("validity.expired", "success", "contract-mismatch")]
    [Arguments("validity.disabled-denied", "denied", "observed")]
    [Arguments("validity.not-yet-valid", "accurate", "observed")]
    [Arguments("validity.expired", "accurate", "observed")]
    public async Task InvalidSeedMustNotReturnSelectedMaterial(string variant, string observation, string reason)
        => await RunAsync(operation: "ReadAsync", variant, observation, reason, 1);

    [Test]
    [Arguments("exact", "observed")]
    [Arguments("list-vault", "effect-mismatch")]
    [Arguments("list-query", "effect-mismatch")]
    [Arguments("list-fragment", "effect-mismatch")]
    [Arguments("list-user-info", "effect-mismatch")]
    public async Task VaultInventoryRequiresExactIndependentBaseIdentifiers(string observation, string reason)
        => await RunAsync(operation: "InspectAsync", variant: "selector.exact", observation, reason, 1);

    [Test]
    [Arguments("first-failed", "ReadAsync", "version.exact", "selected-contract", "unexpected-failure", 0, false)]
    [Arguments("page-failed", "InspectAsync", "page.page-budget", "selected-contract", "unexpected-failure", 1, false)]
    [Arguments("lost", "SetSecretAsync", "precondition.None", "lost-response-no-replay", "cleanup-incomplete", 0, true)]
    [Arguments("extra", "ReadAsync", "version.exact", "selected-contract", "effect-mismatch", 0, false)]
    [Arguments("foreign", "ReadAsync", "version.exact", "selected-contract", "effect-mismatch", 0, false)]
    [Arguments("exact", "SetSecretAsync", "precondition.None", "selected-contract", "observed", 1, true)]
    [Arguments("exact", "SetSecretAsync", "precondition.None", "denied-authority", "observed", 1, true)]
    [Arguments("denied", "ReadAsync", "validity.disabled-denied", "selected-contract", "observed", 1, true)]
    [Arguments("accurate", "ReadAsync", "validity.not-yet-valid", "selected-contract", "observed", 1, true)]
    [Arguments("accurate", "ReadAsync", "validity.expired", "selected-contract", "observed", 1, true)]
    [Arguments("cleanup-retained", "ReadAsync", "version.exact", "selected-contract", "cleanup-incomplete", 1, true)]
    [Arguments("cleanup-absent", "ReadAsync", "version.exact", "selected-contract", "observed", 1, true)]
    public async Task CleanupDeletesOnlyIndependentlyVerifiedFixtureNames(string observation, string operation,
        string variant, string scenario, string reason, int deletes, bool effect)
    {
        using var fixture = new ReadWire(observation);
        var result = await ExecuteAsync(fixture, operation, variant, scenario);
        await Assert.That(fixture.PrimaryDeletes).IsEqualTo(deletes);
        if (observation == "page-failed")
        {
            await Assert.That(fixture.SiblingDeletes.Count).IsEqualTo(2);
            await Assert.That(fixture.SiblingDeletes[0]).IsEqualTo(1);
            await Assert.That(fixture.SiblingDeletes[1]).IsEqualTo(0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(effect);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(reason != "observed");
        if (observation is "cleanup-retained" or "cleanup-absent")
        {
            await Assert.That(result.Passed).IsEqualTo(observation == "cleanup-absent");
            await Assert.That(fixture.PostDeleteExactMisses).IsEqualTo(1);
            await Assert.That(fixture.PostDeleteContinuationReads).IsEqualTo(1);
        }
        if (operation == "SetSecretAsync") await Assert.That(fixture.SelectedWrites).IsEqualTo(1);
    }

    private static async Task RunAsync(string operation, string variant, string observation, string reason, int selectedReads)
    {
        using var fixture = new ReadWire(observation);
        var result = await ExecuteAsync(fixture, operation, variant, scenario: "selected-contract");
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(fixture.SelectedReads).IsEqualTo(selectedReads);
        bool unsafeObservation = observation.StartsWith("inventory-", StringComparison.Ordinal) ||
            observation.StartsWith("read-", StringComparison.Ordinal);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(unsafeObservation);
        await Assert.That(fixture.PrimaryDeletes).IsEqualTo(unsafeObservation ? 0 : 1);
    }

    private static async Task<NativeCaseResult> ExecuteAsync(ReadWire fixture, string operation, string variant, string scenario)
    {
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
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.runtime.AzureKeyVaultClient." + operation,
            Variant = variant,
            Scope = "owned",
            Case = scenario
        }, operation == "SetSecretAsync"
            ? "SecretKit.AzureKeyVault.AzureKeyVaultClient.SetSecretAsync(SecretKit.AzureKeyVault.AzureSetSecretRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)"
            : $"SecretKit.AzureKeyVault.AzureKeyVaultClient.{operation}(SecretKit.Core.{parameter},System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) =>
            AzureKeyVaultClientEffects.Execute(environment, definition, probe, token, fixture)));

        environment.ConfirmPrerequisite(scope: "owned", prerequisite: "approved-sandbox-cleanup", NativeObservation.Matched);
        var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
        await Assert.That(environment.PrerequisiteResults([new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(!result.CleanupIncomplete);
        return result;
    }

    private sealed class ReadWire(string observation) : HttpMessageHandler
    {
        private const string Host = "client.vault.azure.net";
        private const string Foreign = "foreign.vault.azure.net";
        private static readonly string[] Versions = ["11111111111111111111111111111111", "22222222222222222222222222222222",
            "33333333333333333333333333333333"];
        private readonly List<string> values = [];
        private readonly List<string> attributes = [];
        private string? secretPath;
        private bool removed;
        private readonly Dictionary<string, string> siblings = [];
        private readonly Dictionary<string, int> siblingDeletes = [];
        internal int SelectedReads { get; private set; }
        internal int SelectedWrites { get; private set; }
        internal int PrimaryDeletes { get; private set; }
        internal int PostDeleteExactMisses { get; private set; }
        internal int PostDeleteContinuationReads { get; private set; }
        internal IReadOnlyList<int> SiblingDeletes => siblings.Keys.Select(p => siblingDeletes.GetValueOrDefault(p)).ToArray();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri is not { Host: Host } uri)
                throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            string role = request.Headers.Authorization.Parameter ?? "";
            string path = uri.AbsolutePath.TrimEnd('/');
            if (request.Method == HttpMethod.Put && role is "synthetic-setup" or "synthetic-runtime" or "synthetic-denied" &&
                path.StartsWith("/secrets/fixture-", StringComparison.Ordinal))
            {
                secretPath ??= path;
                if (role != "synthetic-setup") SelectedWrites++;
                if (role == "synthetic-denied" || observation == "first-failed")
                {
                    if (observation == "first-failed")
                    {
                        values.Add("synthetic-foreign");
                        attributes.Add("""{"enabled":true}""");
                    }
                    return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden"}}""");
                }
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                string value = body.RootElement.GetProperty("value").GetString()!;
                if (path != secretPath)
                {
                    siblings.Add(key: path, value: siblings.Count == 0 ? value : "synthetic-foreign");
                    return siblings.Count == 1 ? SiblingBundle(path, value) :
                        Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden"}}""");
                }
                int index = values.Count;
                values.Add(value);
                attributes.Add(body.RootElement.TryGetProperty("attributes", out var validity)
                    ? validity.GetRawText() : """{"enabled":true}""");
                return Bundle(Host, path, version: index, value: index);
            }
            if (request.Method == HttpMethod.Delete && role == "synthetic-setup" && path == secretPath)
            {
                removed = true;
                PrimaryDeletes++;
                return Json(HttpStatusCode.NotFound, "{}");
            }
            if (request.Method == HttpMethod.Delete && role == "synthetic-setup" && siblings.ContainsKey(path))
            {
                siblingDeletes[path] = siblingDeletes.GetValueOrDefault(path) + 1;
                return Json(HttpStatusCode.NotFound, "{}");
            }
            if (request.Method == HttpMethod.Get && role == "synthetic-observer")
            {
                if (removed && path == secretPath)
                {
                    PostDeleteExactMisses++;
                    return Json(HttpStatusCode.NotFound, "{}");
                }
                if (path == secretPath + "/versions")
                {
                    string vault = observation == "inventory-vault" || observation == "foreign" && SelectedReads > 0 ? Foreign : Host;
                    string name = observation == "inventory-name" ? "/secrets/other" : secretPath!;
                    var entries = values.Select((_, i) => $$"""{"id":"https://{{(i == 0 ? vault : Host)}}{{name}}/{{Versions[i]}}","attributes":{{attributes[i]}}}""").ToList();
                    if (observation == "extra" && SelectedReads > 0)
                        entries.Add($$"""{"id":"https://{{Host}}{{secretPath}}/{{Versions[2]}}","attributes":{"enabled":true} }""");
                    return Json(HttpStatusCode.OK, $$"""{"value":[{{string.Join(",", entries)}}]}""");
                }
                foreach (var sibling in siblings)
                {
                    if (path == sibling.Key + "/versions") return Inventory($"https://{Host}{sibling.Key}/{Versions[0]}");
                    if (path == sibling.Key + "/" + Versions[0]) return SiblingBundle(path: sibling.Key, sibling.Value);
                    if (path == sibling.Key) return siblingDeletes.ContainsKey(path) ? Json(HttpStatusCode.NotFound, "{}") :
                        SiblingBundle(path: sibling.Key, sibling.Value);
                }
                if (path == "/secrets")
                {
                    if (removed)
                    {
                        if (uri.Query == "?cleanupPage=2")
                        {
                            PostDeleteContinuationReads++;
                            if (observation == "cleanup-retained")
                                return Inventory($"https://{Host}{secretPath}");
                            if (observation == "cleanup-absent")
                                return Inventory($"https://{Host}/secrets/unrelated");
                        }
                        if (observation is "cleanup-retained" or "cleanup-absent")
                            return Json(HttpStatusCode.OK, $$"""{"value":[],"nextLink":"https://{{Host}}/secrets?cleanupPage=2"}""");
                        return Json(HttpStatusCode.OK, JsonSerializer.Serialize(new
                        {
                            value = siblings.Keys.Where(p => !siblingDeletes.ContainsKey(p))
                                .Select(p => new { id = $"https://{Host}{p}" })
                        }));
                    }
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
                    return Bundle(host: observation == "read-vault" ? Foreign : Host,
                        path: observation == "read-name" ? "/secrets/other" : secretPath!,
                        version: observation == "read-version" ? 1 : 0, value: 0);
                for (int i = 1; i < values.Count; i++)
                    if (path == $"{secretPath}/{Versions[i]}")
                        return observation is "denied" or "accurate" ? Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden"}}""") :
                            Bundle(Host, secretPath!, version: i, value: i);
                if (path == secretPath) return Bundle(Host, secretPath!, version: values.Count - 1, value: values.Count - 1);
            }
            if (request.Method == HttpMethod.Get && role == "synthetic-runtime" &&
                (path == $"{secretPath}/{Versions[0]}" || path == secretPath || path == "/secrets"))
            {
                SelectedReads++;
                if (path == "/secrets") return Inventory($"https://{Host}{secretPath}");
                if (path != secretPath) return Bundle(Host, secretPath!, version: 0, value: 0);
                return observation == "denied" ? Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden"}}""") :
                    Bundle(Host, secretPath!, version: 1, value: 1, observation == "success" ? """{"enabled":true}""" : null);
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private static HttpResponseMessage SiblingBundle(string path, string value) =>
            Json(HttpStatusCode.OK, $$"""{"id":"https://{{Host}}{{path}}/{{Versions[0]}}","value":"{{value}}","attributes":{"enabled":true} }""");

        private HttpResponseMessage Bundle(string host, string path, int version, int value, string? responseAttributes = null) =>
            Json(HttpStatusCode.OK, $$"""{"id":"https://{{host}}{{path}}/{{Versions[version]}}","value":"{{values[value]}}","attributes":{{responseAttributes ?? attributes[value]}} }""");

        private static HttpResponseMessage Inventory(string id) =>
            Json(HttpStatusCode.OK, $$"""{"value":[{"id":"{{id}}","attributes":{"enabled":true} }]}""");

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
