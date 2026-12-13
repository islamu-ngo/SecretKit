using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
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
        var (result, confirmed) = await RunAsync(fixture, "status-recover");
        await Assert.That(fixture.RecoveryAttempts).IsEqualTo(attempts);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retainedInInventory);
        await Assert.That(fixture.SetupDeletes).IsEqualTo(1);
        await Assert.That(confirmed).IsEqualTo(!retainedInInventory);
    }

    [Test]
    [Arguments("status-delete", "first-lost", 0, "unexpected-failure")]
    [Arguments("status-recover", "second-lost", 0, "unexpected-failure")]
    [Arguments("status-recover", "foreign", 0, "missing-prerequisite")]
    [Arguments("status-recover", "extra", 0, "effect-mismatch")]
    [Arguments("status-recover", "wrong-material", 0, "effect-mismatch")]
    [Arguments("status-recover", "setup-delete-lost", 1, "unexpected-failure")]
    [Arguments("status-recover", "applied", 2, "observed")]
    [Arguments("status-recover", "pending", 1, "cleanup-incomplete")]
    [Arguments("status-recover", "late-extra", 1, "cleanup-incomplete")]
    [Arguments("status-delete", "applied", 0, "observed")]
    [Arguments("status-delete", "pending", 0, "cleanup-incomplete")]
    [Arguments("status-delete", "cancellation-boundary", 0, "cleanup-incomplete")]
    [Arguments("delete", "second-lost", 0, "unexpected-failure")]
    [Arguments("delete", "applied", 0, "observed")]
    [Arguments("delete", "lost-response-no-replay", 0, "cleanup-incomplete")]
    [Arguments("recover", "applied", 2, "observed")]
    [Arguments("recover", "lost-response-no-replay", 1, "cleanup-incomplete")]
    [Arguments("recover", "pending", 1, "observer-unavailable")]
    [Arguments("deleted", "first-lost", 0, "unexpected-failure")]
    [Arguments("deleted", "applied", 1, "observed")]
    [Arguments("deleted", "setup-delete-lost", 1, "unexpected-failure")]
    [Arguments("version", "first-lost", 0, "unexpected-failure")]
    [Arguments("version", "applied", 1, "observed")]
    [Arguments("version", "late-extra", 0, "cleanup-incomplete")]
    [Arguments("version", "late-material", 0, "cleanup-incomplete")]
    public async Task LifecycleCleanupRequiresSettledOwnedVersions(
        string route, string observation, int setupDeletes, string reason)
    {
        using var fixture = new RecoveryWire(observation, retainedInInventory: false);
        var (result, confirmed) = await RunAsync(fixture, route, observation);
        bool dispatched = observation is "applied" or "pending" or "late-extra" or "lost-response-no-replay" or "cancellation-boundary";
        await Assert.That(fixture.SeedAttempts).IsEqualTo(
            route is "version" or "deleted" || observation is "first-lost" or "foreign" ? 1 : 2);
        await Assert.That(fixture.SetupDeletes).IsEqualTo(setupDeletes);
        await Assert.That(fixture.RuntimeDeletes).IsEqualTo(dispatched && route is "status-delete" or "delete" ? 1 : 0);
        await Assert.That(fixture.RecoveryAttempts).IsEqualTo(dispatched && route is "status-recover" or "recover" ? 1 : 0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason is "observed" or "cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(reason != "observed");
        await Assert.That(confirmed).IsEqualTo(reason == "observed");
    }

    private static async Task<(NativeCaseResult Result, bool Confirmed)> RunAsync(
        RecoveryWire fixture, string route, string observation = "pending")
    {
        using var settings = JsonDocument.Parse("""
            {
              "vaultUri": "https://preflight.vault.azure.net/",
              "setup": {"token":"synthetic-setup","expiresAt":"2099-01-01T00:00:00Z"},
              "runtime": {"token":"synthetic-runtime","expiresAt":"2099-01-01T00:00:00Z"},
              "denied": {"token":"synthetic-denied","expiresAt":"2099-01-01T00:00:00Z"},
              "administrative": {"token":"synthetic-admin","expiresAt":"2099-01-01T00:00:00Z"},
              "observer": {"token":"synthetic-observer","expiresAt":"2099-01-01T00:00:00Z"},
              "families": {"C08-AR-AzureNativeLifecycle":{"statusNamespace":"fixture","namespace":"fixture"}}
            }
            """);
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        const string reference = "SecretKit.Core.SecretReference";
        const string mutation = reference + ",SecretKit.Core.MutationReceipt";
        const string status = "SecretKit.AzureKeyVault.AzureLifecycleOperation";
        string state = observation == "pending" ? "Pending" : "Applied";
        var (method, argument, variant) = route switch
        {
            "status-recover" => ("CheckLifecycleStatusAsync", status, "kind.Recover." + state),
            "status-delete" => ("CheckLifecycleStatusAsync", status, "kind.Delete." + state),
            "delete" => ("StartDeleteSecretAsync", mutation, "input.target"),
            "recover" => ("StartRecoverDeletedSecretAsync", mutation, "input.target"),
            "deleted" => ("GetDeletedSecretAsync", reference, "selector.exact"),
            "version" => ("GetSecretVersionAsync", reference, "version.exact.valid"),
            _ => throw new InvalidOperationException()
        };
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.runtime.AzureKeyVaultClient." + method,
            Variant = variant,
            Scope = "owned",
            Case = observation is "lost-response-no-replay" or "cancellation-boundary" ? observation : "selected-contract"
        },
            $"SecretKit.AzureKeyVault.AzureKeyVaultClient.{method}({argument},System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        AzureNativeLifecycleEffects.Register(registry, environment, [definition], fixture);
        if (observation != "applied")
            environment.ConfirmPrerequisite(scope: "owned", prerequisite: "approved-sandbox-cleanup", NativeObservation.Matched);
        NativeCaseResult result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
        return (result, environment.PrerequisiteResults([new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed);
    }

    private sealed class RecoveryWire(string observation, bool retainedInInventory) : HttpMessageHandler
    {
        private const string Host = "preflight.vault.azure.net";
        private const string First = "11111111111111111111111111111111";
        private const string Latest = "22222222222222222222222222222222";
        private string? name;
        private readonly Dictionary<string, JsonObject> versions = [];
        private int selectedReads;
        private int materialReads;
        private bool deleted;
        public int SeedAttempts { get; private set; }
        public int SetupDeletes { get; private set; }
        public int RuntimeDeletes { get; private set; }
        public int RecoveryAttempts { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (request.RequestUri is not { Host: Host } uri) throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            HttpMethod method = request.Method;
            string path = uri.AbsolutePath.TrimEnd('/');
            string? role = request.Headers.Authorization.Parameter;
            if (role == "synthetic-setup" && method == HttpMethod.Put &&
                path.StartsWith("/secrets/fixture-", StringComparison.Ordinal))
            {
                SeedAttempts++;
                name ??= path["/secrets/".Length..];
                if (path == $"/secrets/{name}" && versions.Count < 2)
                {
                    string version = versions.Count == 0 ? First : Latest;
                    var seed = JsonNode.Parse(await request.Content!.ReadAsStringAsync(token))!.AsObject();
                    seed["id"] = $"https://{Host}{path}/{version}";
                    versions.Add(version, seed);
                    if (observation == "first-lost" || observation == "second-lost" && versions.Count == 2)
                        throw new IOException("Setup response lost");
                    if (observation == "foreign") seed["id"] = $"https://foreign.vault.azure.net{path}/{version}";
                    return Json(HttpStatusCode.OK, seed.ToJsonString());
                }
            }
            string latest = versions.Count == 2 ? Latest : First;
            if (name is not null && role is "synthetic-setup" or "synthetic-runtime" &&
                method == HttpMethod.Delete && path == $"/secrets/{name}")
            {
                if (role == "synthetic-setup") SetupDeletes++;
                else RuntimeDeletes++;
                if (deleted) return Json(HttpStatusCode.NotFound, "{}");
                deleted = true;
                if (observation == "setup-delete-lost") throw new IOException("Setup delete response lost");
                return Deleted(version: latest, recoveryHost: Host);
            }
            if (name is not null && role is "synthetic-observer" or "synthetic-runtime" && method == HttpMethod.Get)
            {
                if (role == "synthetic-runtime") selectedReads++;
                bool pendingDelete = RuntimeDeletes > 0 && observation == "pending";
                if (path == "/deletedsecrets" && role == "synthetic-runtime")
                    return Json(HttpStatusCode.OK, pendingDelete ? """{"value":[]}""" :
                        $$"""{"value":[{{DeletedBody(version: latest, recoveryHost: Host)}}]}""");
                if (path == $"/deletedsecrets/{name}")
                    return !deleted || pendingDelete || observation == "concealed" ? Json(HttpStatusCode.NotFound, "{}") :
                        Deleted(version: observation == "wrong-version" ? First : latest,
                            recoveryHost: observation == "foreign-recovery" ? "foreign.vault.azure.net" : Host);
                if (path == $"/secrets/{name}/versions")
                {
                    if (deleted) return Json(HttpStatusCode.NotFound, "{}");
                    var rows = versions.Values.ToList();
                    if (observation == "extra" || observation == "late-extra" && selectedReads > 0 &&
                        materialReads >= (RecoveryAttempts > 0 ? 4 : 2))
                        rows.Add(new JsonObject { ["id"] = $"https://{Host}/secrets/{name}/33333333333333333333333333333333" });
                    return Json(HttpStatusCode.OK, JsonSerializer.Serialize(new { value = rows }));
                }
                if (path.StartsWith($"/secrets/{name}/", StringComparison.Ordinal) &&
                    versions.TryGetValue(path.Split('/')[^1], out var value))
                {
                    if (deleted) return Json(HttpStatusCode.NotFound, "{}");
                    if (role == "synthetic-observer") materialReads++;
                    if (observation == "wrong-material" || observation == "late-material" && materialReads > 1)
                        value["value"] = "substitute";
                    return Json(HttpStatusCode.OK, value.ToJsonString());
                }
                if (path == $"/secrets/{name}") return deleted ? Json(HttpStatusCode.NotFound, "{}") :
                    Json(HttpStatusCode.OK, versions[latest].ToJsonString());
                if (path == "/secrets")
                    return Json(HttpStatusCode.OK, retainedInInventory
                        ? $$"""{"value":[{"id":"https://{{Host}}/secrets/{{name}}"}]}"""
                        : """{"value":[]}""");
            }
            if (name is not null && deleted && role == "synthetic-runtime" && method == HttpMethod.Post &&
                path == $"/deletedsecrets/{name}/recover")
            {
                RecoveryAttempts++;
                if (observation is not ("applied" or "pending" or "late-extra" or "lost-response-no-replay"))
                    return Json(HttpStatusCode.Forbidden, "{}");
                deleted = observation == "pending";
                return Json(HttpStatusCode.OK, versions[latest].ToJsonString());
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private HttpResponseMessage Deleted(string version, string recoveryHost) =>
            Json(HttpStatusCode.OK, DeletedBody(version, recoveryHost));

        private string DeletedBody(string version, string recoveryHost) =>
            $$"""{"id":"https://{{Host}}/secrets/{{name}}/{{version}}","recoveryId":"https://{{recoveryHost}}/deletedsecrets/{{name}}","deletedDate":1800000000,"scheduledPurgeDate":1800086400}""";

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
