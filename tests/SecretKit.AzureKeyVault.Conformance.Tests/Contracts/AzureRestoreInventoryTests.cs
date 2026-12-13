using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureRestoreInventoryTests
{
    [Test]
    [Arguments("complete", true)]
    [Arguments("wrong-vault", false)]
    [Arguments("wrong-name", false)]
    [Arguments("duplicate", false)]
    [Arguments("missing", false)]
    [Arguments("extra-after-pair", false)]
    [Arguments("source-read-wrong-vault", false)]
    [Arguments("source-read-wrong-name", false)]
    [Arguments("source-read-wrong-version", false)]
    [Arguments("source-read-wrong-tags", false)]
    public async Task RestoreRequiresCompleteInventoryOfTheExactDestinationSecret(string inventory, bool expected)
    {
        using var fixture = new RestoreWire(inventory);
        NativeCaseResult result = await RunRestoreAsync(fixture, "precondition.None");

        await Assert.That(result.ReasonCode).IsEqualTo(expected ? "observed" : "effect-mismatch");
        await Assert.That(result.Passed).IsEqualTo(expected);
        await Assert.That(result.EffectObserved).IsEqualTo(expected);
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(expected ? 1 : 0);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!expected);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(inventory.StartsWith("source-read-", StringComparison.Ordinal) ? 0 : 1);
        if (expected) await Assert.That(fixture.SourceInventoryCompletedBeforeDelete).IsTrue();
    }

    [Test]
    [Arguments("destination-substituted", false, "effect-mismatch")]
    [Arguments("destination-read-error", false, "unexpected-failure")]
    [Arguments("late-destination-substitution", true, "cleanup-incomplete")]
    [Arguments("late-inventory-change", true, "cleanup-incomplete")]
    [Arguments("late-source-change", true, "cleanup-incomplete")]
    public async Task AppliedRestoreDoesNotDeleteAnUnverifiedDestination(string fault, bool effectObserved, string reason)
    {
        using var fixture = new RestoreWire(fault);
        NativeCaseResult result = await RunRestoreAsync(fixture, "precondition.None");

        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(fault == "late-source-change" ? 0 : 1);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsEqualTo(effectObserved);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
    }

    [Test]
    public async Task RestoreCleansUpSourceWhenOnlyFirstSeedSucceeds()
    {
        using var fixture = new RestoreWire("second-seed-error");
        NativeCaseResult result = await RunRestoreAsync(fixture, "precondition.None");

        await Assert.That(result.ReasonCode).IsEqualTo("unexpected-failure");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(0);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
        await Assert.That(fixture.SourceInventoryCompletedBeforeDelete).IsTrue();
    }

    [Test]
    [Arguments("first-seed-rejected", 1, false)]
    [Arguments("second-seed-lost", 2, false)]
    [Arguments("second-seed-unknown", 2, false)]
    [Arguments("late-source-change", 2, true)]
    [Arguments("source-inventory-missing", 2, true)]
    [Arguments("source-inventory-duplicate", 2, true)]
    [Arguments("source-inventory-extra", 2, true)]
    [Arguments("source-inventory-error", 2, true)]
    public async Task RestoreDoesNotDeleteSourceWithoutExactAcknowledgedSeedInventory(string fault, int writes, bool effect)
    {
        using var fixture = new RestoreWire(fault);
        NativeCaseResult result = await RunRestoreAsync(fixture, "precondition.None");

        await Assert.That(fixture.SourceDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceRetained).IsTrue();
        await Assert.That(fixture.SourceWrites).IsEqualTo(writes);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsEqualTo(effect);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(effect ? "cleanup-incomplete" : "unexpected-failure");
    }

    [Test]
    [Arguments("precondition.CreateOnly.rejected")]
    [Arguments("precondition.MatchVersion.rejected")]
    public async Task RestoreRejectedBeforeDispatchDoesNotDeleteDestination(string variant)
    {
        using var fixture = new RestoreWire("complete");
        NativeCaseResult result = await RunRestoreAsync(fixture, variant);

        await Assert.That(result.Passed).IsTrue();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(0);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    [Test]
    [Arguments("lost-response-no-replay")]
    [Arguments("cancellation-boundary")]
    public async Task RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination(string boundary)
    {
        using var fixture = new RestoreWire("complete");
        NativeCaseResult result = await RunRestoreAsync(fixture, variant: "precondition.None", @case: boundary);

        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    [Test]
    public async Task RestoreDeniedByProviderDoesNotDeleteDestination()
    {
        using var fixture = new RestoreWire("complete");
        NativeCaseResult result = await RunRestoreAsync(fixture, variant: "precondition.None", @case: "denied-authority");

        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(result.Passed).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    [Test]
    public async Task BackupWitnessCleansUpItsAcknowledgedSetupRestore()
    {
        using var fixture = new RestoreWire("complete");
        NativeCaseResult result = await RunRestoreAsync(fixture, "selector.exact", backup: true);

        await Assert.That(result.Passed).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(1);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    [Test]
    public async Task BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination()
    {
        using var fixture = new RestoreWire("complete", loseSetupRestoreResponse: true);
        NativeCaseResult result = await RunRestoreAsync(fixture, "selector.exact", backup: true);

        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(0);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    [Test]
    [Arguments("retained")]
    [Arguments("inaccessible")]
    public async Task RestoreCleanupRequiresCompleteDestinationAbsence(string cleanupInventory)
    {
        using var fixture = new RestoreWire(inventory: "complete", cleanupInventory: cleanupInventory);
        NativeCaseResult result = await RunRestoreAsync(fixture, "precondition.None");

        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.DestinationRestores).IsEqualTo(1);
        await Assert.That(fixture.DestinationDeletes).IsEqualTo(1);
        await Assert.That(fixture.SourceDeletes).IsEqualTo(1);
    }

    private static async Task<NativeCaseResult> RunRestoreAsync(RestoreWire fixture, string variant,
        string @case = "independent-effect", bool backup = false)
    {
        using JsonDocument settings = JsonDocument.Parse("""
            {
                "vaultUri":"https://source.vault.azure.net/",
                "setup":{"token":"synthetic-source-setup","expiresAt":"2099-01-01T00:00:00Z"},
                "runtime":{"token":"synthetic-source-runtime","expiresAt":"2099-01-01T00:00:00Z"},
                "denied":{"token":"synthetic-source-denied","expiresAt":"2099-01-01T00:00:00Z"},
                "administrative":{"token":"synthetic-source-admin","expiresAt":"2099-01-01T00:00:00Z"},
                "observer":{"token":"synthetic-source-observer","expiresAt":"2099-01-01T00:00:00Z"},
                "families":{"C08-AR-AzureNativeLifecycle":{"namespace":"fixture","backupDestination":{
                    "vaultUri":"https://destination.vault.azure.net/",
                    "setup":{"token":"synthetic-destination-setup","expiresAt":"2099-01-01T00:00:00Z"},
                    "runtime":{"token":"synthetic-destination-runtime","expiresAt":"2099-01-01T00:00:00Z"},
                    "denied":{"token":"synthetic-destination-denied","expiresAt":"2099-01-01T00:00:00Z"},
                    "administrative":{"token":"synthetic-destination-admin","expiresAt":"2099-01-01T00:00:00Z"},
                    "observer":{"token":"synthetic-destination-observer","expiresAt":"2099-01-01T00:00:00Z"},
                    "families":{}
                }}}
            }
            """);
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = backup ? "a.runtime.AzureKeyVaultClient.BackupSecretAsync" :
            "a.runtime.AzureKeyVaultClient.RestoreSecretBackupAsync",
            Variant = variant,
            Scope = "owned",
            Case = @case
        },
            backup ? "SecretKit.AzureKeyVault.AzureKeyVaultClient.BackupSecretAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)" :
                "SecretKit.AzureKeyVault.AzureKeyVaultClient.RestoreSecretBackupAsync(SecretKit.AzureKeyVault.AzureRestoreSecretRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) =>
            AzureNativeLifecycleEffects.BackupRestore(environment, definition, probe, token, fixture)));

        environment.ConfirmPrerequisite(scope: "owned", prerequisite: "approved-sandbox-cleanup", NativeObservation.Matched);
        var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
        await Assert.That(environment.PrerequisiteResults([new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(!result.CleanupIncomplete);
        return result;
    }

    private sealed class RestoreWire(string inventory, bool loseSetupRestoreResponse = false,
        string? cleanupInventory = null) : HttpMessageHandler
    {
        private const string Source = "source.vault.azure.net";
        private const string Destination = "destination.vault.azure.net";
        private static readonly string[] Versions = ["11111111111111111111111111111111", "22222222222222222222222222222222"];
        private static readonly string[] ReplacementVersions = ["33333333333333333333333333333333", "44444444444444444444444444444444"];
        private readonly List<string> values = [];
        private readonly HashSet<string> removed = [];
        private string? name;
        private bool restored;
        private bool effectInventoryRead;
        public int DestinationRestores { get; private set; }
        public int DestinationDeletes { get; private set; }
        public int SourceDeletes { get; private set; }
        public int SourceWrites { get; private set; }
        public bool SourceRetained => values.Count > 0 && !removed.Contains(Source);
        public bool SourceInventoryCompletedBeforeDelete { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Uri uri = request.RequestUri ?? throw new InvalidOperationException("Missing fixture URI");
            string host = uri.Host;
            if (host is not (Source or Destination)) throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            string path = uri.AbsolutePath.TrimEnd('/');
            HttpMethod method = request.Method;
            string? role = request.Headers.Authorization.Parameter;
            if (host == Source && role == "synthetic-source-setup" && method == HttpMethod.Put &&
                path.StartsWith("/secrets/fixture-", StringComparison.Ordinal))
            {
                name ??= path["/secrets/".Length..];
                if (path == $"/secrets/{name}" && values.Count < Versions.Length)
                {
                    SourceWrites++;
                    if (inventory == "first-seed-rejected")
                    {
                        values.Add("synthetic-foreign-source");
                        return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
                    }
                    if (inventory == "second-seed-error" && values.Count == 1)
                        return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
                    if (inventory == "second-seed-unknown" && values.Count == 1)
                        return Json(HttpStatusCode.InternalServerError, """{"error":{"code":"InternalError","message":"Synthetic ambiguity"}}""");
                    using JsonDocument body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                    values.Add(body.RootElement.GetProperty("value").GetString()!);
                    if (inventory == "second-seed-lost" && values.Count == 2)
                        throw new HttpRequestException("Synthetic source seed response loss");
                    return Bundle(Source, values.Count - 1);
                }
            }

            string secretPath = $"/secrets/{name}";
            string authority = host == Source ? "synthetic-source-" : "synthetic-destination-";
            if (method == HttpMethod.Post && role is "synthetic-source-setup" or "synthetic-source-runtime" &&
                host == Source && path == secretPath + "/backup")
                return Json(HttpStatusCode.OK, """{"value":"c3ludGhldGlj"}""");
            if (method == HttpMethod.Post && host == Destination && path == "/secrets/restore" &&
                role is "synthetic-destination-runtime" or "synthetic-destination-setup" or "synthetic-destination-denied")
            {
                DestinationRestores++;
                if (role == "synthetic-destination-denied")
                    return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
                restored = true;
                if (role == "synthetic-destination-setup" && loseSetupRestoreResponse)
                    throw new HttpRequestException("Synthetic setup restore response loss");
                return Bundle(Destination, 1);
            }
            if (method == HttpMethod.Delete && role == authority + "setup" && path == secretPath)
            {
                if (host == Destination) DestinationDeletes++;
                else SourceDeletes++;
                removed.Add(host);
                return Json(HttpStatusCode.NotFound, "{}");
            }
            if (method == HttpMethod.Get && role == authority + "observer")
            {
                if (path == secretPath)
                    return !removed.Contains(host) && (host == Source || restored)
                        ? Bundle(host, Versions.Length - 1)
                        : Json(HttpStatusCode.NotFound, "{}");
                if (path == $"/deletedsecrets/{name}") return Json(HttpStatusCode.NotFound, "{}");
                if (path == "/secrets" && removed.Contains(host))
                {
                    if (host != Destination || cleanupInventory is null)
                        return Json(HttpStatusCode.OK, """{"value":[]}""");
                    if (uri.Query == "?fixtureCleanup=2")
                        return cleanupInventory == "retained"
                            ? Json(HttpStatusCode.OK, $$"""{"value":[{"id":"https://{{Destination}}{{secretPath}}"}]}""")
                            : Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
                    return Json(HttpStatusCode.OK,
                        $$"""{"value":[],"nextLink":"https://{{Destination}}/secrets?fixtureCleanup=2"}""");
                }
                if (!removed.Contains(host) && (host == Source || restored))
                {
                    for (int index = 0; index < values.Count; index++)
                        if (path == $"{secretPath}/{Versions[index]}")
                        {
                            if (host == Destination && inventory == "destination-read-error")
                                return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
                            return Bundle(host, index, exactRead: true);
                        }
                    if (host == Source && path == secretPath + "/versions")
                        return SourceInventory(path: secretPath, uri.Query);
                    if (host == Destination && path == secretPath + "/versions")
                    {
                        if (uri.Query == "?fixturePage=2")
                            return InventoryTail(secretPath);
                        if (uri.Query == "?fixturePage=3" && inventory == "extra-after-pair")
                            return Json(HttpStatusCode.OK, $$"""{"value":[{"id":"https://{{Destination}}{{secretPath}}/{{Versions[0]}}"}]}""");
                        return Json(HttpStatusCode.OK, $$"""{"value":[{"id":"https://{{Destination}}{{secretPath}}/{{Versions[0]}}"}],"nextLink":"https://{{Destination}}{{secretPath}}/versions?fixturePage=2"}""");
                    }
                }
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private HttpResponseMessage SourceInventory(string path, string query)
        {
            string Item(string version) => $$"""{"id":"https://{{Source}}{{path}}/{{version}}"}""";
            if (query != "?sourcePage=2" && values.Count == 2)
                return Json(HttpStatusCode.OK, $$"""{"value":[{{Item(Versions[0])}}],"nextLink":"https://{{Source}}{{path}}/versions?sourcePage=2"}""");
            if (inventory == "source-inventory-error")
                return Json(HttpStatusCode.Forbidden, """{"error":{"code":"Forbidden","message":"Synthetic denial"}}""");
            SourceInventoryCompletedBeforeDelete = true;
            string tail = inventory switch
            {
                "source-inventory-missing" => "",
                "source-inventory-duplicate" => Item(Versions[0]),
                "source-inventory-extra" => Item(Versions[1]) + "," + Item(ReplacementVersions[0]),
                _ => Item(Versions[values.Count - 1])
            };
            return Json(HttpStatusCode.OK, $$"""{"value":[{{tail}}]}""");
        }

        private HttpResponseMessage InventoryTail(string secretPath)
        {
            if (inventory == "missing") return Json(HttpStatusCode.OK, """{"value":[]}""");
            if (inventory == "extra-after-pair")
                return Json(HttpStatusCode.OK, $$"""{"value":[{"id":"https://{{Destination}}{{secretPath}}/{{Versions[1]}}"}],"nextLink":"https://{{Destination}}{{secretPath}}/versions?fixturePage=3"}""");
            string host = inventory == "wrong-vault" ? Source : Destination;
            string path = inventory == "wrong-name" ? "/secrets/other" : secretPath;
            string version = inventory == "duplicate" ? Versions[0] :
                effectInventoryRead && inventory == "late-inventory-change" ? ReplacementVersions[1] : Versions[1];
            effectInventoryRead = true;
            return Json(HttpStatusCode.OK, $$"""{"value":[{"id":"https://{{host}}{{path}}/{{version}}"}]}""");
        }

        private HttpResponseMessage Bundle(string host, int index, bool exactRead = false)
        {
            bool substituteSourceRead = exactRead && host == Source && index == 0;
            string responseHost = substituteSourceRead && inventory == "source-read-wrong-vault" ? Destination : host;
            string? responseName = substituteSourceRead && inventory == "source-read-wrong-name" ? "other" : name;
            string version = substituteSourceRead && inventory == "source-read-wrong-version" ? Versions[1] : Versions[index];
            bool replacedDestination = exactRead && host == Destination && (inventory == "destination-substituted" ||
                effectInventoryRead && inventory == "late-destination-substitution");
            if (replacedDestination) version = ReplacementVersions[index];
            string value = replacedDestination || host == Source && effectInventoryRead && inventory == "late-source-change"
                ? "synthetic-replacement-" + index : values[index];
            int tag = substituteSourceRead && inventory == "source-read-wrong-tags" ? 1 : index;
            return Json(HttpStatusCode.OK, $$"""
                {"id":"https://{{responseHost}}/secrets/{{responseName}}/{{version}}","value":"{{value}}","contentType":"backup-{{index}}","attributes":{"enabled":true},"tags":{"version":"{{tag}}"} }
                """);
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
