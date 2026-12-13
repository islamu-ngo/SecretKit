using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzurePropertyCleanupTests
{
    private const string PatchSelectedVersion = "11111111111111111111111111111111";
    private const string PatchLatestVersion = "22222222222222222222222222222222";

    [Test]
    [Arguments("exact", "observed", 1, true)]
    [Arguments("disable", "observed", 1, true)]
    [Arguments("disable-lost", "observer-unavailable", 1, false)]
    [Arguments("denied-authority", "observed", 1, true)]
    [Arguments("unsupported", "observed", 0, true)]
    [Arguments("first-lost", "unexpected-failure", 0, false)]
    [Arguments("second-lost", "unexpected-failure", 0, false)]
    [Arguments("foreign-seed", "missing-prerequisite", 0, false)]
    [Arguments("extra", "effect-mismatch", 0, false)]
    [Arguments("lost-response-no-replay", "cleanup-incomplete", 1, true)]
    [Arguments("cancellation-boundary", "cleanup-incomplete", 1, true)]
    [Arguments("late-version", "cleanup-incomplete", 1, true)]
    [Arguments("late-metadata", "cleanup-incomplete", 1, true)]
    [Arguments("late-material", "cleanup-incomplete", 1, true)]
    [Arguments("cleanup-denied", "cleanup-incomplete", 1, true)]
    [Arguments("observer-denied", "unexpected-failure", 1, false)]
    public async Task PropertyCleanupRequiresSettledOwnedVersions(string scenario, string reason, int patches, bool effect)
    {
        using var wire = new PropertyWire(scenario);
        using var settings = JsonDocument.Parse("""
            {
              "vaultUri":"https://properties.vault.azure.net/",
              "setup":{"token":"synthetic-setup","expiresAt":"2099-01-01T00:00:00Z"},
              "runtime":{"token":"synthetic-runtime","expiresAt":"2099-01-01T00:00:00Z"},
              "denied":{"token":"synthetic-denied","expiresAt":"2099-01-01T00:00:00Z"},
              "administrative":{"token":"synthetic-admin","expiresAt":"2099-01-01T00:00:00Z"},
              "observer":{"token":"synthetic-observer","expiresAt":"2099-01-01T00:00:00Z"},
              "families":{"C08-AR-AzureNativeLifecycle":{"namespace":"fixture"}}
            }
            """);
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.runtime.AzureKeyVaultClient.UpdatePropertiesAsync",
            Variant = scenario switch
            {
                "unsupported" => "precondition.MatchVersion.rejected",
                "disable" or "disable-lost" => "AzureUpdatePropertiesRequest.enabled.false",
                _ => "tags.empty.clear"
            },
            Scope = "owned",
            Case = scenario switch
            {
                "denied-authority" or "lost-response-no-replay" or "cancellation-boundary" => scenario,
                "disable-lost" => "lost-response-no-replay",
                _ => "independent-effect"
            }
        }, "SecretKit.AzureKeyVault.AzureKeyVaultClient.UpdatePropertiesAsync(SecretKit.AzureKeyVault.AzureUpdatePropertiesRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) =>
            AzureNativeLifecycleEffects.UpdateProperties(environment, definition, probe, token, wire)));
        bool clean = reason == "observed";
        // A failed cleanup must also invalidate success recorded by an earlier case.
        if (!clean) environment.ConfirmPrerequisite(scope: "owned", prerequisite: "approved-sandbox-cleanup", NativeObservation.Matched);
        NativeCaseResult result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();

        await Assert.That(wire.Seeds).IsEqualTo(scenario is "first-lost" or "foreign-seed" ? 1 : 2);
        await Assert.That(wire.Patches).IsEqualTo(patches);
        await Assert.That(wire.Restores).IsEqualTo(scenario == "disable" ? 1 : 0);
        await Assert.That(wire.Deletes).IsEqualTo(clean || scenario == "cleanup-denied" ? 1 : 0);
        await Assert.That(wire.HasMaterial).IsEqualTo(!clean);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(effect);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!clean);
        await Assert.That(environment.PrerequisiteResults([new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(clean);
    }

    private sealed class PropertyWire(string scenario) : HttpMessageHandler
    {
        private readonly Dictionary<string, JsonObject> versions = [];
        private string? path;
        private int materialReads;
        internal int Seeds { get; private set; }
        internal int Patches { get; private set; }
        internal int Restores { get; private set; }
        internal int Deletes { get; private set; }
        internal bool HasMaterial => versions.Count != 0;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri is not { Host: "properties.vault.azure.net" } uri)
                throw new InvalidOperationException("Unexpected fixture origin");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            string? role = request.Headers.Authorization.Parameter;
            string target = uri.AbsolutePath.TrimEnd('/');
            if (request.Method == HttpMethod.Put && role == "synthetic-setup")
            {
                Seeds++;
                path ??= target;
                string version = versions.Count == 0 ? PatchSelectedVersion : PatchLatestVersion;
                var seed = JsonNode.Parse(await request.Content!.ReadAsStringAsync(token))!.AsObject();
                seed["id"] = $"https://{uri.Host}{target}/{version}";
                versions.Add(target + "/" + version, seed);
                if (scenario == "first-lost" || scenario == "second-lost" && versions.Count == 2)
                    throw new IOException("lost seed response");
                if (scenario == "foreign-seed")
                    seed["id"] = $"https://foreign.vault.azure.net{target}/{version}";
                return Json(seed);
            }
            if (request.Method == HttpMethod.Patch && target == path + "/" + PatchSelectedVersion)
            {
                if (role == "synthetic-setup") Restores++;
                else Patches++;
                if (role == "synthetic-denied") return Json(new { }, HttpStatusCode.Forbidden);
                var patch = JsonNode.Parse(await request.Content!.ReadAsStringAsync(token))!.AsObject();
                if (scenario is "disable" or "disable-lost")
                {
                    if (role is not ("synthetic-setup" or "synthetic-runtime") ||
                        patch["attributes"]?["enabled"]?.GetValue<bool>() != (role == "synthetic-setup"))
                        throw new InvalidOperationException("Unexpected enabled flag");
                    versions[target]["attributes"]!["enabled"] = role == "synthetic-setup";
                    return Json(versions[target]);
                }
                if (role != "synthetic-runtime" || patch["tags"] is not JsonObject { Count: 0 })
                    throw new InvalidOperationException("Unexpected property update");
                versions[target]["tags"] = new JsonObject();
                return Json(versions[target]);
            }
            if (request.Method == HttpMethod.Delete && target == path && role == "synthetic-setup")
            {
                Deletes++;
                if (scenario is "cleanup-denied" or "observer-denied") return Json(new { }, HttpStatusCode.Forbidden);
                versions.Clear();
                return Json(new { }, HttpStatusCode.NotFound);
            }
            if (request.Method == HttpMethod.Get && role == "synthetic-observer")
            {
                if (target == path + "/versions")
                {
                    if (scenario == "extra" || scenario == "late-version" && materialReads >= 2)
                        versions.TryAdd("third", new JsonObject { ["id"] = $"https://{uri.Host}{path}/33333333333333333333333333333333" });
                    if (scenario == "late-metadata" && materialReads >= 2)
                        versions[path + "/" + PatchSelectedVersion]["contentType"] = "changed";
                    return Json(new { value = versions.Values });
                }
                if (versions.TryGetValue(target, out var value))
                {
                    if (scenario == "observer-denied") return Json(new { }, HttpStatusCode.Forbidden);
                    if (++materialReads > 2 && scenario == "late-material") value["value"] = "substitute";
                    return Json(value);
                }
                if (target == path && !HasMaterial) return Json(new { }, HttpStatusCode.NotFound);
                if (target == "/secrets" && !HasMaterial) return Json(new { value = Array.Empty<object>() });
            }
            throw new InvalidOperationException("Unexpected property fixture request");
        }

        private static HttpResponseMessage Json(object body, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json") };
    }

    [Test]
    [Arguments("deleted-exact", AzureLifecycleState.Applied)]
    [Arguments("deleted-missing", AzureLifecycleState.Pending)]
    [Arguments("deleted-foreign-vault", null)]
    [Arguments("deleted-other-secret-name", null)]
    [Arguments("deleted-other-version", null)]
    [Arguments("deleted-foreign-recovery", null)]
    [Arguments("deleted-other-recovery-name", null)]
    [Arguments("deleted-no-time", null)]
    public async Task DeleteStatusRequiresExactDeletedSecretEvidence(string scenario, AzureLifecycleState? expected)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var observer = new SecretClient(new Uri("https://vault.vault.azure.net"), new OfflineCredential(), options);

        AzureLifecycleState? state = await AzureNativeLifecycleEffects.ObserveDeleteStatusAsync(
            observer, name: "owned", latestVersion: "second", CancellationToken.None);

        await Assert.That(state).IsEqualTo(expected);
    }

    [Test]
    [Arguments("absent", true)]
    [Arguments("read-present", false)]
    [Arguments("late-listed", false)]
    [Arguments("incomplete", false)]
    public async Task LifecycleStatusCleanupRequiresCompleteActiveAbsence(string scenario, bool expected)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var vault = new Uri("https://vault.vault.azure.net");
        var setup = new SecretClient(vault, new OfflineCredential("synthetic-setup"), options);
        var observer = new SecretClient(vault, new OfflineCredential(), options);

        bool complete = false;
        try
        {
            await AzureNativeLifecycleEffects.RequireLifecycleStatusCleanupAsync(setup, observer, "owned", CancellationToken.None);
            complete = true;
        }
        catch (NativeCaseFailureException error) when (error.Message == "cleanup-incomplete") { }
        catch (RequestFailedException error) when (error.Status == 403) { }

        await Assert.That(complete).IsEqualTo(expected);
    }

    [Test]
    [Arguments("recovery-both-visible", AzureLifecycleState.Applied)]
    [Arguments("recovery-both-hidden", AzureLifecycleState.Pending)]
    [Arguments("recovery-first-visible", null)]
    [Arguments("recovery-latest-visible", null)]
    [Arguments("recovery-foreign-vault", null)]
    [Arguments("recovery-wrong-name", null)]
    [Arguments("recovery-wrong-version", null)]
    [Arguments("recovery-wrong-value", null)]
    [Arguments("recovery-latest-wrong-value", null)]
    public async Task RecoveryWitnessRequiresBothExactVersionsOrNeither(string scenario, AzureLifecycleState? expected)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var observer = new SecretClient(new Uri("https://vault.vault.azure.net"), new OfflineCredential(), options);

        AzureLifecycleState? state = await AzureNativeLifecycleEffects.ObserveVersionMaterialStateAsync(observer, "owned",
            first: ("first", "synthetic-first"), latest: ("second", "synthetic-second"), CancellationToken.None);

        await Assert.That(state).IsEqualTo(expected);
    }

    [Test]
    [Arguments("patch-exact", true, "observed")]
    [Arguments("patch-latest-denied", false, "unexpected-failure")]
    public async Task TagClearReportsEffectOnlyWithBothExactValues(string scenario, bool observed, string reason)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var vault = new Uri("https://vault.vault.azure.net");
        var setup = new SecretClient(vault, new OfflineCredential("synthetic-setup"), options);
        var observer = new SecretClient(vault, new OfflineCredential(), options);
        var before = new SecretProperties(new Uri(vault, $"/secrets/owned/{PatchSelectedVersion}"));
        before.Tags.Add(key: "baseline", value: "value");
        var latestBefore = new SecretProperties(new Uri(vault, $"/secrets/owned/{PatchLatestVersion}"));
        latestBefore.Tags.Add(key: "baseline", value: "latest");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "a.runtime.AzureKeyVaultClient.UpdatePropertiesAsync",
            Variant = "tags.empty.clear",
            Scope = "owned",
            Case = "independent-effect"
        },
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.UpdatePropertiesAsync(SecretKit.AzureKeyVault.AzureUpdatePropertiesRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        var target = new SecretReference(new SecretAuthority(), new AzureSecretAddress(name: "owned", version: PatchSelectedVersion));
        AzureUpdatePropertiesRequest patch = AzureNativeLifecycleEffects.Patch(target, definition.Key.Variant, DateTimeOffset.UnixEpoch);
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, async (probe, token) =>
        {
            probe.Contract(matched: true, NativeFailure.ContractMismatch);
            await AzureNativeLifecycleEffects.ObservePropertyUpdateAsync(setup, observer, (before.Id, before, "synthetic-first"),
                (latestBefore, "synthetic-second"), patch, probe, token);
        }));

        NativeCaseResult result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
    }

    [Test]
    [Arguments("versions-complete", true)]
    [Arguments("versions-foreign", false)]
    [Arguments("versions-duplicate", false)]
    [Arguments("versions-foreign-only-candidate", false)]
    [Arguments("versions-userinfo", false)]
    [Arguments("versions-missing", false)]
    public async Task VersionPairRequiresTheCompleteObserverInventory(string scenario, bool expected)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var observer = new SecretClient(new Uri("https://vault.vault.azure.net"), new OfflineCredential(), options);
        (SecretProperties Selected, SecretProperties Latest)? pair = null;
        try
        {
            pair = await AzureNativeLifecycleEffects.ObserveVersionPairAsync(
                observer, name: "owned", selectedVersion: "first", latestVersion: "second", CancellationToken.None);
        }
        catch (NativeCaseFailureException error) when (error.Message == "effect-mismatch") { }

        await Assert.That(pair.HasValue).IsEqualTo(expected);
        if (pair is { } observed)
            await Assert.That((observed.Selected.Version, observed.Latest.Version)).IsEqualTo(("first", "second"));
    }

    [Test]
    [Arguments("absent")]
    [Arguments("read-present")]
    [Arguments("read-denied")]
    [Arguments("listed")]
    [Arguments("late-listed")]
    [Arguments("incomplete")]
    [Arguments("malformed")]
    [Arguments("foreign-vault")]
    [Arguments("unrelated")]
    public async Task CleanupRequiresExactAbsenceAndCompleteIndependentInventory(string scenario)
    {
        using var http = new HttpClient(new Backend(scenario));
        var options = new SecretClientOptions { Transport = new HttpClientTransport(http) };
        options.Retry.MaxRetries = 0;
        var observer = new SecretClient(new Uri("https://vault.vault.azure.net"), new OfflineCredential(), options);
        Exception? failure = null;
        try { await AzureNativeLifecycleEffects.RequireSecretAbsent(observer, "owned", CancellationToken.None); }
        catch (Exception error) { failure = error; }

        if (scenario is "absent" or "unrelated")
            await Assert.That(failure).IsNull();
        else if (scenario is "read-denied" or "incomplete")
            await Assert.That(failure is RequestFailedException { Status: 403 }).IsTrue();
        else
            await Assert.That(failure is NativeCaseFailureException).IsTrue()
                .Because(failure?.GetType().Name ?? "cleanup accepted");
    }

    private sealed class Backend(string scenario) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            bool setupDelete = request.Method == HttpMethod.Delete &&
                request.RequestUri?.AbsolutePath is "/secrets/owned/" or "/secrets/owned";
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/test-tenant\", resource=\"https://vault.azure.net\"");
                return Task.FromResult(challenge);
            }
            string expectedBearer = setupDelete ? "synthetic-setup" : "synthetic-observer";
            if (request.Headers.Authorization?.Parameter != expectedBearer ||
                !(setupDelete || request.Method == HttpMethod.Get))
                throw new InvalidOperationException("Unexpected fixture authority or method");
            (int status, string body) = request.RequestUri!.AbsolutePath switch
            {
                "/deletedsecrets/owned" => DeletedResponse(scenario),
                "/secrets/owned/first" => scenario switch
                {
                    "recovery-both-hidden" or "recovery-latest-visible" => (404, "{}"),
                    "recovery-foreign-vault" =>
                        (200, """{"id":"https://foreign.vault.azure.net/secrets/owned/first","value":"synthetic-first"}"""),
                    "recovery-wrong-name" =>
                        (200, """{"id":"https://vault.vault.azure.net/secrets/other/first","value":"synthetic-first"}"""),
                    "recovery-wrong-version" =>
                        (200, """{"id":"https://vault.vault.azure.net/secrets/owned/second","value":"synthetic-first"}"""),
                    "recovery-wrong-value" =>
                        (200, """{"id":"https://vault.vault.azure.net/secrets/owned/first","value":"synthetic-second"}"""),
                    _ => (200, """{"id":"https://vault.vault.azure.net/secrets/owned/first","value":"synthetic-first"}""")
                },
                "/secrets/owned/second" => scenario switch
                {
                    "recovery-both-hidden" or "recovery-first-visible" => (404, "{}"),
                    "recovery-latest-wrong-value" =>
                        (200, """{"id":"https://vault.vault.azure.net/secrets/owned/second","value":"synthetic-first"}"""),
                    _ => (200, """{"id":"https://vault.vault.azure.net/secrets/owned/second","value":"synthetic-second"}""")
                },
                "/secrets/owned/" + PatchSelectedVersion =>
                    (200, $$"""{"id":"https://vault.vault.azure.net/secrets/owned/{{PatchSelectedVersion}}","value":"synthetic-first"}"""),
                "/secrets/owned/" + PatchLatestVersion => scenario == "patch-latest-denied" ? (403, "{}") :
                    (200, $$"""{"id":"https://vault.vault.azure.net/secrets/owned/{{PatchLatestVersion}}","value":"synthetic-second"}"""),
                "/secrets/owned/versions" when scenario is "patch-exact" or "patch-latest-denied" =>
                    (200, $$$"""{"value":[{"id":"https://vault.vault.azure.net/secrets/owned/{{{PatchSelectedVersion}}}","tags":{}},{"id":"https://vault.vault.azure.net/secrets/owned/{{{PatchLatestVersion}}}","tags":{"baseline":"latest"}}]}"""),
                "/secrets/owned/versions" => scenario is "versions-complete" or "versions-foreign-only-candidate" or
                    "versions-userinfo" or "versions-missing"
                    ? (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/owned/second"}],"nextLink":"https://vault.vault.azure.net/version-page"}""")
                    : (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/owned/first"},{"id":"https://vault.vault.azure.net/secrets/owned/second"}],"nextLink":"https://vault.vault.azure.net/version-page"}"""),
                "/version-page" => scenario switch
                {
                    "versions-foreign" or "versions-foreign-only-candidate" =>
                        (200, """{"value":[{"id":"https://foreign.vault.azure.net/secrets/owned/first"}]}"""),
                    "versions-userinfo" =>
                        (200, """{"value":[{"id":"https://synthetic@vault.vault.azure.net/secrets/owned/first"}]}"""),
                    "versions-missing" => (200, """{"value":[]}"""),
                    _ => (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/owned/first"}]}""")
                },
                "/secrets/owned/" or "/secrets/owned" when setupDelete => (404, "{}"),
                "/secrets/owned/" or "/secrets/owned" => scenario switch
                {
                    "read-present" => (200, """{"id":"https://vault.vault.azure.net/secrets/owned/version","value":"synthetic"}"""),
                    "read-denied" => (403, "{}"),
                    _ => (404, "{}")
                },
                "/secrets/" => scenario switch
                {
                    "malformed" => (200, """{"value":[{}]}"""),
                    "foreign-vault" => (200, """{"value":[{"id":"https://foreign.vault.azure.net/secrets/other"}]}"""),
                    "unrelated" => (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/other"}]}"""),
                    "listed" => (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/owned"}]}"""),
                    "late-listed" or "incomplete" => (200, """{"value":[],"nextLink":"https://vault.vault.azure.net/next"}"""),
                    _ => (200, """{"value":[]}""")
                },
                "/next" => scenario == "incomplete" ? (403, "{}") :
                    (200, """{"value":[{"id":"https://vault.vault.azure.net/secrets/owned"}]}"""),
                _ => throw new InvalidOperationException("Unexpected fixture path: " + request.RequestUri.AbsolutePath)
            };
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            });
        }

        private static (int Status, string Body) DeletedResponse(string scenario)
        {
            if (scenario == "deleted-missing") return (404, "{}");
            string secretHost = scenario == "deleted-foreign-vault" ? "foreign" : "vault";
            string secretName = scenario == "deleted-other-secret-name" ? "other" : "owned";
            string version = scenario == "deleted-other-version" ? "first" : "second";
            string recoveryHost = scenario == "deleted-foreign-recovery" ? "foreign" : "vault";
            string recoveryName = scenario == "deleted-other-recovery-name" ? "other" : "owned";
            string date = scenario == "deleted-no-time" ? "" : ""","deletedDate":1800000000""";
            return (200, $$"""
                {"id":"https://{{secretHost}}.vault.azure.net/secrets/{{secretName}}/{{version}}","recoveryId":"https://{{recoveryHost}}.vault.azure.net/deletedsecrets/{{recoveryName}}"{{date}}}
                """);
        }
    }

    private sealed class OfflineCredential(string bearer = "synthetic-observer") : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken) =>
            new(bearer, DateTimeOffset.MaxValue);
        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(context, cancellationToken));
    }
}
