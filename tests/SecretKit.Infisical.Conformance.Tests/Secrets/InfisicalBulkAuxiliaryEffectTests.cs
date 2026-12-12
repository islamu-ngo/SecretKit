using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalBulkAuxiliaryEffectTests
{
    public static IEnumerable<(string Method, string Variant, string Boundary)> Cases() =>
        InfisicalBulkAuxiliaryCalibrationTests.Cases();

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task ClosedUnitRetainsAllOriginalVariantAndCaseAxes(string method, string variant, string boundary)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var result = await Run(provider, method, variant, boundary);
        bool gated = BulkAuxiliaryContract.Gated(variant);
        await Assert.That(result.Passed == !gated).IsTrue().Because(result.ReasonCode);
        await Assert.That(result.ReasonCode).IsEqualTo(gated ? "observer-unavailable" : "observed");
        await Assert.That(provider.Source.Opens).IsEqualTo(gated ? 0 : 1);
        await Assert.That(provider.Source.Observations).IsEqualTo(gated ? 0 : 1);
        await Assert.That(provider.ResidualCount).IsEqualTo(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        await Assert.That(provider.BorrowedPreserved).IsTrue();
        await Assert.That(provider.StorageReads.Count).IsEqualTo(gated ? 0 : 2);
    }

    [Test]
    public async Task ExplicitPrivateInputProfileUsesSourceWithoutParentRegistrationHook()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var definition = InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        try
        {
            using var env = provider.Environment(InfisicalBulkAuxiliaryCalibrationTests.Family(definition, input));
            var registry = new NativeCaseRegistry();
            registry.Add(new(definition, async (probe, token) =>
            {
                bool handled = await BulkAuxiliaryEffects.TryExecuteAsync(env, definition, probe, token,
                    provider.Source.CreateObserver());
                probe.Contract(handled, NativeFailure.ContractMismatch);
            }));
            var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
            await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
            await Assert.That(provider.Source.Opens == 1 && provider.Source.Observations == 1 &&
                provider.Source.Registrations == 0 && provider.ResidualCount == 0).IsTrue();
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }

    [Test]
    [Arguments("ignored")]
    [Arguments("partial")]
    [Arguments("ignored-comment")]
    [Arguments("plaintext-storage")]
    [Arguments("wrong-material")]
    [Arguments("denied-accepted")]
    [Arguments("extra-row")]
    [Arguments("incomplete-inventory")]
    [Arguments("wrong-plaintext")]
    [Arguments("wrong-shape")]
    [Arguments("metadata-echo")]
    [Arguments("unqualified")]
    [Arguments("borrowed-damage")]
    [Arguments("cleanup")]
    [Arguments("lost-open")]
    [Arguments("collision")]
    [Arguments("replay")]
    [Arguments("late")]
    public async Task IndependentStoragePermissionAndTerminalFaultsCannotPass(string fault)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture(fault);
        var result = await Run(provider, method: "UpdateSecretsAsync", variant: "comment.value",
            boundary: fault == "denied-accepted" ? "denied-authority" : "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode is "effect-mismatch" or "contract-mismatch" or
            "observer-unavailable" or "cleanup-incomplete").IsTrue().Because(result.ReasonCode);
        bool quarantined = fault is "cleanup" or "replay" or "late" or "borrowed-damage";
        await Assert.That(provider.Source.Registrations).IsEqualTo(quarantined ? 1 : 0);
        await Assert.That(provider.ResidualCount).IsEqualTo(quarantined ? 1 : 0);
        if (fault is "replay" or "late" or "borrowed-damage")
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        if (fault == "lost-open")
            await Assert.That(provider.Requests.Count).IsEqualTo(0);
        if (fault == "collision")
        {
            await Assert.That(provider.Requests.Count).IsEqualTo(0);
            await Assert.That(provider.Commits.Count).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("late")]
    [Arguments("replay")]
    [Arguments("pending-delivery")]
    public async Task IneligibleBulkRecoveryCannotAuthorizeStorageRemovalOrDropRegistration(string fault)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture(fault);
        var result = await Run(provider, method: "UpdateSecretsAsync", variant: "comment.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.ResidualCount).IsEqualTo(1);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("lost-complete", "observer-unavailable")]
    [Arguments("wrong-shape", "observer-unavailable")]
    [Arguments("ignored", "effect-mismatch")]
    public async Task RejectedBulkRecoveryRetainsPrimaryDiagnosisAndOwnedStorage(string fault, string expectedReason)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture(fault) { SecondaryFault = "recover-pending" };
        var result = await Run(provider, method: "UpdateSecretsAsync", variant: "comment.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.ResidualCount).IsEqualTo(1);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    public async Task ExplicitReminderClearMustChangeStorageRatherThanEchoNull()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture("retained-reminder");
        var result = await Run(provider, method: "UpdateSecretsAsync", variant: "reminderNote.null", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(provider.ResidualCount).IsEqualTo(0);
    }

    [Test]
    public async Task PrivateProtocolOwnedRequestBuffersAreClearedAfterUse()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var buffers = new List<byte[]>();
        var source = provider.Source.CreateObserver(size =>
        {
            var bytes = new byte[size]; buffers.Add(bytes); return bytes;
        });
        var result = await Run(provider, method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect", source);
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(buffers.Count > 0 && buffers.All(b => b.All(value => value == 0))).IsTrue();
        // This assertion covers owned byte buffers, not managed SDK/parser strings.
    }

    [Test]
    public async Task LostSourceCompletionCannotReplayOrResumeObservation()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture("lost-complete");
        using var env = provider.Environment(new { });
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var root = InfisicalBulkAuxiliaryCalibrationTests.Root(env,
            InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect"),
            input, provider.Source.Kind);
        var source = provider.Source.CreateObserver();
        try
        {
            var opened = await source.OpenAsync(root, input.Baseline, CancellationToken.None);
            foreach (var row in opened.Baseline) row.Erase();
            await Assert.That(async () => await source.CompleteAsync(root,
                DispatchEvidence.NotDispatched, CancellationToken.None)).Throws<NativeCaseFailureException>();
            await Assert.That(async () => await source.CompleteAsync(root,
                DispatchEvidence.NotDispatched, CancellationToken.None)).Throws<NativeCaseFailureException>();
            await Assert.That(async () => await source.ObserveAsync(root,
                CancellationToken.None)).Throws<NativeCaseFailureException>();
            await Assert.That(provider.Source.Fences.Count == 1 && provider.Source.Observations == 0 &&
                provider.Requests.Count == 0).IsTrue();
        }
        finally
        {
            var recovered = await source.RecoverAsync(root, CancellationToken.None);
            var release = BulkAuxiliaryRelease.Admit(root, recovered, null, DispatchEvidence.NotDispatched,
                null, 0, default);
            var cleanup = await source.ReleaseAsync(root, release, CancellationToken.None);
            await Assert.That(cleanup.RootAbsent && cleanup.OriginalSettled && cleanup.LateWorkExcluded &&
                cleanup.Registrations == 0 && cleanup.PendingDeliveries == 0).IsTrue();
            InfisicalBulkAuxiliaryCalibrationTests.Erase(input);
        }
    }

    [Test]
    [Arguments("undeclared")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("matching")]
    public async Task NativeBulkAuxiliaryChecksScopeBeforeProtectedBaselineOpen(string declaration)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var definition = InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync",
            variant: "metadata.encrypted", boundary: "independent-effect");
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync",
            variant: "metadata.encrypted", boundary: "independent-effect") with
        {
            ProviderRevision = NativeEnvironment.AdmittedRuntimeRelease,
            DeploymentId = "owned-local"
        };
        NativeProviderScope[] scopes = declaration switch
        {
            "matching" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = NativeEnvironment.AdmittedRuntimeRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "stale" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = "v0.166.3",
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "other-deployment" => [new()
            {
                Label = "local",
                Provider = "Infisical",
                Deployment = "other-deployment",
                ApiVersion = NativeEnvironment.AdmittedRuntimeRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            "other-scope" => [new()
            {
                Label = "other-scope",
                Provider = "Infisical",
                Deployment = "owned-local",
                ApiVersion = NativeEnvironment.AdmittedRuntimeRelease,
                RuntimeIdentity = "runtime",
                ObserverIdentity = "observer",
                SetupIdentity = "setup",
                DeniedIdentity = "denied",
                AdministrativeIdentity = "administrative"
            }],
            _ => []
        };
        var observer = new
        {
            endpoint = "https://bulk-source.invalid/",
            token = "private-source-token",
            identity = provider.Source.Identity,
            timeoutSeconds = 15
        };
        try
        {
            using var env = provider.Environment(
                InfisicalBulkAuxiliaryCalibrationTests.Family(definition, input, observer),
                declaredScopes: scopes);
            var registry = new NativeCaseRegistry();
            InfisicalStaticFamilies.Register(registry, env, [definition],
                bulkAuxiliaryTransport: provider.Source.Transport);
            var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
            if (declaration == "matching")
            {
                await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
                await Assert.That(provider.Source.Opens).IsEqualTo(1);
                await Assert.That(provider.Source.Observations).IsEqualTo(1);
                await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
                await Assert.That(provider.Source.Releases).IsEqualTo(1);
                await Assert.That(provider.ResidualCount).IsEqualTo(0);
                await Assert.That(provider.Source.Registrations).IsEqualTo(0);
            }
            else
            {
                await Assert.That(result.Passed).IsFalse();
                await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
                await Assert.That(provider.Source.Opens).IsEqualTo(0);
                await Assert.That(provider.Source.Recoveries).IsEqualTo(0);
                await Assert.That(provider.Requests.Count).IsEqualTo(0);
                await Assert.That(provider.ResidualCount).IsEqualTo(0);
            }
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }

    [Test]
    [Arguments("late-request")]
    [Arguments("borrowed-damage")]
    public async Task ChangedBulkStateAfterRecoveryInvalidatesReleaseAtRemoval(string drift)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        provider.Source.OnRecovered = root =>
        {
            if (drift == "late-request") provider.RecordLateRequest(root.Id);
            else provider.RecordBorrowedDamage();
        };
        var result = await Run(provider, method: "UpdateSecretsAsync", variant: "comment.value", boundary: "independent-effect");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        await Assert.That(provider.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(provider.Source.Releases).IsEqualTo(0);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.ResidualCount).IsEqualTo(1);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    [Arguments("recovery-requests")]
    [Arguments("recovery-commits")]
    [Arguments("recovery-request-id")]
    [Arguments("recovery-registration")]
    [Arguments("recovery-sequence")]
    [Arguments("recovery-owned-keys")]
    public async Task BulkRecoveryCannotRewriteSettledFactsOrContradictReceipt(string fault)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var result = await Run(provider, method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect",
            new Tampered(provider.Source, fault));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(provider.Source.Recoveries).IsEqualTo(1);
        await Assert.That(provider.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.ResidualCount).IsEqualTo(1);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);
    }

    [Test]
    public async Task FormerDestructiveBulkCloseCannotRemoveOwnedStorage()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        using var env = provider.Environment(new { });
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var root = InfisicalBulkAuxiliaryCalibrationTests.Root(env,
            InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect"),
            input, provider.Source.Kind);
        var source = provider.Source.CreateObserver();
        try
        {
            var opened = await source.OpenAsync(root, input.Baseline, CancellationToken.None);
            foreach (var row in opened.Baseline) row.Erase();
            using var http = new HttpClient(provider.Source.Transport);
            using var closeResponse = await PostDirectAsync(http, "bulk-auxiliary/close",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
            await Assert.That(closeResponse.StatusCode).IsEqualTo(HttpStatusCode.Gone);
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(provider.ResidualCount).IsEqualTo(1);
            await Assert.That(provider.Source.Registrations).IsEqualTo(1);

            var recovered = await source.RecoverAsync(root, CancellationToken.None);
            var release = BulkAuxiliaryRelease.Admit(root, recovered, opened, DispatchEvidence.NotDispatched,
                null, opened.Sequence, opened.At);
            var cleanup = await source.ReleaseAsync(root, release, CancellationToken.None);
            await Assert.That(cleanup.RootAbsent && cleanup.Registrations == 0).IsTrue();
            await Assert.That(provider.ResidualCount).IsEqualTo(0);
            await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }

    [Test]
    public async Task DirectBulkRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        using var env = provider.Environment(new { });
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var root = InfisicalBulkAuxiliaryCalibrationTests.Root(env,
            InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect"),
            input, provider.Source.Kind);
        var source = provider.Source.CreateObserver();
        try
        {
            var opened = await source.OpenAsync(root, input.Baseline, CancellationToken.None);
            foreach (var row in opened.Baseline) row.Erase();
            using var http = new HttpClient(provider.Source.Transport);

            using (var premature = await PostDirectAsync(http, "bulk-auxiliary/release",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = "missing", censusHash = "missing" }))
                await Assert.That(premature.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(provider.ResidualCount).IsEqualTo(1);

            var first = await RecoverDirectAsync(http, root);
            string firstHash = first.Fingerprint();

            using (var tampered = await PostDirectAsync(http, "bulk-auxiliary/release",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.EventId, censusHash = "tampered" }))
                await Assert.That(tampered.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
            // Grant is single-use: original hash is rejected after the failed attempt consumed it.
            using (var exhausted = await PostDirectAsync(http, "bulk-auxiliary/release",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.EventId, censusHash = firstHash }))
                await Assert.That(exhausted.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(provider.ResidualCount).IsEqualTo(1);

            var second = await RecoverDirectAsync(http, root);
            string secondHash = second.Fingerprint();
            using (var admitted = await PostDirectAsync(http, "bulk-auxiliary/release",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.EventId, censusHash = secondHash }))
                await Assert.That(admitted.StatusCode).IsEqualTo(HttpStatusCode.OK);
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(1);
            await Assert.That(provider.ResidualCount).IsEqualTo(0);
            await Assert.That(provider.Source.Registrations).IsEqualTo(0);

            using (var replay = await PostDirectAsync(http, "bulk-auxiliary/release",
                new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.EventId, censusHash = secondHash }))
                await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(1);
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }

    private static async Task<HttpResponseMessage> PostDirectAsync(HttpClient http, string path, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://bulk-source.invalid/" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "private-source-token");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(body, BulkAuxiliaryContract.Options);
        try
        {
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new("application/json");
            return await http.SendAsync(request, CancellationToken.None);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }

    private static async Task<BulkAuxiliaryRecovery> RecoverDirectAsync(HttpClient http, BulkAuxiliaryRoot root)
    {
        using var response = await PostDirectAsync(http, "bulk-auxiliary/recover",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        byte[] payload = await response.Content.ReadAsByteArrayAsync();
        try
        {
            using var doc = JsonDocument.Parse(payload);
            return doc.RootElement.GetProperty("facts").Deserialize<BulkAuxiliaryRecovery>(BulkAuxiliaryContract.Options)!;
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(payload); }
    }

    [Test]
    [Arguments("root")]
    [Arguments("identity")]
    [Arguments("revision")]
    [Arguments("clock")]
    [Arguments("nonce")]
    [Arguments("registration")]
    [Arguments("request-count")]
    [Arguments("unsettled")]
    [Arguments("event")]
    [Arguments("cleanup")]
    public async Task HostRejectsUnboundDirectInjectedSourceEvidence(string fault)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var result = await Run(provider, method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect",
            new Tampered(provider.Source, fault));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode is "observer-unavailable" or "cleanup-incomplete").IsTrue();
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        await Assert.That(provider.ResidualCount).IsEqualTo(0);
    }

    [Test]
    public async Task CallerSuppliedExpectedRowsCannotReplaceTypedMutationIntent()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method: "CreateSecretsAsync", variant: "comment.value", boundary: "independent-effect");
        var original = input.Expected.Single(r => r.Key == "ALPHA");
        input = input with
        {
            Expected = input.Expected.Select(r => r.Key == "ALPHA" ?
                r with { Comment = "foreign"u8.ToArray() } : r).ToArray()
        };
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(original.Comment);
        try
        {
            using var env = provider.Environment(new { });
            var definition = InfisicalBulkAuxiliaryCalibrationTests.Definition(method: "CreateSecretsAsync", variant: "comment.value", boundary: "independent-effect");
            var result = await Execute(provider, env, definition, input, provider.Source);
            await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
            await Assert.That(provider.Source.Opens).IsEqualTo(0);
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }

    internal static async Task<NativeCaseResult> Run(InfisicalBulkAuxiliaryFixture provider,
        string method, string variant, string boundary, IBulkAuxiliarySource? source = null)
    {
        var input = InfisicalBulkAuxiliaryCalibrationTests.Input(method, variant, boundary);
        try
        {
            using var env = provider.Environment(new { });
            var definition = InfisicalBulkAuxiliaryCalibrationTests.Definition(method, variant, boundary);
            provider.Source.LoseResponse = boundary == "lost-response-no-replay";
            return await Execute(provider, env, definition, input, source ?? provider.Source.CreateObserver());
        }
        finally { InfisicalBulkAuxiliaryCalibrationTests.Erase(input); }
    }
    private static async Task<NativeCaseResult> Execute(InfisicalBulkAuxiliaryFixture provider,
        NativeEnvironment env, NativeCaseDefinition definition, BulkAuxiliaryInput input, IBulkAuxiliarySource source)
    {
        var registry = new NativeCaseRegistry();
        registry.Add(new(definition, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
            bounded => BulkAuxiliaryEffects.ExecuteAsync(env, definition, probe, input, source, bounded))));
        return (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
    }
    private sealed class Tampered(IBulkAuxiliarySource source, string fault) : IBulkAuxiliarySource
    {
        public BulkAuxiliarySourceKind Kind => source.Kind;
        public string Identity => source.Identity;
        public async ValueTask<BulkAuxiliaryBinding> OpenAsync(BulkAuxiliaryRoot root, BulkAuxiliaryRow[] baseline, CancellationToken token)
        {
            var b = await source.OpenAsync(root, baseline, token);
            return fault switch
            {
                "root" => b with { Root = root with { CaseIdentity = "foreign" } },
                "identity" => b with { SourceIdentity = "foreign" },
                "revision" => b with { Root = root with { ProviderRevision = "foreign" } },
                "clock" => b with { ClockAuthority = "host-clock" },
                "nonce" => b with { Root = root with { Nonce = "foreign" } },
                _ => b
            };
        }
        public async ValueTask<BulkAuxiliaryFence> CompleteAsync(BulkAuxiliaryRoot root, DispatchEvidence receipt, CancellationToken token)
        {
            var f = await source.CompleteAsync(root, receipt, token);
            return fault switch
            {
                "registration" => f with { Registration = "foreign" },
                "request-count" => f with { OriginalRequests = 2 },
                "unsettled" => f with { Settled = false },
                _ => f
            };
        }
        public async ValueTask<BulkAuxiliarySnapshot> ObserveAsync(BulkAuxiliaryRoot root, CancellationToken token)
        {
            var s = await source.ObserveAsync(root, token);
            return fault == "event" ? s with { FenceEvent = "foreign" } : s;
        }
        public async ValueTask<BulkAuxiliaryRecovery> RecoverAsync(BulkAuxiliaryRoot root, CancellationToken token)
        {
            var r = await source.RecoverAsync(root, token);
            return fault switch
            {
                "recovery-requests" => r with { OriginalRequests = 0, RequestId = null, CommittedRows = 0 },
                "recovery-commits" => r with { CommittedRows = r.CommittedRows + 1 },
                "recovery-request-id" => r with { RequestId = "foreign-request" },
                "recovery-registration" => r with { Registration = "foreign" },
                "recovery-sequence" => r with { Sequence = 0 },
                "recovery-owned-keys" => r with { OwnedKeys = ["UNTOUCHED"] },
                _ => r
            };
        }
        public async ValueTask<BulkAuxiliaryCleanup> ReleaseAsync(BulkAuxiliaryRoot root,
            BulkAuxiliaryRelease release, CancellationToken token)
        {
            var c = await source.ReleaseAsync(root, release, token);
            return fault == "cleanup" ? c with { PendingDeliveries = 1 } : c;
        }
    }
}
