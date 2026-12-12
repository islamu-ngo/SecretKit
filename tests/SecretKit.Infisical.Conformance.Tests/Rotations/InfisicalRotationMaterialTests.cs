using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalRotationMaterialTests
{
    public static IEnumerable<(string Method, string Variant, string Boundary)> OriginalCases() =>
        InfisicalLifecycleFamilies.Catalog.Where(a => a.Operation is RotationMaterialEffects.Prefix + "GetAsync" or
            RotationMaterialEffects.Prefix + "ListAsync")
            .SelectMany(a => a.Variants.SelectMany(v => a.Cases.Select(c =>
                (a.Operation[RotationMaterialEffects.Prefix.Length..], v, c))));

    public static IEnumerable<InfisicalRotationProfile> PinnedProfiles() =>
        Enum.GetValues<InfisicalRotationProfile>().Where(p => RotationMaterialProfile.For(p).Pinned);

    private static InfisicalRotationProfile Profile(string variant) => variant.StartsWith("profile.", StringComparison.Ordinal) ?
        Enum.Parse<InfisicalRotationProfile>(variant[8..]) : InfisicalRotationProfile.PostgresCredentials;

    internal static NativeCaseDefinition Row(string method, string variant, string boundary)
    {
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a => a.Operation == RotationMaterialEffects.Prefix + method);
        return new(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "controlled-material",
            Case = boundary
        }, admission.Member);
    }

    internal static NativeEnvironment Environment(NativeCaseDefinition row, RotationMaterialInput input)
    {
        var legacy = new InfisicalRotationClientEffects.RotationInput(
            new(input.ProjectId, ProjectSlug: "project", input.Environment, EnvironmentId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Parent: "/borrowed"),
            "organization", input.Profile, "dddddddd-dddd-dddd-dddd-dddddddddddd",
            new(input.Profile, "backend.invalid", 5432, Database: "database", Account: "account"),
            Username1: "account-a", Username2: "account-b", null, 1, Enabled: false, input.MaximumItems, input.AllowedActions, input.DeniedActions);
        var node = JsonSerializer.SerializeToNode(legacy, InfisicalRotationMaterialFixture.Json)!.AsObject();
        node[RotationMaterialEffects.Selection] = JsonSerializer.SerializeToNode(input, InfisicalRotationMaterialFixture.Json);
        var families = new JsonObject
        {
            [InfisicalRotationClientEffects.Family] = new JsonObject
            {
                ["scopes"] = new JsonObject
                {
                    [row.Key.Scope] = new JsonObject
                    {
                        [row.Key.Operation] = new JsonObject
                        {
                            [row.Key.Variant] = new JsonObject { [row.Key.Case] = node }
                        }
                    }
                }
            }
        };
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://rotation.invalid/",
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }, InfisicalRotationMaterialFixture.Json));
    }

    internal static async Task<NativeCaseResult> Run(InfisicalRotationMaterialFixture fixture, NativeCaseDefinition row,
        RotationMaterialInput? input = null, IInfisicalRotationMaterialSource? injected = null)
    {
        using var environment = Environment(row, input ?? fixture.Input());
        var registry = new NativeCaseRegistry();
        RotationMaterialEffects.Register(registry, environment, [row], injected ?? fixture.Source.Client(),
            fixture.MetadataTransport, role => fixture.Consumer(environment, role));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
    }

    [Test]
    public async Task ProfileAndOriginalAdmissionDenominatorsStayWhole()
    {
        await Assert.That(Enum.GetValues<InfisicalRotationProfile>().Length).IsEqualTo(30);
        await Assert.That(Enum.GetValues<InfisicalRotationProfile>().Count(p => RotationMaterialProfile.For(p).Pinned)).IsEqualTo(30);
        await Assert.That(OriginalCases().Count()).IsEqualTo(248);
        await Assert.That(Enum.GetValues<InfisicalRotationProfile>().Count(p => !RotationMaterialProfile.For(p).Overlap)).IsEqualTo(5);
    }

    [Test]
    public async Task GcpMappedMaterialPreservesTheWholeJsonFileInOneDestination()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.GcpServiceAccountKey);
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.GcpServiceAccountKey", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Fields.Length).IsEqualTo(1);
        await Assert.That(fixture.Fields[0].Field).IsEqualTo("serviceAccountKey");
        using var file = JsonDocument.Parse(fixture.Fields[0].Value);
        await Assert.That(file.RootElement.GetProperty("private_key").GetString()).IsEqualTo("controlled-key");
        await Assert.That(fixture.ReadJournal.Count).IsEqualTo(2);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [MethodDataSource(nameof(PinnedProfiles))]
    public async Task SourceCalibrationUsesPublicSdkWithoutEffectHandlerOrHostTrial(InfisicalRotationProfile profile)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(profile);
        var input = fixture.Input();
        var row = Row(method: "GetAsync", variant: "profile." + profile, boundary: "independent-effect");
        using var environment = Environment(row, input);
        var root = new RotationMaterialRoot(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, input.DeploymentId, input.SourceIdentity, input.ClockEpoch,
            input.Source, input.ProjectId, input.Environment, input.Folder, input.RotationId, input.Profile,
            input.Kind, input.Generation);
        var source = fixture.Source.Client();
        using var packet = new RotationMaterialPacket(profile, input.Kind, input.Generation, input.Fields);
        using var capability = SecretMaterial.FromText(input.SetupCapability);
        // Root and Recover/Release ownership are retained BEFORE calling Open.
        bool readAttempted = false;
        SecretErrorCategory? observedStatus = null;
        RotationMaterialWindow? acceptedWindow = null;
        try
        {
            var binding = await source.OpenAsync(root, packet, capability, CancellationToken.None);
            await Assert.That(binding.ExactMaterialKnown && binding.IndependentJournals &&
                binding.SetupSettled && binding.NeverEnabled).IsTrue();
            var arm = await source.ArmAsync(binding, CancellationToken.None);
            using var http = new HttpClient(fixture.MetadataTransport, disposeHandler: false);

            var clientTokens = environment.Tokens(NativeIdentityRole.Runtime);
            await using var clientConnection = new InfisicalConnection(environment.Origin, clientTokens, new() { Transport = InfisicalTransportOptions.HostControlled(http) });
            var authority = clientConnection.Authority;
            var client = new InfisicalRotationClient(clientConnection, new(authority, clientTokens, input.ProjectId));
            readAttempted = true;
            var got = await client.GetAsync(new(authority, new InfisicalRotationAddress(input.ProjectId,
                input.Environment, path: input.Folder, profile, input.RotationId)));
            observedStatus = got.Error?.Category;
            await Assert.That(got.IsSuccess).IsTrue();
            await using var consumer = fixture.Consumer(environment, NativeIdentityRole.Runtime);
            using var actual = await RotationMaterialPacket.ReadAsync(consumer, input, denied: false, CancellationToken.None);
            using var wrong = actual.Wrong();
            var auth = await source.AuthenticateAsync(arm, actual, wrong, CancellationToken.None);
            await Assert.That(auth.ExactSuppliedMaterial && auth.CoherentGeneration && auth.IndependentBackend).IsTrue();
            await Assert.That(auth.Valid).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(auth.Wrong).IsEqualTo(BackendAuthentication.Rejected);
            await Assert.That(auth.Recheck).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(auth.AllowedActions.SequenceEqual(input.AllowedActions) &&
                auth.DeniedActions.SequenceEqual(input.DeniedActions)).IsTrue();
            var window = await source.CompleteAsync(arm, got.Error?.Category, CancellationToken.None);
            acceptedWindow = window;
            await Assert.That(window.OriginalSettled && window.ExcludesLateWork &&
                window.IndependentReadWindow && window.ConfigurationUnchanged &&
                window.MappingUnchanged && window.MaterialUnchanged && window.BackendInventoryUnchanged).IsTrue();
            await Assert.That(window.OriginalReads).IsEqualTo(1);
        }
        finally
        {
            var recovery = await source.RecoverAsync(root, CancellationToken.None);
            var release = RotationMaterialRelease.Admit(root, recovery, readAttempted, observedStatus, acceptedWindow);
            var cleanup = await source.ReleaseAsync(root, release, CancellationToken.None);
            await Assert.That(cleanup.Root == root && cleanup.CompleteInventory && cleanup.PrivateDestroyed &&
                cleanup.BackendResourcesAbsent && cleanup.MappedSecretsAbsent && cleanup.OwnedSetupAbsent &&
                cleanup.BorrowedPreserved && cleanup.CapturedMaterialRetired).IsTrue();
        }
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [MethodDataSource(nameof(OriginalCases))]
    public async Task IndependentCalibrationCoversEveryOriginalReadRow(string method, string variant, string boundary)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(Profile(variant));
        var result = await Run(fixture, Row(method, variant, boundary));
        bool pinned = RotationMaterialProfile.For(fixture.Profile).Pinned;
        await Assert.That(result.Passed).IsEqualTo(pinned).Because(result.ReasonCode);
        await Assert.That(result.ReasonCode).IsEqualTo(pinned ? "observed" : "observer-unavailable");
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
        await Assert.That(fixture.Source.Opens).IsEqualTo(pinned ? 1 : 0);
        if (!pinned) return;
        await Assert.That(fixture.MetadataReads).IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
        await Assert.That(fixture.ReadJournal.Count).IsEqualTo(fixture.Fields.Length * 2);
        await Assert.That(fixture.AuthenticationJournal.Select(a => a.Accepted).ToArray())
            .IsEquivalentTo(new[] { true, false, true, true, false });
        await Assert.That(fixture.Source.Measurements).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Source.PrivateDestroyed).IsTrue();
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
        await Assert.That(fixture.TerminalJournal.Count).IsEqualTo(1);
    }

    [Test]
    public async Task RejectedMaterialCloseDoesNotMaskLostOpen()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials, "lost-open");
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover") facts["completeInventory"] = false;
        };
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect"));
        await Assert.That((fixture.Source.Opens, fixture.Source.Arms, fixture.Source.Recoveries, fixture.Source.Releases))
            .IsEqualTo((1, 0, 1, 0));
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        await Assert.That(fixture.Source.OriginalRoot is not null && fixture.Source.OriginalRoot == fixture.Source.RecoveredRoot).IsTrue();
        await Assert.That((fixture.MetadataSends, fixture.ConsumerGets)).IsEqualTo((0, 0));
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("late-work", "observer-unavailable")]
    [Arguments("pending-work", "observer-unavailable")]
    [Arguments("pending-delivery", "cleanup-incomplete")]
    [Arguments("borrowed-damage", "cleanup-incomplete")]
    public async Task IneligibleMaterialRecoveryCannotRemoveOwnedResourcesOrDropRegistration(
        string mode, string expectedReason)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    [Arguments("wrong-material", "effect-mismatch")]
    [Arguments("lost-arm", "observer-unavailable")]
    public async Task RejectedMaterialRecoveryAfterReadFailureRetainsPrimaryDiagnosisAndResources(
        string mode, string expectedReason)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        fixture.Source.SecondaryFault = "recover-pending";
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    public async Task FormerDestructiveMaterialCloseCannotRemoveOwnedResources()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var row = Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect");
        var root = new RotationMaterialRoot(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, input.DeploymentId, input.SourceIdentity,
            input.ClockEpoch, input.Source, input.ProjectId, input.Environment, input.Folder, input.RotationId,
            input.Profile, input.Kind, input.Generation);
        var source = fixture.Source.Client();
        using var packet = new RotationMaterialPacket(input.Profile, input.Kind, input.Generation, input.Fields);
        using var capability = SecretMaterial.FromText(input.SetupCapability);
        await source.OpenAsync(root, packet, capability, CancellationToken.None);
        using var http = new HttpClient(fixture.Source, disposeHandler: false);
        using var response = await PostDirectAsync(http, "close", new { nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.Gone);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        var recovery = await source.RecoverAsync(root, CancellationToken.None);
        var release = RotationMaterialRelease.Admit(root, recovery);
        await source.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(fixture.Residual).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
    }

    [Test]
    public async Task DirectMaterialRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var row = Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect");
        var root = new RotationMaterialRoot(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, input.DeploymentId, input.SourceIdentity,
            input.ClockEpoch, input.Source, input.ProjectId, input.Environment, input.Folder, input.RotationId,
            input.Profile, input.Kind, input.Generation);
        var source = fixture.Source.Client();
        using var packet = new RotationMaterialPacket(input.Profile, input.Kind, input.Generation, input.Fields);
        using var capability = SecretMaterial.FromText(input.SetupCapability);
        await source.OpenAsync(root, packet, capability, CancellationToken.None);
        using var http = new HttpClient(fixture.Source, disposeHandler: false);
        using (var premature = await PostDirectAsync(http, "release",
            new { nonce = Guid.NewGuid().ToString("N"), root, recoverEventId = "missing", censusHash = "missing" }))
            await Assert.That(premature.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        var recovery = await source.RecoverAsync(root, CancellationToken.None);
        var release = RotationMaterialRelease.Admit(root, recovery);

        using (var tampered = await PostDirectAsync(http, "release",
            new { nonce = Guid.NewGuid().ToString("N"), root, recoverEventId = release.RecoverEventId, censusHash = "tampered" }))
            await Assert.That(tampered.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);

        // Tampered request exhausted the single-use grant.
        await Assert.That(async () => await source.ReleaseAsync(root, release, CancellationToken.None))
            .Throws<NativeCaseFailureException>();
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);

        // Fresh direct recover -> release succeeds once; replay returns 409 Conflict.
        RotationMaterialRecovery freshRecovery;
        using (var recoverResponse = await PostDirectAsync(http, "recover",
            new { nonce = Guid.NewGuid().ToString("N"), root }))
        {
            await Assert.That(recoverResponse.StatusCode).IsEqualTo(HttpStatusCode.OK);
            using var doc = JsonDocument.Parse(await recoverResponse.Content.ReadAsStringAsync());
            freshRecovery = doc.RootElement.GetProperty("facts").Deserialize<RotationMaterialRecovery>(InfisicalRotationMaterialFixture.Json)!;
        }
        var freshRelease = RotationMaterialRelease.Admit(root, freshRecovery);
        using (var ok = await PostDirectAsync(http, "release",
            new { nonce = Guid.NewGuid().ToString("N"), root, recoverEventId = freshRelease.RecoverEventId, censusHash = freshRelease.CensusHash }))
            await Assert.That(ok.StatusCode).IsEqualTo(HttpStatusCode.OK);
        using (var replay = await PostDirectAsync(http, "release",
            new { nonce = Guid.NewGuid().ToString("N"), root, recoverEventId = freshRelease.RecoverEventId, censusHash = freshRelease.CensusHash }))
            await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.Releases).IsEqualTo(1);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("borrowed-damage")]
    [Arguments("pending-work")]
    [Arguments("pending-delivery")]
    public async Task ChangedMaterialStateAfterRecoveryInvalidatesReleaseAtRemoval(string mutation)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        fixture.Source.OnRecovered = () =>
        {
            if (mutation == "borrowed-damage") fixture.Source.RecordBorrowedDamage();
            else if (mutation == "pending-work") fixture.Source.RecordPendingWork();
            else fixture.Source.RecordPendingDelivery();
        };
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(0);
        await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsGreaterThan(0);
        await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
    }

    [Test]
    public async Task MaterialRecoveryCannotContradictObservedReadStatus()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var row = Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect");
        var root = new RotationMaterialRoot(Id: Guid.NewGuid().ToString("D"), Nonce: Guid.NewGuid().ToString("N"),
            CaseIdentity: row.Key.Identity, ProviderVersion: NativeEnvironment.AdmittedRuntimeRelease, input.DeploymentId, input.SourceIdentity,
            input.ClockEpoch, input.Source, input.ProjectId, input.Environment, input.Folder, input.RotationId,
            input.Profile, input.Kind, input.Generation);
        var source = fixture.Source.Client();
        using var packet = new RotationMaterialPacket(input.Profile, input.Kind, input.Generation, input.Fields);
        using var capability = SecretMaterial.FromText(input.SetupCapability);
        await source.OpenAsync(root, packet, capability, CancellationToken.None);
        var recovery = await source.RecoverAsync(root, CancellationToken.None);
        await Assert.That(() => RotationMaterialRelease.Admit(root, recovery, readAttempted: true, observedStatus: null))
            .Throws<NativeCaseFailureException>();
        await Assert.That(() => RotationMaterialRelease.Admit(root, recovery, readAttempted: true, observedStatus: SecretErrorCategory.Denied))
            .Throws<NativeCaseFailureException>();
        var release = RotationMaterialRelease.Admit(root, recovery, readAttempted: false);
        await source.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    private static async Task<HttpResponseMessage> PostDirectAsync(HttpClient http, string route, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://source.invalid/private/rotation-material/" + route))
        {
            Content = new StringContent(JsonSerializer.Serialize(body, InfisicalRotationMaterialFixture.Json), Encoding.UTF8, "application/json")
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "source-channel-token");
        return await http.SendAsync(request, CancellationToken.None);
    }

    [Test]
    [Arguments("wrong-material", "effect-mismatch")]
    [Arguments("mixed-generation", "effect-mismatch")]
    [Arguments("wrong-accepted", "effect-mismatch")]
    [Arguments("valid-outage", "effect-mismatch")]
    [Arguments("overbroad-grants", "effect-mismatch")]
    [Arguments("read-mutation", "effect-mismatch")]
    [Arguments("configuration-mutation", "effect-mismatch")]
    [Arguments("mapping-mutation", "effect-mismatch")]
    [Arguments("denied-material-accepted", "effect-mismatch")]
    [Arguments("echo-source", "observer-unavailable")]
    [Arguments("late-work", "observer-unavailable")]
    [Arguments("pending-delivery", "cleanup-incomplete")]
    [Arguments("pending-work", "observer-unavailable")]
    [Arguments("borrowed-damage", "cleanup-incomplete")]
    [Arguments("incomplete-cleanup", "cleanup-incomplete")]
    [Arguments("lost-open", "observer-unavailable")]
    [Arguments("lost-arm", "observer-unavailable")]
    [Arguments("lost-authenticate", "observer-unavailable")]
    [Arguments("lost-complete", "observer-unavailable")]
    [Arguments("lost-recover", "cleanup-incomplete")]
    [Arguments("lost-release", "cleanup-incomplete")]
    public async Task IndependentJournalsRejectConcreteFaults(string mode, string code)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials, mode);
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(code);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.OriginalRoot == fixture.Source.RecoveredRoot).IsTrue();
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
        bool quarantined = mode is "late-work" or "pending-delivery" or "pending-work" or "borrowed-damage" or "lost-recover";
        if (quarantined)
        {
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Residual).IsGreaterThan(0);
            await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        }
        else if (mode == "incomplete-cleanup")
        {
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(fixture.Residual).IsGreaterThan(0);
            await Assert.That(fixture.Source.Registrations).IsGreaterThan(0);
        }
        else
        {
            await Assert.That(fixture.Source.OriginalRoot == fixture.Source.ClosedRoot).IsTrue();
            await Assert.That(fixture.Residual).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("open", "neverEnabled")]
    [Arguments("open", "exactMaterialKnown")]
    [Arguments("arm", "captureArmed")]
    [Arguments("authenticate", "coherentGeneration")]
    [Arguments("authenticate", "wrong")]
    [Arguments("complete", "originalSettled")]
    [Arguments("complete", "excludesLateWork")]
    [Arguments("complete", "noReplay")]
    [Arguments("recover", "completeInventory")]
    [Arguments("release", "capturedMaterialRetired")]
    public async Task ConcreteChannelRejectsOmittedRequiredEvidence(string stage, string field)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        fixture.Source.Change = (route, facts) => { if (route == stage) facts.Remove(field); };
        var result = await Run(fixture, Row(method: "ListAsync", variant: "collection.bounded", boundary: "selected-contract"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(stage is "recover" or "release" ? "cleanup-incomplete" : "observer-unavailable");
        if (stage == "recover")
        {
            await Assert.That(fixture.Source.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Residual).IsGreaterThan(0);
        }
        else
        {
            await Assert.That(fixture.Residual).IsEqualTo(0);
        }
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    public async Task PrivatePacketCopiesAndFailedSerializationClearOwnedCapacity()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var fields = fixture.Fields.Select(f => f with { Value = new string('x', 262144) }).ToArray();
        using var packet = new RotationMaterialPacket(fixture.Profile, fixture.Input().Kind, 7, fields);
        await Assert.That(JsonSerializer.Serialize(packet)).IsEqualTo("{}");
        await Assert.That(packet.ToString()).IsEqualTo("[RotationMaterialPacket]");
        var buffers = new List<byte[]>();
        int allocations = 0;
        using (var storage = new InfisicalLifecycleObservers.OwnedJsonBuffer(length =>
        {
            if (++allocations == 2) throw new InvalidOperationException("controlled-serialization-failure");
            byte[] bytes = new byte[length];
            buffers.Add(bytes);
            return bytes;
        }))
        {
            await Assert.That(() =>
            {
                using var writer = new Utf8JsonWriter(storage);
                writer.WriteStartObject();
                packet.Write(writer, "material");
                writer.WriteEndObject();
                writer.Flush();
            }).Throws<InvalidOperationException>();
        }
        await Assert.That(buffers.Count).IsGreaterThan(0);
        await Assert.That(buffers.All(b => b.All(v => v == 0))).IsTrue();
        packet.Dispose();
        await Assert.That(() =>
        {
            using var writer = new Utf8JsonWriter(Stream.Null);
            writer.WriteStartObject();
            packet.Write(writer, "material");
        }).Throws<ObjectDisposedException>();
        // Disposal of the copied packet cannot erase or mutate caller-owned input.
        await Assert.That(fields.All(f => f.Value.Length == 262144)).IsTrue();
    }

    [Test]
    public async Task UnknownReadCanSettleOneActualServerReadWithoutReplay()
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var row = Row(method: "GetAsync", variant: "selector.exact", boundary: "cancellation-boundary");
        using var environment = Environment(row, input);
        await using var trial = await RotationMaterialTrial.OpenAsync(fixture.Source.Client(), input, row, new NativeCaseProbe(),
            CancellationToken.None);
        await trial.ArmAsync(CancellationToken.None);
        using var boundary = new LifecycleTransport("lost-response-no-replay", fixture.MetadataTransport);
        using var http = new HttpClient(boundary);

        var clientTokens = environment.Tokens(NativeIdentityRole.Runtime);
        await using var clientConnection = new InfisicalConnection(environment.Origin, clientTokens, new() { Transport = InfisicalTransportOptions.HostControlled(http) });
        var authority = clientConnection.Authority;
        var client = new InfisicalRotationClient(clientConnection, new(authority, clientTokens, input.ProjectId));
        boundary.Arm();
        var result = await client.GetAsync(new(authority, new InfisicalRotationAddress(input.ProjectId,
            input.Environment, path: input.Folder, input.Profile, input.RotationId)));
        boundary.Disarm();
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(boundary.Reached.Task.IsCompletedSuccessfully).IsTrue();
        await Assert.That(fixture.MetadataReads).IsEqualTo(1);
        await using var consumer = fixture.Consumer(environment, NativeIdentityRole.Runtime);
        using var actual = await RotationMaterialPacket.ReadAsync(consumer, input, denied: false, CancellationToken.None);
        await trial.AuthenticateAsync(actual, CancellationToken.None);
        await trial.CompleteAsync(result.Error?.Category, CancellationToken.None);
        await trial.DisposeAsync();
        await Assert.That(fixture.MetadataReads).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("profile")]
    [Arguments("kind")]
    [Arguments("mapping")]
    [Arguments("version")]
    [Arguments("material")]
    [Arguments("generation")]
    public async Task ProtectedOpenRejectsWrongSelectionBeforeRuntimeRead(string fault)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.PostgresCredentials);
        var input = fixture.Input();
        var fields = input.Fields.ToArray();
        switch (fault)
        {
            case "profile": input = input with { Profile = InfisicalRotationProfile.LdapPassword }; break;
            case "kind": input = input with { Kind = RotationMaterialKind.Token }; break;
            case "mapping": fields[0] = fields[0] with { Destination = "wrong-destination" }; break;
            case "version": fields[0] = fields[0] with { Version = "99" }; break;
            case "material": fields[0] = fields[0] with { Value = "not-the-native-material" }; break;
            case "generation": input = input with { Generation = 99 }; break;
        }
        input = input with { Fields = fields };
        var result = await Run(fixture, Row(method: "GetAsync", variant: "selector.exact", boundary: "selected-contract"), input);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(fixture.MetadataReads).IsEqualTo(0);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    [Test]
    [Arguments("open", "root")]
    [Arguments("arm", "epoch")]
    [Arguments("authenticate", "version")]
    [Arguments("complete", "sequence")]
    [Arguments("complete", "event")]
    [Arguments("complete", "root")]
    public async Task HostRejectsTamperedInjectedEvidence(string stage, string fault)
    {
        await using var fixture = new InfisicalRotationMaterialFixture(InfisicalRotationProfile.LdapPassword);
        var source = new TamperedSource(fixture.Source.Client(), stage, fault);
        var result = await Run(fixture, Row(method: "GetAsync", variant: "profile.LdapPassword", boundary: "independent-effect"), injected: source);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Residual).IsEqualTo(0);
    }

    private sealed class TamperedSource(IInfisicalRotationMaterialSource inner, string stage, string fault) : IInfisicalRotationMaterialSource
    {
        private RotationMaterialStamp Change(RotationMaterialStamp stamp) => fault switch
        {
            "root" => stamp with { Root = stamp.Root with { Id = "unrelated-root" } },
            "epoch" => stamp with { Root = stamp.Root with { ClockEpoch = "stale-epoch" } },
            "version" => stamp with { Root = stamp.Root with { ProviderVersion = "wrong-version" } },
            "sequence" => stamp with { Sequence = 0 },
            "event" => stamp with { EventId = "event-1" },
            _ => throw new InvalidOperationException("fixture-fault")
        };
        public async ValueTask<RotationMaterialBinding> OpenAsync(RotationMaterialRoot root, RotationMaterialPacket packet,
            SecretMaterial capability, CancellationToken token)
        {
            var result = await inner.OpenAsync(root, packet, capability, token);
            return stage == "open" ? result with { Stamp = Change(result.Stamp) } : result;
        }
        public async ValueTask<RotationMaterialArm> ArmAsync(RotationMaterialBinding binding, CancellationToken token)
        {
            var result = await inner.ArmAsync(binding, token);
            return stage == "arm" ? result with { Stamp = Change(result.Stamp) } : result;
        }
        public async ValueTask<RotationMaterialAuthentication> AuthenticateAsync(RotationMaterialArm arm,
            RotationMaterialPacket actual, RotationMaterialPacket wrong, CancellationToken token)
        {
            var result = await inner.AuthenticateAsync(arm, actual, wrong, token);
            return stage == "authenticate" ? result with { Stamp = Change(result.Stamp) } : result;
        }
        public async ValueTask<RotationMaterialWindow> CompleteAsync(RotationMaterialArm arm, SecretErrorCategory? status, CancellationToken token)
        {
            var result = await inner.CompleteAsync(arm, status, token);
            return stage == "complete" ? result with { Stamp = Change(result.Stamp) } : result;
        }
        public ValueTask<RotationMaterialRecovery> RecoverAsync(RotationMaterialRoot root, CancellationToken token) =>
            inner.RecoverAsync(root, token);
        public ValueTask<RotationMaterialCleanup> ReleaseAsync(RotationMaterialRoot root, RotationMaterialRelease release,
            CancellationToken token) => inner.ReleaseAsync(root, release, token);
    }
}
