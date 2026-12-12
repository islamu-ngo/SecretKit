using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalPeriodicRenewalTests
{
    public static IEnumerable<(string Method, string Variant, string Boundary)> OriginalCases() =>
        InfisicalLifecycleFamilies.Catalog.Where(a => a.Operation.StartsWith(PeriodicRenewalEffects.Prefix, StringComparison.Ordinal))
            .SelectMany(a => a.Variants.SelectMany(v => a.Cases.Select(c =>
                (a.Operation[PeriodicRenewalEffects.Prefix.Length..], v, c))));

    internal static NativeCaseDefinition Row(string method, string variant, string boundary)
    {
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a => a.Operation == PeriodicRenewalEffects.Prefix + method);
        return new(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "controlled-periodic",
            Case = boundary
        }, admission.Member);
    }

    internal static NativeEnvironment Environment(InfisicalPeriodicRenewalFixture fixture, NativeCaseDefinition row,
        Action<JsonObject>? change = null, NativeProviderScope[]? nativeScopes = null)
    {
        var node = JsonSerializer.SerializeToNode(fixture.SessionInput(), InfisicalPeriodicRenewalFixture.Json)!.AsObject();
        node[PeriodicRenewalEffects.Selection] = JsonSerializer.SerializeToNode(
            fixture.Input(row.Key.Case == "denied-authority"), InfisicalPeriodicRenewalFixture.Json);
        change?.Invoke(node);
        var families = new JsonObject
        {
            [InfisicalPeriodicTokenSessionEffects.Family] = new JsonObject
            {
                ["scopes"] = new JsonObject
                {
                    [row.Key.Scope] = new JsonObject
                    {
                        [row.Key.Operation] = new JsonObject
                        { [row.Key.Variant] = new JsonObject { [row.Key.Case] = node } }
                    }
                }
            }
        };
        if (nativeScopes is not null)
            families[InfisicalPeriodicTokenSessionEffects.Family]!["observer"] = JsonSerializer.SerializeToNode(
                new InfisicalLifecycleObservers.Settings(new("https://source.invalid/private/"), Token: "private-channel-token",
                    Identity: fixture.Input().SourceIdentity, 15), InfisicalPeriodicRenewalFixture.Json);
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = fixture.Origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }, InfisicalPeriodicRenewalFixture.Json), declaredScopes: nativeScopes);
    }

    internal static async Task<NativeCaseResult> Run(InfisicalPeriodicRenewalFixture fixture,
        NativeCaseDefinition row, Action<JsonObject>? change = null)
    {
        using var env = Environment(fixture, row, change);
        var registry = new NativeCaseRegistry();
        PeriodicRenewalEffects.Register(registry, env, [row], fixture.Clock, fixture.Source.Client());
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return (await NativeCaseRunner.RunAsync(registry, [row], deadline.Token)).Single();
    }

    [Test]
    [Arguments("matching")]
    [Arguments("stale")]
    [Arguments("other-deployment")]
    [Arguments("other-scope")]
    [Arguments("missing")]
    public async Task NativeRenewalChecksScopeBeforeCredentialBearingOpen(string mode)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        var row = Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect");
        var input = fixture.Input() with { Source = PeriodicRenewalSourceKind.NativeProvider };
        var scope = new NativeProviderScope
        {
            Label = mode == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = mode == "other-deployment" ? "other" : input.Deployment,
            ApiVersion = mode == "stale" ? "v0.166.3" : "v0.167.14",
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        using var env = Environment(fixture, row, node => node[PeriodicRenewalEffects.Selection] =
            JsonSerializer.SerializeToNode(input, InfisicalPeriodicRenewalFixture.Json), mode == "missing" ? [] : [scope]);
        using var transport = new RefusingObserver();
        var registry = new NativeCaseRegistry();
        registry.Add(new(row, (probe, ct) => PeriodicRenewalEffects.ExecuteAsync(env, row, probe, fixture.Clock, null, ct, transport)));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();
        await Assert.That(transport.Opens).IsEqualTo(mode == "matching" ? 1 : 0);
        await Assert.That(transport.Version).IsEqualTo(mode == "matching" ? scope.ApiVersion : null);
        await Assert.That(result.ReasonCode).IsEqualTo(mode == "matching" ? "observer-unavailable" : "missing-input");
        await Assert.That(fixture.RenewalPosts).IsEqualTo(0);
    }

    private sealed class RefusingObserver : HttpMessageHandler
    {
        internal int Opens { get; private set; }
        internal string? Version { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/open", StringComparison.Ordinal))
            {
                Opens++;
                using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
                Version = body.RootElement.GetProperty("root").GetProperty("providerVersion").GetString();
            }
            return new(System.Net.HttpStatusCode.Forbidden);
        }
    }

    [Test]
    public async Task OriginalDenominatorRetainsThirteenVariantsAndFiveBoundaryKinds()
    {
        var cases = OriginalCases().ToArray();
        await Assert.That(cases.Length).IsEqualTo(58);
        await Assert.That(cases.Select(c => (c.Method, c.Variant)).Distinct().Count()).IsEqualTo(13);
        await Assert.That(cases.Select(c => c.Boundary).Distinct().Count()).IsEqualTo(5);
    }

    [Test]
    [MethodDataSource(nameof(OriginalCases))]
    public async Task SelectedEffectsUseOriginalJournalAndPreserveBorrowedState(string method, string variant, string boundary)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(variant);
        var result = await Run(fixture, Row(method, variant, boundary));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.BorrowedPreserved && fixture.Fenced && fixture.OriginalTerminal).IsTrue();
        await Assert.That(fixture.Source.Registrations + fixture.PendingWork + fixture.CapturedResources).IsEqualTo(0);
        await Assert.That(fixture.Source.CopiesDestroyed && fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    [Arguments("good", "NonApplied")]
    [Arguments("cancel-applied", "Applied")]
    [Arguments("partial", "Partial")]
    public async Task CancellationCanSettleWithoutRewritingStoppedReceipt(string mode, string outcome)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "cancellation-boundary"));
        await Assert.That(result.Passed).IsEqualTo(mode != "partial");
        await Assert.That(fixture.Source.Settlement!.Outcome.ToString()).IsEqualTo(outcome);
        await Assert.That(fixture.Source.Settlement.Receipt.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That(fixture.Source.Deliveries).IsEqualTo(0);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
    }

    [Test]
    public async Task SameCredentialRenewalCleansCopiesWithoutRevokingBorrowedRow()
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: "same-credential");
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(fixture.Source.Settlement!.CapturedTokenRow).IsEqualTo("runtime-row");
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved && fixture.Current.ExpiresAt > fixture.Baseline.ExpiresAt).IsTrue();
    }

    [Test]
    public async Task ForeignIngressAfterCommittedRenewalCannotAuthorizeRemoval()
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (route, _) =>
        {
            if (route == "settle") fixture.RecordForeignIngress();
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(fixture.RenewalPosts).IsEqualTo(1);
        await Assert.That(fixture.Commits.Count).IsEqualTo(1);
        await Assert.That(fixture.ForeignRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsTrue();
    }

    [Test]
    [Arguments("lost-boundary", "lost-response-no-replay", "observer-unavailable")]
    [Arguments("undecodable-renewal", "independent-effect", "contract-mismatch")]
    public async Task PreSnapshotFailureRetainsDiagnosisAndOriginalRenewalPostAcrossRejectedRecovery(
        string mode, string boundary, string expectedReason)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover") facts["completeInventory"] = false;
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary));
        await Assert.That(fixture.RenewalPosts).IsEqualTo(1);
        await Assert.That(fixture.Commits.Count).IsEqualTo(1);
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
    }

    [Test]
    [Arguments("lost-open", "independent-effect", false, 0, "observer-unavailable")]
    [Arguments("lost-open", "independent-effect", true, 0, "observer-unavailable")]
    [Arguments("lost-arm", "independent-effect", false, 0, "observer-unavailable")]
    [Arguments("lost-arm", "independent-effect", true, 0, "observer-unavailable")]
    [Arguments("lost-boundary", "lost-response-no-replay", false, 1, "observer-unavailable")]
    [Arguments("lost-boundary", "lost-response-no-replay", true, 1, "observer-unavailable")]
    [Arguments("undecodable-renewal", "independent-effect", false, 1, "contract-mismatch")]
    [Arguments("undecodable-renewal", "independent-effect", true, 1, "contract-mismatch")]
    [Arguments("lost-settle", "independent-effect", false, 1, "observer-unavailable")]
    [Arguments("lost-settle", "independent-effect", true, 1, "observer-unavailable")]
    [Arguments("lost-delivery", "independent-effect", false, 1, "observer-unavailable")]
    [Arguments("lost-delivery", "independent-effect", true, 1, "observer-unavailable")]
    public async Task OriginalRenewalReceiptAndRecoveryCensusMustAgreeBeforeRelease(
        string mode, string boundary, bool contradict, int expectedPosts, string expectedReason)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        fixture.Source.Change = (route, facts) =>
        {
            if (!contradict || route != "recover") return;
            facts["originalRequests"] = expectedPosts == 0 ? 1 : 0;
            facts["requestId"] = expectedPosts == 0 ? "fabricated-request" : "";
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary));
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(contradict);
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.RenewalPosts).IsEqualTo(expectedPosts);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(contradict ? 0 : 1);
        await Assert.That(fixture.CapturedResources).IsEqualTo(contradict ? expectedPosts : 0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(contradict ? 1 : 0);
        await Assert.That(fixture.Source.CopiesDestroyed).IsEqualTo(!contradict);
    }

    [Test]
    [Arguments("window")]
    [Arguments("requestId")]
    [Arguments("credentialHandle")]
    [Arguments("originalCommits")]
    [Arguments("originalLifetime")]
    [Arguments("capturedLifetime")]
    [Arguments("capturedTokenRow")]
    [Arguments("capturedCredentialHandle")]
    [Arguments("ownedCaptures")]
    public async Task RecoveryCannotRewriteAnAcceptedRenewalSettlement(string field)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "recover") return;
            switch (field)
            {
                case "window": facts["window"] = "other-window"; break;
                case "requestId": facts["requestId"] = "other-request"; break;
                case "credentialHandle": facts["credentialHandle"] = "other-handle"; break;
                case "originalCommits":
                    facts["originalCommits"] = 0;
                    facts["capturedLifetime"] = null;
                    facts["capturedTokenRow"] = null;
                    facts["capturedCredentialHandle"] = null;
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "originalLifetime":
                    facts["originalLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt.AddSeconds(1));
                    break;
                case "capturedLifetime":
                    facts["capturedLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt.AddSeconds(1));
                    facts["ownedCaptures"]![0]!["lifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt.AddSeconds(1));
                    break;
                case "capturedTokenRow":
                    facts["capturedTokenRow"] = "other-row";
                    facts["ownedCaptures"]![0]!["tokenRow"] = "other-row";
                    break;
                case "capturedCredentialHandle":
                    facts["capturedCredentialHandle"] = "other-captured-handle";
                    facts["ownedCaptures"]![0]!["credentialHandle"] = "other-captured-handle";
                    break;
                case "ownedCaptures":
                    facts["ownedCaptures"] = new JsonArray();
                    break;
            }
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
    }

    [Test]
    [Arguments("omitted-capture", "lost-settle", 0, 1)]
    [Arguments("forged-same-credential", "lost-settle", 1, 1)]
    [Arguments("borrowed-in-captures", "lost-settle", 0, 1)]
    [Arguments("borrowed-row-in-captures", "lost-settle", 0, 1)]
    [Arguments("same-credential-wrong-row", "lost-settle", 0, 1)]
    [Arguments("same-credential-extra-capture", "lost-settle", 0, 1)]
    [Arguments("same-credential-lifetime-mismatch", "lost-settle", 0, 1)]
    [Arguments("null-capture-element", "lost-settle", 0, 1)]
    [Arguments("past-ceiling-lifetime", "lost-settle", 0, 1)]
    [Arguments("backdated-lifetime", "lost-settle", 0, 1)]
    [Arguments("altered-policy-lifetime", "lost-settle", 0, 1)]
    [Arguments("mutated-uncommitted-lifetime", "lost-arm", 0, 0)]
    public async Task RecoveryCannotOmitOwnedCaptureOrAcceptUnqualifiedLifetime(
        string fault, string mode, int expectedReleaseRequests, int expectedCaptured)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        var ceiling = fixture.Baseline.OriginalIssuedAt + fixture.Baseline.ReportedMaximumTtl;
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "recover") return;
            switch (fault)
            {
                case "omitted-capture":
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "forged-same-credential":
                    facts["capturedTokenRow"] = "runtime-row";
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedLifetime"] = facts["originalLifetime"]!.DeepClone();
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "borrowed-in-captures":
                    var borrowedHandle = facts["credentialHandle"]!.GetValue<string>();
                    facts["ownedCaptures"]![0]!["credentialHandle"] = borrowedHandle;
                    break;
                case "borrowed-row-in-captures":
                    facts["capturedTokenRow"] = "runtime-row";
                    facts["ownedCaptures"]![0]!["tokenRow"] = "runtime-row";
                    break;
                case "same-credential-wrong-row":
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedTokenRow"] = "replacement-row";
                    facts["capturedLifetime"] = facts["originalLifetime"]!.DeepClone();
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "same-credential-extra-capture":
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedTokenRow"] = "runtime-row";
                    facts["capturedLifetime"] = facts["originalLifetime"]!.DeepClone();
                    break;
                case "same-credential-lifetime-mismatch":
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedTokenRow"] = "runtime-row";
                    facts["capturedLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt);
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "null-capture-element":
                    facts["ownedCaptures"] = new JsonArray((JsonNode?)null);
                    break;
                case "past-ceiling-lifetime":
                    facts["originalLifetime"]!["expiresAt"] = JsonValue.Create(ceiling.AddSeconds(1));
                    break;
                case "backdated-lifetime":
                    facts["originalLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt.AddSeconds(-1));
                    break;
                case "altered-policy-lifetime":
                    facts["originalLifetime"]!["reportedMaximumTtl"] = JsonValue.Create("00:00:01");
                    break;
                case "mutated-uncommitted-lifetime":
                    facts["originalLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt.AddSeconds(10));
                    break;
            }
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(expectedReleaseRequests);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(expectedCaptured);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
    }

    [Test]
    [Arguments("borrowed-row-replacement")]
    [Arguments("same-credential-wrong-row")]
    [Arguments("same-credential-lifetime-mismatch")]
    public async Task SettlementRejectsBorrowedRowInReplacementAndSameCredentialMismatches(string fault)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "settle") return;
            switch (fault)
            {
                case "borrowed-row-replacement":
                    facts["capturedTokenRow"] = "runtime-row";
                    break;
                case "same-credential-wrong-row":
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedTokenRow"] = "replacement-row";
                    facts["capturedLifetime"] = facts["originalLifetime"]!.DeepClone();
                    break;
                case "same-credential-lifetime-mismatch":
                    facts["capturedCredentialHandle"] = facts["credentialHandle"]!.GetValue<string>();
                    facts["capturedTokenRow"] = "runtime-row";
                    facts["capturedLifetime"]!["expiresAt"] = JsonValue.Create(fixture.Baseline.ExpiresAt);
                    break;
            }
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
    }

    [Test]
    public async Task QualifiedRenewalLifetimeRejectsOverflowAndMalformedBaselines()
    {
        var epoch = InfisicalPeriodicRenewalFixture.Epoch;
        var finiteMaxTtl = new PeriodicRenewalLifetime(OriginalIssuedAt: epoch, ExpiresAt: epoch.AddSeconds(60),
            InfisicalTokenLifetime.Finite, TimeSpan.MaxValue, Period: null, AbsoluteLifetimeLimit: null);
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: finiteMaxTtl, current: finiteMaxTtl)).IsFalse();

        var nearMaxPositiveOffset = new DateTimeOffset(year: 9999, month: 12, day: 31, hour: 23, minute: 0, second: 0, TimeSpan.FromHours(2));
        var offsetFinite = new PeriodicRenewalLifetime(OriginalIssuedAt: nearMaxPositiveOffset, ExpiresAt: nearMaxPositiveOffset.AddMinutes(30),
            InfisicalTokenLifetime.Finite, TimeSpan.FromHours(2), Period: null, AbsoluteLifetimeLimit: null);
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: offsetFinite,
            current: offsetFinite with { ExpiresAt = nearMaxPositiveOffset.AddMinutes(45) })).IsTrue();
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: offsetFinite,
            current: offsetFinite with { ExpiresAt = nearMaxPositiveOffset.ToUniversalTime().AddHours(2).AddSeconds(1) })).IsFalse();

        var finiteWithPeriod = new PeriodicRenewalLifetime(OriginalIssuedAt: epoch, ExpiresAt: epoch.AddSeconds(60),
            InfisicalTokenLifetime.Finite, TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(60), null);
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: finiteWithPeriod, current: finiteWithPeriod)).IsFalse();

        var periodicZeroPeriod = new PeriodicRenewalLifetime(OriginalIssuedAt: epoch, ExpiresAt: epoch.AddSeconds(60),
            InfisicalTokenLifetime.Periodic, TimeSpan.Zero, TimeSpan.Zero, epoch.AddSeconds(120));
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: periodicZeroPeriod, current: periodicZeroPeriod)).IsFalse();

        var periodicLimited = new PeriodicRenewalLifetime(OriginalIssuedAt: epoch, ExpiresAt: epoch.AddSeconds(60),
            InfisicalTokenLifetime.Periodic, TimeSpan.Zero, TimeSpan.FromSeconds(60), epoch.AddSeconds(120));
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: periodicLimited,
            current: periodicLimited with { ExpiresAt = epoch.AddSeconds(120) })).IsTrue();
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: periodicLimited,
            current: periodicLimited with { ExpiresAt = epoch.AddSeconds(121) })).IsFalse();
        await Assert.That(PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline: periodicLimited,
            current: periodicLimited with { ExpiresAt = epoch.AddSeconds(59) })).IsFalse();
    }

    [Test]
    [Arguments("applied-claims-zero-commits", "RenewAsync", "lifetime.Finite", "independent-effect", "lost-settle", true, 1)]
    [Arguments("rejected-claims-commit", "RenewAsync", "lifetime.Finite", "denied-authority", "lost-settle", true, 0)]
    [Arguments("gettoken-claims-request", "GetTokenAsync", "lifetime.Finite", "independent-effect", "lost-settle", true, 0)]
    [Arguments("lost-expire-agree", "RenewAsync", "session.expired", "independent-effect", "lost-expire", false, 0)]
    [Arguments("lost-expire-contradict", "RenewAsync", "session.expired", "independent-effect", "lost-expire", true, 0)]
    public async Task ReceiptCommitCountAndExpectationContradictionsRejectRelease(
        string scenario, string method, string variant, string boundary, string mode, bool expectBlocked, int expectedCaptured)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(variant, mode);
        fixture.Source.Change = (route, facts) =>
        {
            if (route != "recover") return;
            switch (scenario)
            {
                case "applied-claims-zero-commits":
                    facts["originalCommits"] = 0;
                    facts["originalLifetime"] = JsonSerializer.SerializeToNode(fixture.Baseline, InfisicalPeriodicRenewalFixture.Json);
                    facts["capturedLifetime"] = null;
                    facts["capturedTokenRow"] = null;
                    facts["capturedCredentialHandle"] = null;
                    facts["ownedCaptures"] = new JsonArray();
                    break;
                case "rejected-claims-commit":
                    var renewed = fixture.Baseline with { ExpiresAt = fixture.Baseline.ExpiresAt.AddSeconds(10) };
                    facts["originalCommits"] = 1;
                    facts["originalLifetime"] = JsonSerializer.SerializeToNode(renewed, InfisicalPeriodicRenewalFixture.Json);
                    facts["capturedLifetime"] = JsonSerializer.SerializeToNode(renewed, InfisicalPeriodicRenewalFixture.Json);
                    facts["capturedTokenRow"] = "fabricated-row";
                    facts["capturedCredentialHandle"] = "fabricated-handle";
                    facts["ownedCaptures"] = new JsonArray(JsonSerializer.SerializeToNode(
                        new PeriodicRenewalCapturedCredential(TokenRow: "fabricated-row", CredentialHandle: "fabricated-handle", renewed),
                        InfisicalPeriodicRenewalFixture.Json));
                    break;
                case "gettoken-claims-request":
                case "lost-expire-contradict":
                    facts["originalRequests"] = 1;
                    facts["requestId"] = "fabricated-request";
                    break;
            }
        };
        var result = await Run(fixture, Row(method, variant, boundary));
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(expectBlocked);
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(expectBlocked ? 0 : 1);
        await Assert.That(fixture.CapturedResources).IsEqualTo(expectBlocked ? expectedCaptured : 0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(expectBlocked ? 1 : 0);
        await Assert.That(fixture.Source.CopiesDestroyed).IsEqualTo(!expectBlocked);
    }

    [Test]
    public async Task DirectRecoveryAndReleaseHttpBoundariesEnforceSingleUseAndExactCensus()
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        var row = Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect");
        var input = fixture.Input();
        var root = PeriodicRenewalTrial.CreateRoot(input, row, expectsRequest: true, PeriodicRenewalBoundary.None);
        using var borrowed = SecretMaterial.FromText("runtime");
        using var capability = SecretMaterial.FromText(input.Capability);
        var source = fixture.Source.Client();
        var binding = await source.OpenAsync(root, borrowed, capability, CancellationToken.None);

        using var service = new HttpMessageInvoker(fixture.Source, disposeHandler: false);
        async Task<HttpResponseMessage> PostRaw(string route, object payload)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/periodic-renewal/" + route)
            {
                Content = new StringContent(JsonSerializer.Serialize(payload, InfisicalPeriodicRenewalFixture.Json))
            };
            req.Headers.Authorization = new(scheme: "Bearer", parameter: "private-channel-token");
            return await service.SendAsync(req, CancellationToken.None);
        }

        // Release before Recover must be refused without destruction.
        using (var preRecover = await PostRaw("release", new { nonce = "n1", fence = binding.Stamp, censusHash = "00" }))
            await Assert.That(preRecover.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        await Assert.That((fixture.DestructiveCleanupEntries, fixture.Source.Registrations, fixture.Source.CopiesDestroyed))
            .IsEqualTo((0, 1, false));

        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        // Second Recover on the same root must fail closed.
        await Assert.That(async () => await source.RecoverAsync(root, CancellationToken.None))
            .Throws<NativeCaseFailureException>();

        // Tampered censusHash must fail and consume the one-shot grant.
        using (var badHash = await PostRaw("release", new { nonce = "n2", fence = recovered.Stamp, censusHash = "WRONGHASH" }))
            await Assert.That(badHash.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        // Replaying the valid hash after grant consumption must also be refused.
        using (var afterConsumed = await PostRaw("release", new { nonce = "n3", fence = recovered.Stamp, censusHash = recovered.Fingerprint() }))
            await Assert.That(afterConsumed.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        await Assert.That((fixture.DestructiveCleanupEntries, fixture.Source.Registrations, fixture.Source.CopiesDestroyed))
            .IsEqualTo((0, 1, false));

        // Fresh fixture: replay of a valid Release must be refused on the second attempt, and lost-release reports cleanup-incomplete.
        await using var fresh = new InfisicalPeriodicRenewalFixture();
        var freshRoot = PeriodicRenewalTrial.CreateRoot(fresh.Input(), row, expectsRequest: true, PeriodicRenewalBoundary.None);
        var freshSource = fresh.Source.Client();
        var freshBinding = await freshSource.OpenAsync(freshRoot, borrowed, capability, CancellationToken.None);
        var freshRecovered = await freshSource.RecoverAsync(freshRoot, CancellationToken.None);
        var freshRelease = PeriodicRenewalRelease.Admit(freshRoot, fresh.Baseline, freshRecovered, null, freshBinding, armedHandle: null, arrival: null, accepted: null, armAttempted: false);
        await freshSource.ReleaseAsync(freshRelease, CancellationToken.None);
        await Assert.That(fresh.DestructiveCleanupEntries).IsEqualTo(1);
        using var freshService = new HttpMessageInvoker(fresh.Source, disposeHandler: false);
        using var replayReq = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/periodic-renewal/release")
        {
            Content = new StringContent(JsonSerializer.Serialize(
                new { nonce = "n4", fence = freshRelease.Fence, censusHash = freshRelease.CensusHash },
                InfisicalPeriodicRenewalFixture.Json))
        };
        replayReq.Headers.Authorization = new(scheme: "Bearer", parameter: "private-channel-token");
        using var replayed = await freshService.SendAsync(replayReq, CancellationToken.None);
        await Assert.That(replayed.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        await Assert.That(fresh.DestructiveCleanupEntries).IsEqualTo(1);

        await using var lostRelease = new InfisicalPeriodicRenewalFixture(mode: "lost-release");
        var lostResult = await Run(lostRelease, row);
        await Assert.That(lostResult.Passed || lostResult.EffectObserved).IsFalse();
        await Assert.That(lostResult.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(lostResult.CleanupIncomplete).IsTrue();
        await Assert.That((lostRelease.Source.Recoveries, lostRelease.Source.Releases)).IsEqualTo((1, 1));
    }

    [Test]
    [Arguments("pending-work")]
    [Arguments("pending-delivery")]
    [Arguments("incomplete-inventory")]
    public async Task IneligibleRenewalRecoveryDoesNotIssueDestructiveAuthority(string mode)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        string? measured = null;
        fixture.Source.Change = (route, facts) =>
        {
            if (route == "recover")
                measured = facts.Deserialize<PeriodicRenewalRecovery>(InfisicalPeriodicRenewalFixture.Json)!.Fingerprint();
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
        // The controlled HTTP handler, not typed host admission, must refuse this request.
        using var handler = new HttpMessageInvoker(fixture.Source, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/periodic-renewal/release")
        {
            Content = new StringContent(JsonSerializer.Serialize(
                new { fence = fixture.Source.RecoveredStamp!, censusHash = measured }, InfisicalPeriodicRenewalFixture.Json))
        };
        request.Headers.Authorization = new(scheme: "Bearer", parameter: "private-channel-token");
        using var refused = await handler.SendAsync(request, CancellationToken.None);
        await Assert.That(refused.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Conflict);
        await Assert.That(fixture.Source.RecoveryFence).IsNull();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
    }

    [Test]
    [Arguments("foreign-request")]
    [Arguments("borrowed-lifetime")]
    public async Task ChangedIngressAfterRecoveryInvalidatesRenewalReleaseAtRemoval(string mutation)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        bool granted = false;
        fixture.Source.Change = (route, _) =>
        {
            if (route != "recover") return;
            granted = fixture.Source.RecoveryFence is not null;
            if (mutation == "foreign-request") fixture.RecordForeignIngress();
            else fixture.MutateBorrowedLifetime(fixture.Current with { ExpiresAt = fixture.Current.ExpiresAt.AddSeconds(1) });
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(granted).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.CapturedResources).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
    }

    [Test]
    public async Task FormerDestructivePeriodicCloseCannotReleaseAnOpenedRoot()
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        var row = Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect");
        var input = fixture.Input();
        var root = PeriodicRenewalTrial.CreateRoot(input, row, expectsRequest: true, PeriodicRenewalBoundary.None);
        using var borrowed = SecretMaterial.FromText("runtime");
        using var capability = SecretMaterial.FromText(input.Capability);
        var source = fixture.Source.Client();
        var binding = await source.OpenAsync(root, borrowed, capability, CancellationToken.None);
        using var service = new HttpMessageInvoker(fixture.Source, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/periodic-renewal/close")
        {
            Content = new StringContent(JsonSerializer.Serialize(new { root }, InfisicalPeriodicRenewalFixture.Json))
        };
        request.Headers.Authorization = new(scheme: "Bearer", parameter: "private-channel-token");
        using var reply = await service.SendAsync(request, CancellationToken.None);
        await Assert.That(reply.StatusCode).IsEqualTo(System.Net.HttpStatusCode.Gone);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        await Assert.That(fixture.Source.CopiesDestroyed).IsFalse();
        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        await source.ReleaseAsync(PeriodicRenewalRelease.Admit(root, fixture.Baseline, recovered, null, binding, armedHandle: null, arrival: null, accepted: null, armAttempted: false),
            CancellationToken.None);
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Source.CopiesDestroyed).IsTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LostRenewalOpenRetainsDiagnosisAcrossCloseOutcomes(bool rejectClose)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: "lost-open");
        if (rejectClose)
            fixture.Source.Change = (route, facts) =>
            {
                if (route == "release") facts["completeInventory"] = false;
            };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That((fixture.Source.Opens, fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1, 1));
        await Assert.That(fixture.Source.OriginalRoot is not null &&
            fixture.Source.OriginalRoot == fixture.Source.RecoveredStamp!.Root).IsTrue();
        await Assert.That((fixture.RenewalPosts, fixture.Commits.Count, fixture.CapturedResources)).IsEqualTo((0, 0, 0));
        await Assert.That(fixture.BorrowedPreserved && fixture.Current == fixture.Baseline).IsTrue();
        await Assert.That(fixture.Source.CopiesDestroyed && fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsEqualTo(rejectClose);
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
    }

    [Test]
    [Arguments("lost-open")]
    [Arguments("lost-arm")]
    [Arguments("lost-settle")]
    [Arguments("echo-source")]
    [Arguments("replacement-denied")]
    public async Task MissingOrFalseEvidenceNeverPassesAndClosesOriginalRoot(string mode)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(mode: mode);
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.Source.OriginalRoot is not null &&
            fixture.Source.OriginalRoot == fixture.Source.RecoveredStamp!.Root &&
            fixture.Source.CopiesDestroyed).IsTrue();
        await Assert.That(fixture.BorrowedPreserved && fixture.OriginalTerminal && fixture.Fenced).IsTrue();
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    public static IEnumerable<(string Route, string Field)> TamperedFacts() => new[]
    {
        ("open", "credentialHandle"), ("open", "exactCredentialRowJoin"), ("open", "independentJournal"),
        ("open", "borrowedIdentityAndGrants"), ("arm", "exclusiveOriginalWindow"), ("arm", "captureArmed"),
        ("arm", "pendingWork"), ("arm", "window"), ("settle", "originalRequests"),
        ("settle", "originalCommits"), ("settle", "foreignRequests"), ("settle", "pendingWork"),
        ("settle", "pendingDeliveries"), ("settle", "originalTerminal"), ("settle", "excludesLateWork"),
        ("settle", "completeInventory"), ("settle", "noReplay"), ("settle", "borrowedIdentityAndGrants"),
        ("settle", "requestId"), ("settle", "credentialHandle"), ("settle", "capturedTokenRow"),
        ("delivery", "exactSuppliedCredential"), ("delivery", "window"), ("delivery", "tokenRow"),
        ("delivery", "credentialHandle"),
        ("recover", "window"), ("recover", "requestId"), ("recover", "credentialHandle"),
        ("recover", "originalRequests"), ("recover", "originalCommits"), ("recover", "foreignRequests"),
        ("recover", "pendingWork"), ("recover", "pendingDeliveries"), ("recover", "registrations"),
        ("recover", "originalTerminal"), ("recover", "excludesLateWork"), ("recover", "completeInventory"),
        ("recover", "noReplay"), ("recover", "borrowedIdentityAndGrants"), ("recover", "privateCopyRetained"),
        ("recover", "capturedTokenRow"), ("recover", "capturedCredentialHandle"),
        ("release", "originalTerminal"), ("release", "excludesLateWork"),
        ("release", "completeInventory"), ("release", "borrowedIdentityAndGrants"),
        ("release", "qualifiedLifetimePreserved"), ("release", "ownedCapturedResourcesAbsent"),
        ("release", "privateCopiesDestroyed"), ("release", "registrations"), ("release", "pendingWork"),
        ("release", "pendingDeliveries")
    };

    [Test]
    [MethodDataSource(nameof(TamperedFacts))]
    public async Task IndependentFactCorruptionFailsClosed(string route, string field)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (stage, node) =>
        {
            if (stage != route) return;
            var value = node[field]!;
            if (value.GetValueKind() == JsonValueKind.True) node[field] = false;
            else if (value.GetValueKind() == JsonValueKind.Number) node[field] = 2;
            else node[field] = "";
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse().Because(route + "/" + field);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, route == "recover" ? 0 : 1));
    }

    public static IEnumerable<(string Route, string Field)> StampTampering() =>
        new[] { "open", "arm", "settle", "delivery", "recover" }.SelectMany(route => new[]
        {
            "id", "nonce", "caseIdentity", "operation", "variant", "case", "providerVersion", "deployment",
            "sourceIdentity", "epoch", "identityId", "tokenRow", "registration", "event", "sequence",
            "clockAuthority", "at-default", "at-non-utc", "at-backwards"
        }.Select(field => (route, field)));

    [Test]
    [MethodDataSource(nameof(StampTampering))]
    public async Task RootClockAndEventSubstitutionFailsClosed(string route, string field)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (stage, node) =>
        {
            if (stage != route) return;
            var stamp = node["stamp"]!.AsObject();
            if (field == "sequence") stamp[field] = -1;
            else if (field == "at-default") stamp["at"] = JsonValue.Create(default(DateTimeOffset));
            else if (field == "at-non-utc") stamp["at"] = JsonValue.Create(new DateTimeOffset(year: 2040, month: 1, day: 1, hour: 2, minute: 0, second: 20, TimeSpan.FromHours(2)));
            else if (field == "at-backwards") stamp["at"] = JsonValue.Create(InfisicalPeriodicRenewalFixture.Epoch.AddSeconds(-1));
            else if (field is "registration" or "event" or "clockAuthority") stamp[field] = "";
            else stamp["root"]![field] = "substituted";
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect"));
        await Assert.That(result.Passed).IsFalse().Because(route + "/" + field);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, route == "recover" ? 0 : 1));
    }

    public static IEnumerable<(string Field, string Boundary)> LifetimeCases() =>
        new[] { "originalIssuedAt", "expiresAt", "lifetime", "reportedMaximumTtl", "period", "absoluteLifetimeLimit" }
            .SelectMany(field => new[] { "independent-effect", "denied-authority", "lost-response-no-replay" }
                .Select(boundary => (field, boundary)));

    [Test]
    [MethodDataSource(nameof(LifetimeCases))]
    public async Task AllSixLifetimeFieldsRequireIndependentSourceAgreement(string field, string boundary)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (stage, node) =>
        {
            if (stage != "settle") return;
            var lifetime = node["originalLifetime"]!.AsObject();
            lifetime[field] = field switch
            {
                "lifetime" => JsonValue.Create("Periodic"),
                "period" or "reportedMaximumTtl" => JsonValue.Create("00:00:01"),
                _ => JsonValue.Create(InfisicalPeriodicRenewalFixture.Epoch.AddSeconds(1))
            };
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary));
        await Assert.That(result.Passed).IsFalse().Because(field);
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
    }

    [Test]
    [Arguments("lifetime.Finite", "originalLifetime", 0)]
    [Arguments("lifetime.Finite", "originalLifetime", 1)]
    [Arguments("lifetime.Finite", "capturedLifetime", 0)]
    [Arguments("lifetime.Finite", "capturedLifetime", 1)]
    [Arguments("lifetime.Periodic.absolute-limit", "originalLifetime", 0)]
    [Arguments("lifetime.Periodic.absolute-limit", "originalLifetime", 1)]
    [Arguments("lifetime.Periodic.absolute-limit", "capturedLifetime", 0)]
    [Arguments("lifetime.Periodic.absolute-limit", "capturedLifetime", 1)]
    public async Task LostRenewalCertifiesExpiryAtButNotPastTheEstablishedCeiling(
        string variant, string field, int secondsPastCeiling)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture(variant,
            renewalStep: secondsPastCeiling == 0 ? TimeSpan.FromSeconds(100) : null);
        var baseline = fixture.Baseline;
        var ceiling = baseline.AbsoluteLifetimeLimit ?? baseline.OriginalIssuedAt + baseline.ReportedMaximumTtl;
        if (secondsPastCeiling != 0)
            fixture.Source.Change = (stage, node) =>
            {
                if (stage == "settle") node[field]!["expiresAt"] = JsonValue.Create(ceiling.AddSeconds(secondsPastCeiling));
            };

        var result = await Run(fixture, Row(method: "RenewAsync", variant, boundary: "lost-response-no-replay"));

        await Assert.That(fixture.Source.Settlement!.Outcome).IsEqualTo(PeriodicRenewalOutcome.Applied);
        await Assert.That(fixture.Source.Settlement.Receipt.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        await Assert.That(fixture.Source.Deliveries).IsEqualTo(0);
        await Assert.That(result.Passed).IsEqualTo(secondsPastCeiling == 0);
        await Assert.That(result.ReasonCode).IsEqualTo(secondsPastCeiling == 0 ? "observed" : "effect-mismatch");
        await Assert.That(fixture.OriginalTerminal && fixture.BorrowedPreserved).IsTrue();
        await Assert.That(fixture.CapturedResources).IsEqualTo(0);
    }

    [Test]
    public async Task SnapshotCannotSupplyTheOptionalSourceAndSelectionDoesNotRemoveLegacy()
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        var row = Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "independent-effect");
        using var env = Environment(fixture, row);
        await Assert.That(PeriodicRenewalEffects.Selected(env, row)).IsTrue();
        using var legacy = Environment(fixture, row, node => node.Remove(PeriodicRenewalEffects.Selection));
        await Assert.That(PeriodicRenewalEffects.Selected(legacy, row)).IsFalse();
        var registry = new NativeCaseRegistry();
        registry.Add(new(row, (probe, token) => InfisicalLifecycleFamilies.BoundedAsync(probe, token,
            bounded => PeriodicRenewalEffects.ExecuteAsync(env, row, probe, fixture.Clock, null, bounded))));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(fixture.Source.Opens).IsEqualTo(0);
    }

    [Test]
    [Arguments("window")]
    [Arguments("credentialHandle")]
    [Arguments("requestId")]
    [Arguments("boundary")]
    [Arguments("responseHeld")]
    [Arguments("event")]
    public async Task InterruptedAttemptCannotConsumeAnotherRequestEvent(string field)
    {
        await using var fixture = new InfisicalPeriodicRenewalFixture();
        fixture.Source.Change = (stage, node) =>
        {
            if (field == "requestId")
            {
                if (stage == "settle") node[field] = "another-original-request";
            }
            else if (stage == "boundary")
            {
                if (field == "responseHeld") node[field] = false;
                else if (field == "boundary") node[field] = "None";
                else if (field == "event") node["stamp"]!["event"] = "event-2";
                else node[field] = "other-window-or-credential";
            }
        };
        var result = await Run(fixture, Row(method: "RenewAsync", variant: "lifetime.Finite", boundary: "lost-response-no-replay"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That((fixture.Source.Recoveries, fixture.Source.Releases)).IsEqualTo((1, 1));
        await Assert.That(fixture.OriginalTerminal && fixture.BorrowedPreserved).IsTrue();
    }
}
