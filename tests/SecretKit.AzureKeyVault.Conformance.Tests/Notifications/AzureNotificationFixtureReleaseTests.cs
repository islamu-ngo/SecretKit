using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureNotificationFixtureReleaseTests
{
    private const string Vault = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/owned-group/providers/Microsoft.KeyVault/vaults/owned-vault";
    private const string Notification = Vault + "/providers/Microsoft.EventGrid/eventSubscriptions/owned-notification";

    [Test]
    [Arguments("lost", true)]
    [Arguments("lost", false)]
    [Arguments("canceled", true)]
    [Arguments("canceled", false)]
    [Arguments("malformed", true)]
    [Arguments("malformed", false)]
    [Arguments("foreign-lease", true)]
    [Arguments("foreign-lease", false)]
    [Arguments("invalid-facts", true)]
    [Arguments("invalid-facts", false)]
    public async Task OriginalPreparationFailureReleasesOnlyOriginalSelector(string fault, bool absent)
    {
        using var fixture = new Fixture(fault, release: absent ? "complete" : "remaining");
        Exception? failure = await fixture.Execute();
        await Assert.That(failure is not null || fixture.Probe.Result(fixture.Definition.Key).Passed == false).IsTrue();
        await Assert.That(fixture.Released).IsTrue();
        await Assert.That(fixture.SelectedReached).IsFalse();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        await Assert.That(fixture.ReleaseCanceled).IsFalse();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!absent);
        await Assert.That(result.ReasonCode).IsNotEqualTo("cleanup-incomplete");
        if (fault == "canceled")
            await Assert.That(failure is OperationCanceledException).IsTrue();
        else if (fault == "lost")
            await Assert.That(failure is HttpRequestException).IsTrue();
        else
            await Assert.That(result.ReasonCode is "observer-unavailable" or "missing-prerequisite").IsTrue();
    }

    [Test]
    [Arguments("complete")]
    [Arguments("foreign-selector")]
    [Arguments("pending")]
    [Arguments("undrained")]
    [Arguments("remaining")]
    [Arguments("missing-owned-absence")]
    [Arguments("extra-absence")]
    [Arguments("borrowed-overlap")]
    [Arguments("duplicate-owned")]
    [Arguments("invalid-owned")]
    [Arguments("null-owned")]
    [Arguments("null-borrowed")]
    [Arguments("null-absent")]
    [Arguments("null-remaining")]
    [Arguments("malformed")]
    [Arguments("lost")]
    public async Task OriginalHandlerRequiresClosedDrainedExactOwnedAbsence(string release)
    {
        using var fixture = new Fixture(fault: "lost", release);
        Exception? failure = await fixture.Execute();
        await Assert.That(failure is HttpRequestException).IsTrue();
        await Assert.That(fixture.Released).IsTrue();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsNotEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(release != "complete");
    }

    [Test]
    [Arguments("normal", "complete")]
    [Arguments("normal", "known-owned-mismatch")]
    [Arguments("selected-failure", "complete")]
    [Arguments("selected-canceled", "complete")]
    public async Task ValidLeaseKeepsActualSelectedSdkWorkInsideReleaseProtection(string fault, string release)
    {
        using var fixture = new Fixture(fault, release);
        Exception? failure = await fixture.Execute();
        if (fault == "normal" && release == "complete")
            await Assert.That(failure).IsNull();
        await Assert.That(fixture.SelectedReached).IsTrue();
        await Assert.That(fixture.Released).IsTrue();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        await Assert.That(fixture.ReleaseCanceled).IsFalse();
        await Assert.That(fixture.SelectedBackend.Disposed).IsFalse();
        if (fault == "selected-canceled")
            await Assert.That(failure is OperationCanceledException).IsTrue();
        else
            await Assert.That(fixture.Probe.Result(fixture.Definition.Key).ReasonCode).IsEqualTo(
                release != "complete" ? "cleanup-incomplete" : fault == "normal" ? "observed" : "contract-mismatch");
    }

    [Test]
    [Arguments("duplicate-trigger", false)]
    [Arguments("duplicate-observation", false)]
    [Arguments("unissued-observation", false)]
    [Arguments("substituted-observation", false)]
    [Arguments("null-observation", false)]
    [Arguments("reordered-observation", true)]
    public async Task NotificationObservationRequiresExactUnorderedTriggerMembership(string fault, bool observed)
    {
        using var fixture = new Fixture(fault, release: "complete");
        var failure = await fixture.Execute();
        if (observed)
        {
            await Assert.That(failure).IsNull();
            await Assert.That(fixture.ConfirmedManagementPrerequisites).IsEquivalentTo(["approved-sandbox-cleanup"]);
            await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
        }
        else
            await Assert.That(failure).IsTypeOf<NativeCaseFailureException>();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "observer-unavailable");
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(fixture.Released).IsTrue();
    }

    [Test]
    [Arguments("closure-after-observation", "observer-unavailable")]
    [Arguments("delivery-before-arm", "effect-mismatch")]
    [Arguments("delivery-after-closure", "effect-mismatch")]
    [Arguments("exclusion-before-arm", "effect-mismatch")]
    [Arguments("exclusion-after-closure", "effect-mismatch")]
    [Arguments("wrong-trigger-for-exclusion", "effect-mismatch")]
    public async Task NotificationObservationRejectsEvidenceOutsideTheArmedWindow(string fault, string reason)
    {
        using var fixture = new Fixture(fault, release: "complete");
        await Assert.That(await fixture.Execute()).IsTypeOf<NativeCaseFailureException>();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(fixture.Released).IsTrue();
    }

    [Test]
    [Arguments("read-distinct", true)]
    [Arguments("read-retry", true)]
    [Arguments("read-other-scope", true)]
    [Arguments("read-delivery-exclusion-collision", false)]
    public async Task NotificationReadRequiresDisjointScopedDeliveryAndExclusionIdentity(string scenario, bool observed)
    {
        using var fixture = new Fixture(fault: scenario, release: "complete");
        var failure = await fixture.Execute();
        await Assert.That(fixture.SelectedReached).IsTrue();
        if (observed) await Assert.That(failure).IsNull();
        else await Assert.That(failure is NativeCaseFailureException { Message: "effect-mismatch" }).IsTrue();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "effect-mismatch");
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.Released && !fixture.ReleaseCanceled).IsTrue();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
    }

    [Test]
    [Arguments("delete-distinct", true)]
    [Arguments("delete-retry", true)]
    [Arguments("delete-other-scope", true)]
    [Arguments("delete-removal-collision", false)]
    [Arguments("delete-filter-collision", false)]
    [Arguments("delete-request-collision", false)]
    public async Task NotificationDeleteRequiresConsistentScopedExclusionIdentity(string scenario, bool observed)
    {
        using var fixture = new Fixture(fault: scenario, release: "complete");
        var failure = await fixture.Execute();
        await Assert.That(fixture.SelectedReached).IsTrue();
        if (observed) await Assert.That(failure).IsNull();
        else await Assert.That(failure is NativeCaseFailureException { Message: "effect-mismatch" }).IsTrue();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "effect-mismatch");
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.Released && !fixture.ReleaseCanceled).IsTrue();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
    }

    [Test]
    [Arguments("mutation-in-window", "observed")]
    [Arguments("mutation-closed-before-baseline", "observer-unavailable")]
    [Arguments("mutation-closed-at-baseline", "observer-unavailable")]
    [Arguments("mutation-delivery-before-baseline", "effect-mismatch")]
    [Arguments("mutation-delivery-at-baseline", "effect-mismatch")]
    [Arguments("mutation-exclusion-before-baseline", "effect-mismatch")]
    [Arguments("mutation-exclusion-at-baseline", "effect-mismatch")]
    public async Task MutationObservationRequiresEvidenceStrictlyAfterItsBaseline(string fault, string reason)
    {
        using var fixture = new Fixture(fault, release: "complete");
        _ = await fixture.Execute();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(fixture.SelectedReached).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        if (result.EffectObserved)
        {
            await Assert.That(fixture.ConfirmedManagementPrerequisites).IsEquivalentTo(["approved-sandbox-cleanup"]);
            await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
        }
        await Assert.That(fixture.Released).IsTrue();
    }

    [Test]
    [Arguments("denied-read-unchanged", "observed")]
    [Arguments("denied-read-changed", "effect-mismatch")]
    [Arguments("denied-read-unexpected-success", "contract-mismatch")]
    [Arguments("denied-read-foreign-baseline", "observer-unavailable")]
    public async Task DeniedNotificationReadRequiresBoundUnchangedState(string scenario, string reason)
    {
        using var fixture = new Fixture(fault: scenario, release: "complete");
        var failure = await fixture.Execute();
        var result = fixture.Probe.Result(fixture.Definition.Key);
        bool observed = reason == "observed";
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(observed);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        if (observed) await Assert.That(failure).IsNull();
        else await Assert.That(failure).IsTypeOf<NativeCaseFailureException>();
        await Assert.That(string.Join(",", fixture.ReadSteps)).IsEqualTo(
            scenario == "denied-read-foreign-baseline" ? "baseline" : "baseline,dispatch,post");
        await Assert.That(fixture.Released).IsTrue();
        await Assert.That(fixture.ReleaseSelector).IsEqualTo(fixture.Original);
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    [Test]
    [Arguments("normal")]
    [Arguments("mutation-in-window")]
    [Arguments("denied-read-unchanged")]
    public async Task InstalledNotificationRegistrationRefusesPopulatedFixtureSettings(string scenario)
    {
        // An HTTP loopback observer makes even an accidental return to the old
        // path fail during endpoint admission, without accessing the network.
        using var fixture = new Fixture(fault: scenario, release: "complete", new("http://127.0.0.1/"));
        var result = await fixture.ExecuteInstalledRegistration();
        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(fixture.Original).IsNull();
        await Assert.That(fixture.SelectedReached).IsFalse();
        await Assert.That(fixture.Released).IsFalse();
        await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
    }

    [Test]
    [Arguments("version-observed", true)]
    [Arguments("version-unexpected-access", false)]
    public async Task OriginalVersionTriggerRequiresReadContrastWithoutConfirmingIdentity(string scenario, bool observed)
    {
        using var fixture = new Fixture(fault: scenario, release: "complete");
        var failure = await fixture.Execute();
        if (observed)
            await Assert.That(failure).IsNull();
        else
            await Assert.That(failure).IsTypeOf<NativeCaseFailureException>();
        await Assert.That(fixture.SecretRequests.ToArray()).IsEquivalentTo(
            ["PUT:runtime:/secrets/unused", "GET:observer:/secrets/unused/" + Fixture.Version,
             "GET:denied:/secrets/unused/" + Fixture.Version]);
        await Assert.That(fixture.TriggerRequests).IsEqualTo(observed ? 1 : 0);
        await Assert.That(fixture.TriggerVersion).IsEqualTo(observed ? Fixture.Version : null);
        var result = fixture.Probe.Result(fixture.Definition.Key);
        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "effect-mismatch");
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(fixture.Released).IsTrue();
        await Assert.That(fixture.ConfirmedManagementPrerequisites).IsEquivalentTo(["approved-sandbox-cleanup"]);
        await Assert.That(fixture.ConfirmedDeliveryPrerequisites).IsEqualTo(0);
    }

    private sealed class Fixture : IDisposable
    {
        private readonly string fault;
        private readonly string release;
        private readonly OwnedAzureEnvironment env;
        private readonly CancellationTokenSource caller = new();
        private readonly HttpClient selectedHttp;
        private readonly HttpClientTransport selectedTransport;
        private readonly NativeCaseRegistry registry = new();
        private readonly Guid leaseId = Guid.NewGuid();
        private readonly Guid subscriptionId = Guid.NewGuid();
        private readonly DateTimeOffset preparedAt = DateTimeOffset.UtcNow.AddSeconds(-10);
        private readonly NotificationAdministrationEffects.Configuration configuration =
            new("https://owned.invalid/webhook", [VaultNotificationEvent.SecretNearExpiry], []);
        private bool IsDelete => fault.StartsWith("delete-", StringComparison.Ordinal);
        private bool IsMutation => IsDelete || fault.StartsWith("mutation-", StringComparison.Ordinal);
        private bool IsDeniedRead => fault.StartsWith("denied-read-", StringComparison.Ordinal);
        private bool UsesBaselineWindow => IsMutation || IsDeniedRead;
        internal NativeCaseDefinition Definition { get; }
        internal NativeCaseProbe Probe { get; } = new();
        internal FixtureSelector? Original { get; private set; }
        internal FixtureSelector? ReleaseSelector { get; private set; }
        internal bool Released { get; private set; }
        internal bool ReleaseCanceled { get; private set; }
        internal bool SelectedReached { get; private set; }
        internal Backend SelectedBackend { get; }
        internal List<string> SecretRequests { get; } = [];
        internal List<string> ReadSteps { get; } = [];
        internal int TriggerRequests { get; private set; }
        internal string? TriggerVersion { get; private set; }
        private string? storedValue;
        internal const string Version = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        internal IEnumerable<string> ConfirmedManagementPrerequisites => env.PrerequisiteResults(
            [new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "selected-runtime-identity"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "selected-administrative-identity"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "scoped-administrative-rights"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "azure-arm-public-cloud-rights"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "event-grid-registration-rights"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "approved-sandbox-cleanup")])
            .Where(row => row.Confirmed).Select(row => row.Prerequisite);
        internal int ConfirmedDeliveryPrerequisites => env.PrerequisiteResults(
            [new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "owned-https-webhook-observer"),
             new(Provider: "AzureKeyVault", Definition.Key.Scope, Prerequisite: "event-grid-delivery-authority")]).Count(row => row.Confirmed);

        internal Fixture(string fault, string release, Uri? observerEndpoint = null)
        {
            this.fault = fault;
            this.release = release;
            if (fault.StartsWith("version-", StringComparison.Ordinal))
                configuration = configuration with { Events = [VaultNotificationEvent.SecretNewVersionCreated] };
            if (IsDelete)
                configuration = configuration with { Events = [VaultNotificationEvent.SecretNearExpiry, VaultNotificationEvent.SecretNewVersionCreated] };
            var endpoint = new ObserverEndpoint(observerEndpoint ?? new("https://fixture.invalid/"),
                "private-capability", TimeSpan.FromSeconds(5));
            var identities = new ManagementIdentities(Setup: Token("setup-arm"), Administrative: Token("admin-arm"),
                Denied: Token("denied-arm"), Observer: Token("observer-arm"));
            var input = new NotificationAdministrationEffects.Input(endpoint, identities,
                Guid.Parse("11111111-1111-1111-1111-111111111111"), ResourceGroup: "owned-group", Location: "eastus",
                Guid.Parse("22222222-2222-2222-2222-222222222222"), configuration,
                StaticSecret: new("private", NotificationAttributeKind.Static, "private-value", IsSecret: true),
                StaticNonsecret: new("public", NotificationAttributeKind.Static, "public-value", IsSecret: false),
                Dynamic: new("dynamic", NotificationAttributeKind.Dynamic, "data.Id", IsSecret: false),
                MaximumPages: 2, MaximumItems: 20, TimeSpan.FromSeconds(5), VaultNotificationEvent.SecretExpired, "unused");
            using var settings = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                vaultUri = "https://owned-vault.vault.azure.net",
                setup = Credential("setup"),
                runtime = Credential("runtime"),
                denied = Credential("denied"),
                administrative = Credential("administrative"),
                observer = Credential("observer"),
                families = new Dictionary<string, object> { ["NotificationAdministration"] = input }
            }, new JsonSerializerOptions(ManagementAdmission.Json) { IgnoreReadOnlyProperties = false }));
            env = OwnedAzureEnvironment.Create(settings.RootElement);
            var member = NotificationAdministrationEffects.Members.Single(m =>
                m.Operation.EndsWith(IsDelete ? ".DeleteNotificationAsync" :
                    IsMutation ? ".UpdateNotificationAsync" : ".GetNotificationFullUrlAsync", StringComparison.Ordinal));
            Definition = new(new()
            {
                Provider = "AzureKeyVault",
                Operation = member.Operation,
                Variant = IsDelete ? "input.scope" :
                IsMutation ? "event.SecretNearExpiry" : "selector.exact",
                Scope = "controlled",
                Case = IsDeniedRead ? "denied-authority" : "selected-contract"
            }, member.Member);
            SelectedBackend = new(async (request, token) =>
            {
                if (request.RequestUri!.Host == "owned-vault.vault.azure.net")
                    return await SecretRequest(request, token);
                await Assert.That(request.Method).IsEqualTo(IsDelete ? HttpMethod.Delete : IsMutation ? HttpMethod.Patch : HttpMethod.Post);
                await Assert.That(request.RequestUri!.AbsolutePath).IsEqualTo(IsMutation ? Notification : Notification + "/getFullUrl");
                await Assert.That(request.RequestUri.Query).IsEqualTo("?api-version=2025-02-15");
                await Assert.That(request.Headers.Authorization?.ToString()).IsEqualTo(IsDeniedRead ? "Bearer denied-arm" : "Bearer admin-arm");
                SelectedReached = true;
                if (IsDeniedRead) ReadSteps.Add("dispatch");
                if (fault == "selected-canceled")
                {
                    // This actual selected dispatch is the barrier before cancellation.
                    caller.Cancel();
                    token.ThrowIfCancellationRequested();
                }
                if (fault == "selected-failure" || IsDeniedRead && fault != "denied-read-unexpected-success")
                    return new(HttpStatusCode.Forbidden) { Content = new StringContent("{\"error\":{\"code\":\"Forbidden\"}}") };
                if (IsDelete) return new(HttpStatusCode.NoContent);
                if (IsMutation)
                {
                    var updated = Json(new
                    {
                        id = Notification,
                        name = "owned-notification",
                        type = "Microsoft.EventGrid/eventSubscriptions",
                        properties = new
                        {
                            topic = Vault,
                            provisioningState = "Succeeded",
                            destination = new { endpointType = "WebHook", properties = new { endpointUrl = configuration.EndpointUrl } }
                        }
                    });
                    updated.StatusCode = HttpStatusCode.Created;
                    return updated;
                }
                return Json(new { endpointUrl = configuration.EndpointUrl });
            });
            selectedHttp = new(SelectedBackend);
            selectedTransport = new(selectedHttp);
            NotificationAdministrationEffects.RegisterControlled(registry, env, [Definition],
                selected => new(selected, new Backend(Observe)), selectedTransport, runtimeTransport: selectedTransport);
        }

        private async Task<HttpResponseMessage> SecretRequest(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath.TrimEnd('/');
            if (!configuration.Events.Contains(VaultNotificationEvent.SecretNewVersionCreated) ||
                !(path == "/secrets/unused" || request.Method == HttpMethod.Get && path == "/secrets/unused/" + Version))
                throw new InvalidOperationException("unexpected-controlled-secret-request");
            if (request.Headers.Authorization is null)
            {
                var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized);
                challenge.Headers.TryAddWithoutValidation(name: "WWW-Authenticate",
                    value: "Bearer authorization=\"https://login.microsoftonline.com/22222222-2222-2222-2222-222222222222\", resource=\"https://vault.azure.net\"");
                return challenge;
            }
            string dispatch = request.Method.Method + ":" + request.Headers.Authorization.Parameter;
            SecretRequests.Add(dispatch + ":" + path);
            switch (dispatch)
            {
                case "PUT:runtime":
                    using (var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token)))
                        storedValue = body.RootElement.GetProperty("value").GetString();
                    break;
                case "GET:observer" when storedValue is not null:
                    break;
                case "GET:denied" when storedValue is not null:
                    if (fault == "version-unexpected-access") break;
                    var refusal = Json(new { error = new { code = "Forbidden" } });
                    refusal.StatusCode = HttpStatusCode.Forbidden;
                    return refusal;
                default: throw new InvalidOperationException("unexpected-controlled-secret-dispatch");
            }
            return Json(new
            {
                id = "https://owned-vault.vault.azure.net/secrets/unused/" + Version,
                value = storedValue,
                attributes = new { enabled = true }
            });
        }

        internal async Task<NativeCaseResult> ExecuteInstalledRegistration()
        {
            var installed = new NativeCaseRegistry();
            AzureManagementFamilies.Register(installed, env, [Definition]);
            return (await NativeCaseRunner.RunAsync(installed, [Definition], caller.Token)).Single();
        }

        internal async Task<Exception?> Execute()
        {
            try { await registry.Find(Definition.Key)!.Execute(Probe, caller.Token); return null; }
            catch (Exception exception) { return exception; }
        }

        private async Task<HttpResponseMessage> Observe(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri!.AbsolutePath == "/notification/trigger") TriggerRequests++;
            using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/notification/prepare":
                    Original = body.RootElement.GetProperty("selection").Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                    if (fault == "lost") throw new HttpRequestException("controlled-response-loss");
                    if (fault == "canceled")
                    {
                        // The Prepare handler has received the original selector before canceling.
                        caller.Cancel();
                        throw new OperationCanceledException(caller.Token);
                    }
                    if (fault == "malformed") return Json(new { });
                    return Json(new NotificationAdministrationEffects.Lease(new(
                        Nonce: fault == "foreign-lease" ? Guid.NewGuid() : Original.Nonce, leaseId, ObserverIdentity: "source",
                        Origin: "https://management.azure.com", ApiRevision: fault == "invalid-facts" ? "foreign-revision" : "2025-02-15",
                        preparedAt, [Vault, Notification]), VaultName: "owned-vault", NotificationName: "owned-notification",
                        configuration, NotificationDestinationKind.WebHook, EventCorrelation: "selected", WrongEventCorrelation: "wrong", RuntimeSecretName: "unused"));
                case "/notification/arm":
                    return Json(new ObservationSubscription(leaseId, Original!.Nonce, subscriptionId, preparedAt.AddSeconds(1)));
                case "/notification/trigger":
                    TriggerVersion = body.RootElement.Deserialize<NotificationAdministrationEffects.Trigger>(ManagementAdmission.Json)!.SelectedVersion;
                    if (IsDelete)
                        return Json(new NotificationAdministrationEffects.TriggerReceipt(leaseId, Original!.Nonce,
                            subscriptionId, DeleteAttempts()));
                    return Json(new NotificationAdministrationEffects.TriggerReceipt(leaseId, Original!.Nonce,
                        subscriptionId,
                        [
                            new(NativeRequestId: "selected-request", Correlation: "selected", configuration.Events.Single()),
                            new(NativeRequestId: fault == "duplicate-trigger" ? "selected-request" : "wrong-request",
                                Correlation: "wrong", VaultNotificationEvent.SecretExpired)
                        ]));
                case "/notification/observe":
                    if (body.RootElement.GetProperty("phase").GetString() == "baseline-before-dispatch")
                    {
                        if (IsDeniedRead) ReadSteps.Add("baseline");
                        return Json(new NotificationAdministrationEffects.Measurement(leaseId,
                            Nonce: fault == "denied-read-foreign-baseline" ? Guid.Empty : Original!.Nonce,
                            subscriptionId, "source", ObservedAt: preparedAt.AddSeconds(3), FilterWindowClosedAt: preparedAt.AddSeconds(3),
                            [new("owned-notification", NotificationDestinationKind.WebHook, NativeProvisioningState.Succeeded,
                                ObservedCall.Accepted, IsDeniedRead ? configuration :
                                    configuration with { EndpointUrl = "https://owned.invalid/baseline" })],
                            [], [], RejectedCorrelations: [], NativeTriggerRequestIds: [], [], []));
                    }
                    if (IsDeniedRead) ReadSteps.Add("post");
                    if (IsDelete) return Json(DeleteObservation());
                    var observation = new NotificationAdministrationEffects.Measurement(leaseId, Original!.Nonce,
                        subscriptionId, "source", ObservedAt: preparedAt.AddSeconds(UsesBaselineWindow ? 7 : 3),
                        FilterWindowClosedAt: preparedAt.AddSeconds(fault switch
                        {
                            "closure-after-observation" => 4,
                            "mutation-closed-before-baseline" => 2,
                            "mutation-closed-at-baseline" => 3,
                            _ => UsesBaselineWindow ? 6 : 2
                        }),
                        [new("owned-notification", NotificationDestinationKind.WebHook,
                            fault == "denied-read-changed" ? NativeProvisioningState.Failed : NativeProvisioningState.Succeeded,
                            ObservedCall.Accepted, configuration)], [],
                        [new(EventId: "selected-event", Correlation: "selected", SubscriptionName: "owned-notification", VaultResourceId: Vault,
                            configuration.Events.Single(),
                            preparedAt.AddSeconds(fault switch
                            {
                                "delivery-before-arm" => 0,
                                "delivery-after-closure" => 3,
                                "mutation-closed-before-baseline" or "mutation-delivery-before-baseline" => 2,
                                "mutation-closed-at-baseline" or "mutation-delivery-at-baseline" => 3,
                                _ => UsesBaselineWindow ? 5 : 2
                            }), [])],
                        RejectedCorrelations: ["wrong"], NativeTriggerRequestIds: fault switch
                        {
                            "duplicate-trigger" => ["selected-request"],
                            "duplicate-observation" => ["selected-request", "wrong-request", "wrong-request"],
                            "unissued-observation" => ["selected-request", "wrong-request", "unissued-request"],
                            "substituted-observation" => ["selected-request", "unissued-request"],
                            "reordered-observation" => ["wrong-request", "selected-request"],
                            _ => ["selected-request", "wrong-request"]
                        }, [],
                        [new(EventId: "wrong-event", Correlation: "wrong", SubscriptionName: "owned-notification", VaultResourceId: Vault, VaultNotificationEvent.SecretExpired,
                            fault is "duplicate-trigger" or "wrong-trigger-for-exclusion" ? "selected-request" :
                            fault is "unissued-observation" or "substituted-observation" ? "unissued-request" : "wrong-request",
                            preparedAt.AddSeconds(fault switch
                            {
                                "exclusion-before-arm" => 0,
                                "exclusion-after-closure" => 3,
                                "mutation-closed-before-baseline" or "mutation-exclusion-before-baseline" => 2,
                                "mutation-closed-at-baseline" or "mutation-exclusion-at-baseline" => 3,
                                _ => UsesBaselineWindow ? 4 : 1
                            }),
                            NotificationAdministrationEffects.ExclusionKind.FilterNotMatched)]);
                    var delivery = observation.Deliveries[0];
                    var exclusion = observation.Exclusions[0];
                    observation = fault switch
                    {
                        "read-delivery-exclusion-collision" => observation with
                        {
                            Exclusions = [exclusion with { EventId = delivery.EventId }]
                        },
                        "read-retry" => observation with
                        {
                            Deliveries = [delivery, delivery],
                            Exclusions = [exclusion, exclusion]
                        },
                        "read-other-scope" => observation with
                        {
                            Deliveries = [delivery, delivery with
                            {
                                EventId = exclusion.EventId, SubscriptionName = "other-notification"
                            }],
                            Exclusions = [exclusion, exclusion with
                            {
                                EventId = delivery.EventId, VaultResourceId = Vault + "-other"
                            }, exclusion with
                            {
                                EventId = delivery.EventId, ObservedAt = preparedAt.AddSeconds(3)
                            }]
                        },
                        _ => observation
                    };
                    if (fault != "null-observation") return Json(observation);
                    // Put malformed JSON on the wire; the typed serializer
                    // would reject null before the observer could parse it.
                    var payload = JsonSerializer.SerializeToNode(observation, ManagementAdmission.Json)!.AsObject();
                    payload["nativeTriggerRequestIds"] = null;
                    return Json(payload);
                case "/notification/release":
                    Released = true;
                    ReleaseCanceled = token.IsCancellationRequested;
                    ReleaseSelector = body.RootElement.Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                    if (release == "lost") throw new HttpRequestException("controlled-release-loss");
                    if (release == "malformed") return Json(new { });
                    var measured = new RoleFixtureRelease.Measurement(ReleaseSelector, Closing: true, 0,
                        OwnedResourceIds: [Vault, Notification], BorrowedResourceIds: [], AbsentResourceIds: [Vault, Notification], RemainingResourceIds: []);
                    measured = release switch
                    {
                        "foreign-selector" => measured with { Selector = ReleaseSelector with { Nonce = Guid.NewGuid() } },
                        "pending" => measured with { Closing = false },
                        "undrained" => measured with { ActiveDispatches = 1 },
                        "remaining" => measured with { RemainingResourceIds = [Notification] },
                        "missing-owned-absence" => measured with { AbsentResourceIds = [Vault] },
                        "extra-absence" => measured with { AbsentResourceIds = [Vault, Notification, Vault + "-other"] },
                        "borrowed-overlap" => measured with { BorrowedResourceIds = [Notification] },
                        "duplicate-owned" => measured with { OwnedResourceIds = [Vault, Vault] },
                        "invalid-owned" => measured with { OwnedResourceIds = ["foreign"], AbsentResourceIds = ["foreign"] },
                        "null-owned" => measured with { OwnedResourceIds = null! },
                        "null-borrowed" => measured with { BorrowedResourceIds = null! },
                        "null-absent" => measured with { AbsentResourceIds = null! },
                        "null-remaining" => measured with { RemainingResourceIds = null! },
                        "known-owned-mismatch" => measured with { OwnedResourceIds = [Vault], AbsentResourceIds = [Vault] },
                        _ => measured
                    };
                    return Json(measured);
                default: throw new InvalidOperationException("unexpected-observer-action");
            }
        }

        private NotificationAdministrationEffects.TriggerAttempt[] DeleteAttempts() =>
        [
            new(NativeRequestId: "near-request", Correlation: "selected", VaultNotificationEvent.SecretNearExpiry),
            new(NativeRequestId: "created-request", Correlation: "selected", VaultNotificationEvent.SecretNewVersionCreated),
            new(NativeRequestId: "wrong-request", Correlation: "wrong", VaultNotificationEvent.SecretExpired),
            .. fault == "delete-request-collision"
                ? new NotificationAdministrationEffects.TriggerAttempt[] { new(NativeRequestId: "other-near-request", Correlation: "selected", VaultNotificationEvent.SecretNearExpiry) }
                : []
        ];

        private NotificationAdministrationEffects.Measurement DeleteObservation()
        {
            var attempts = DeleteAttempts();
            var exclusions = attempts.Select((attempt, index) => new NotificationAdministrationEffects.ExcludedDelivery(
                EventId: $"event-{index}", attempt.Correlation, SubscriptionName: "owned-notification", VaultResourceId: Vault, attempt.EventType, attempt.NativeRequestId,
                preparedAt.AddSeconds(5), index == 2 ? NotificationAdministrationEffects.ExclusionKind.FilterNotMatched :
                    NotificationAdministrationEffects.ExclusionKind.SubscriptionRemoved)).ToList();
            switch (fault)
            {
                case "delete-retry": exclusions.Add(exclusions[0]); break;
                case "delete-removal-collision": exclusions[1] = exclusions[1] with { EventId = exclusions[0].EventId }; break;
                case "delete-filter-collision": exclusions[2] = exclusions[2] with { EventId = exclusions[0].EventId }; break;
                case "delete-request-collision": exclusions[3] = exclusions[3] with { EventId = exclusions[0].EventId }; break;
                case "delete-other-scope":
                    var unrelated = exclusions[1] with { EventId = exclusions[0].EventId };
                    exclusions.Add(unrelated with { VaultResourceId = Vault + "-other" });
                    exclusions.Add(unrelated with { SubscriptionName = "other-notification" });
                    exclusions.Add(unrelated with { ObservedAt = preparedAt.AddSeconds(7) });
                    break;
            }
            return new(leaseId, Original!.Nonce, subscriptionId, "source", ObservedAt: preparedAt.AddSeconds(7), FilterWindowClosedAt: preparedAt.AddSeconds(6),
                [new("owned-notification", NotificationDestinationKind.Unknown, NativeProvisioningState.Unknown,
                    ObservedCall.Rejected(SecretErrorCategory.Absent), null)], [], [], RejectedCorrelations: ["wrong", "selected"],
                NativeTriggerRequestIds: attempts.Select(attempt => attempt.NativeRequestId).ToArray(), [], exclusions.ToArray());
        }

        public void Dispose()
        {
            selectedHttp.Dispose();
            caller.Dispose();
            env.Dispose();
        }
    }

    private static object Credential(string role) => new { token = role, expiresAt = "2099-01-01T00:00:00Z" };
    private static AudienceToken Token(string role) =>
        new(role, new(year: 2099, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero), "https://management.azure.com/.default");
    private static HttpResponseMessage Json<T>(T value) => new(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(value,
            new JsonSerializerOptions(ManagementAdmission.Json) { IgnoreReadOnlyProperties = false }))
    };
    internal sealed class Backend(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        internal bool Disposed { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => send(request, token);
        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
