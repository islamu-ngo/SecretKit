using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureSubscriptionInventoryWitnessTests
{
    private static readonly Guid Tenant = Guid.Parse("923918c3-d1f0-47ee-82ed-dcb5c05bb183");
    private static readonly Guid Admin = Guid.Parse("ef4b2d6a-2871-46ea-bd26-0348997871c2");
    private static readonly Guid Denied = Guid.Parse("5b4aeebc-ac23-4f94-bc54-c184a7344c6c");
    private static readonly Guid Reader = Guid.Parse("1f9fbadf-79b0-4d9c-9b28-4bf75949a11b");
    private static readonly Guid First = Guid.Parse("403d80ec-53b5-4053-9062-ea39172feebc");
    private static readonly Guid Second = Guid.Parse("08754cd9-5be0-4957-af73-69bf3319a1fa");
    private static readonly Guid Other = Guid.Parse("536466bb-b708-4e64-917e-037ca5399d48");

    [Test]
    [Arguments("selected-contract", "matching", "observed")]
    [Arguments("independent-effect", "matching", "observed")]
    [Arguments("independent-effect", "two-pages", "observed")]
    [Arguments("denied-authority", "matching", "observed")]
    [Arguments("cancellation-boundary", "matching", "observed")]
    [Arguments("selected-contract", "stale-arm", "observer-unavailable")]
    [Arguments("independent-effect", "wrong-principal", "observer-unavailable")]
    [Arguments("independent-effect", "wrong-tenant", "observer-unavailable")]
    [Arguments("independent-effect", "incomplete-observer", "observer-unavailable")]
    [Arguments("independent-effect", "late-observer", "observer-unavailable")]
    [Arguments("independent-effect", "pre-completion-observer", "observer-unavailable")]
    [Arguments("independent-effect", "foreign-row", "effect-mismatch")]
    [Arguments("independent-effect", "duplicate-row", "effect-mismatch")]
    [Arguments("independent-effect", "omitted-row", "effect-mismatch")]
    [Arguments("independent-effect", "substituted-metadata", "effect-mismatch")]
    [Arguments("independent-effect", "truncated-inventory", "contract-mismatch")]
    [Arguments("independent-effect", "item-limit", "contract-mismatch")]
    [Arguments("independent-effect", "duplicate-receipt", "contract-mismatch")]
    [Arguments("denied-authority", "missing-receipt", "contract-mismatch")]
    [Arguments("denied-authority", "invalid-denial-body", "contract-mismatch")]
    [Arguments("denied-authority", "empty-success-is-not-denial", "contract-mismatch")]
    [Arguments("denied-authority", "substituted-receipt", "observer-unavailable")]
    [Arguments("cancellation-boundary", "substituted-receipt", "observer-unavailable")]
    public async Task OnlyBoundedOriginalSdkEvidenceAndIndependentVisibilityCanPass(
        string @case, string fault, string reason)
    {
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = SubscriptionInventoryEffects.Operation,
            Variant = "collection.bounded",
            Scope = "offline",
            Case = @case
        }, SubscriptionInventoryEffects.Member.Member);
        var selectedRows = new[] { Row(First, "first"), Row(Second, "second") };
        var observerRows = new[] { Row(Second, "second"), Row(First, "first") };
        var receipts = new List<SubscriptionInventoryEffects.Receipt>();
        SubscriptionInventoryEffects.Armed? arm = null;
        var now = new DateTimeOffset(year: 2098, month: 7, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        var clock = new Clock(now);
        var enrollment = new SubscriptionInventoryEffects.Enrollment(Tenant, Administrative: Admin, Denied, Observer: Reader);
        AudienceToken Identity(string label) =>
            new($"offline-{label}", now.AddYears(1), SelectedAudienceCredential.ArmEnrollmentAudience);
        var identities = new ManagementIdentities(Setup: Identity("setup"), Administrative: Identity("admin"), Denied: Identity("denied"), Observer: Identity("observer"));
        using var armHttp = new HttpClient(new Wire((request, _) =>
        {
            if (arm is null || request.RequestUri is not { Host: "management.azure.com", AbsolutePath: "/subscriptions" })
                throw new InvalidOperationException("unexpected-sdk-boundary");
            if (!request.RequestUri.Query.Split('?', '&').Contains("api-version=2022-12-01", StringComparer.Ordinal))
                throw new InvalidOperationException("unexpected-sdk-revision");
            bool denied = @case == "denied-authority";
            if (request.Headers.Authorization?.Parameter != (denied ? "offline-denied" : "offline-admin"))
                throw new InvalidOperationException("unexpected-sdk-identity");
            bool nextPage = request.RequestUri.Query.Contains("skiptoken", StringComparison.Ordinal);
            var rows = fault switch
            {
                "duplicate-row" => [selectedRows[0], selectedRows[0]],
                "foreign-row" => [selectedRows[0], Row(Other, "foreign")],
                "omitted-row" => [selectedRows[0]],
                "substituted-metadata" => [selectedRows[0], Row(Second, "changed")],
                "two-pages" or "duplicate-receipt" => [selectedRows[nextPage ? 1 : 0]],
                "item-limit" => [.. selectedRows, Row(Other, "overflow")],
                _ => selectedRows
            };
            int nativeStatus = denied && fault != "empty-success-is-not-denial" ? 403 : 200;
            var response = nativeStatus == 403
                ? fault == "invalid-denial-body"
                    ? ArmJson(nativeStatus, new { notAnArmError = true })
                    : ArmJson(nativeStatus, new { error = new { code = "AuthorizationFailed", message = "offline" } })
                : ArmJson(nativeStatus, new
                {
                    value = denied ? [] : rows.Select(r => new
                    {
                        id = r.ResourceId,
                        subscriptionId = r.SubscriptionId,
                        displayName = r.DisplayName,
                        state = r.State,
                        tenantId = r.TenantId
                    }).ToArray(),
                    nextLink = !nextPage && (fault is "truncated-inventory" or "two-pages" or "duplicate-receipt")
                        ? request.RequestUri.GetLeftPart(UriPartial.Path) + request.RequestUri.Query + "&$skiptoken=next"
                        : null
                });
            if (fault != "missing-receipt")
            {
                string id = fault == "duplicate-receipt" && nextPage ? receipts[0].RequestId : Guid.NewGuid().ToString("D");
                response.Headers.Add(name: "x-ms-request-id", value: id);
                receipts.Add(new(id, nativeStatus));
            }
            clock.UtcNow = now.AddSeconds(1);
            return Task.FromResult(response);
        }));
        using var witness = new OwnedManagementObserver(new(new("https://independent.invalid/"), "offline-witness",
            TimeSpan.FromSeconds(10)), new Wire(async (request, token) =>
        {
            if (request.RequestUri?.AbsolutePath.EndsWith("/arm", StringComparison.Ordinal) == true)
            {
                var plan = await request.Content!.ReadFromJsonAsync<SubscriptionInventoryEffects.Plan>(
                    ManagementAdmission.Json, token) ?? throw new InvalidOperationException("missing-plan");
                arm = new(plan, Guid.NewGuid(), fault == "stale-arm" ? now.AddMinutes(-3) : now, Complete: true, observerRows);
                return Json(200, arm);
            }
            if (arm is null || receipts.Count == 0)
                throw new InvalidOperationException("effect-read-before-original");
            var measured = arm.Plan with
            {
                Enrollment = fault == "wrong-principal" ? enrollment with { Administrative = Other } :
                    fault == "wrong-tenant" ? enrollment with { Tenant = Other } : enrollment
            };
            var measuredAt = fault switch
            {
                "late-observer" => now.AddMinutes(1),
                "pre-completion-observer" => now,
                _ => clock.GetUtcNow()
            };
            return Json(200, new SubscriptionInventoryEffects.Observation(measured, arm.Id, measuredAt,
                fault != "incomplete-observer", observerRows,
                fault == "substituted-receipt" ? [receipts[0] with { RequestId = Guid.NewGuid().ToString("D") }] : [.. receipts]));
        }));
        var registry = new NativeCaseRegistry();
        SubscriptionInventoryEffects.Register(registry, null!, [definition], new(enrollment, identities,
            new(maximumPages: fault is "two-pages" or "duplicate-receipt" ? 2 : 1, maximumItems: fault == "item-limit" ? 2 : 5,
                TimeSpan.FromSeconds(20)), witness, new HttpClientTransport(armHttp), clock));

        var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
    }

    [Test]
    public async Task DeclaredFamilyInputCannotBypassNativeAuthorityEnrollment()
    {
        using var settings = JsonDocument.Parse("""
            {"vaultUri":"https://owned-vault.vault.azure.net",
             "setup":{"token":"setup-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "runtime":{"token":"runtime-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "denied":{"token":"denied-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "administrative":{"token":"administrative-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "observer":{"token":"observer-offline","expiresAt":"2099-01-01T00:00:00Z"},
             "families":{"subscriptionInventory":{}}}
            """);
        using var env = OwnedAzureEnvironment.Create(settings.RootElement);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = SubscriptionInventoryEffects.Operation,
            Variant = "collection.bounded",
            Scope = "offline",
            Case = "selected-contract"
        }, SubscriptionInventoryEffects.Member.Member);
        var registry = new NativeCaseRegistry();
        AzureManagementFamilies.Register(registry, env, [definition]);

        var result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();

        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(result.Passed || result.EffectObserved).IsFalse();
    }

    private static SubscriptionInventoryEffects.Row Row(Guid id, string name) =>
        new($"/subscriptions/{id:D}", id, DisplayName: name, State: "Enabled", Tenant);

    private static HttpResponseMessage Json<T>(int status, T body) => new((HttpStatusCode)status)
    {
        Content = new StringContent(JsonSerializer.Serialize(body, ManagementAdmission.Json), Encoding.UTF8,
            "application/json")
    };

    private static HttpResponseMessage ArmJson<T>(int status, T body) => new((HttpStatusCode)status)
    {
        Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
    };

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset UtcNow { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }

    private sealed class Wire(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            send(request, token);
    }
}
