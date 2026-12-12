using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureRoleFixtureReleaseTests
{
    private const string Owned = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/owned";
    private static FixtureSelector Selector() => new(Guid.NewGuid(), Scope: "scope", Operation: "operation", Variant: "variant", Case: "case");
    private static RoleFixtureRelease.Measurement Complete(FixtureSelector selector) =>
        new(selector, Closing: true, 0, OwnedResourceIds: [Owned], BorrowedResourceIds: [], AbsentResourceIds: [Owned], RemainingResourceIds: []);

    [Test]
    [Arguments(24, 0, true)]
    [Arguments(25, 0, false)]
    [Arguments(12, 12, true)]
    [Arguments(13, 12, false)]
    [Arguments(0, 24, true)]
    [Arguments(0, 25, false)]
    public async Task ReleaseBoundsCombinedOwnedAndBorrowedResources(int ownedCount, int borrowedCount, bool accepted)
    {
        var selector = Selector();
        string[] owned = Enumerable.Range(start: 0, count: ownedCount).Select(i => Owned + "/owned-" + i).ToArray();
        string[] borrowed = Enumerable.Range(start: 0, count: borrowedCount).Select(i => Owned + "/borrowed-" + i).ToArray();
        var measured = new RoleFixtureRelease.Measurement(selector, Closing: true, 0, OwnedResourceIds: owned, BorrowedResourceIds: borrowed, AbsentResourceIds: owned.ToArray(), RemainingResourceIds: []);
        var known = new LeaseFacts(selector.Nonce, LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
            ApiRevision: "2022-04-01", DateTimeOffset.UnixEpoch, owned);
        if (accepted)
        {
            RoleFixtureRelease.Validate(measured, selector, null);
            RoleFixtureRelease.Validate(measured, selector, known);
        }
        else
            await Assert.That(() => RoleFixtureRelease.Validate(measured, selector, known))
                .Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("known-owner")]
    [Arguments("known-nonce")]
    [Arguments("missing-absence")]
    [Arguments("remaining")]
    [Arguments("active")]
    public async Task ExpandedReleaseCapacityStillRequiresExactKnownOwnershipAndCompleteDrain(string fault)
    {
        var selector = Selector();
        string[] owned = Enumerable.Range(start: 0, count: 24).Select(i => Owned + "/owned-" + i).ToArray();
        var measured = new RoleFixtureRelease.Measurement(selector, Closing: true, 0, OwnedResourceIds: owned, BorrowedResourceIds: [], AbsentResourceIds: owned.ToArray(), RemainingResourceIds: []);
        var known = new LeaseFacts(Nonce: fault == "known-nonce" ? Guid.NewGuid() : selector.Nonce,
            LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com", ApiRevision: "2022-04-01", DateTimeOffset.UnixEpoch,
            fault == "known-owner" ? [.. owned[..23], Owned + "/foreign"] : owned);
        measured = fault switch
        {
            "missing-absence" => measured with { AbsentResourceIds = owned[..23] },
            "remaining" => measured with { RemainingResourceIds = [owned[0]] },
            "active" => measured with { ActiveDispatches = 1 },
            _ => measured
        };
        await Assert.That(() => RoleFixtureRelease.Validate(measured, selector, known))
            .Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("missing-absence")]
    [Arguments("remaining")]
    [Arguments("active")]
    [Arguments("open")]
    [Arguments("foreign-selector")]
    [Arguments("borrowed")]
    [Arguments("duplicate")]
    [Arguments("foreign-absence")]
    public async Task ReleaseRequiresClosedDrainedCompleteOwnedAbsence(string fault)
    {
        FixtureSelector selector = Selector();
        var measured = Complete(selector);
        measured = fault switch
        {
            "missing-absence" => measured with { AbsentResourceIds = [] },
            "remaining" => measured with { RemainingResourceIds = [Owned] },
            "active" => measured with { ActiveDispatches = 1 },
            "open" => measured with { Closing = false },
            "foreign-selector" => measured with { Selector = Selector() },
            "borrowed" => measured with { BorrowedResourceIds = [Owned] },
            "duplicate" => measured with { OwnedResourceIds = [Owned, Owned] },
            _ => measured with { AbsentResourceIds = [Owned + "/other"] }
        };
        await Assert.That(() => RoleFixtureRelease.Validate(measured, selector, null))
            .Throws<NativeCaseFailureException>();
        RoleFixtureRelease.Validate(Complete(selector), selector, null);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task MissingClosingOrDrainCountCannotDefaultToSuccessfulRelease(bool closing)
    {
        var data = new Dictionary<string, object>
        {
            ["selector"] = Selector(),
            ["ownedResourceIds"] = new[] { Owned },
            ["borrowedResourceIds"] = Array.Empty<string>(),
            ["absentResourceIds"] = new[] { Owned },
            ["remainingResourceIds"] = Array.Empty<string>()
        };
        data.Add(closing ? "activeDispatches" : "closing", closing ? (object)0 : true);
        await Assert.That(() => JsonSerializer.Deserialize<RoleFixtureRelease.Measurement>(
            JsonSerializer.Serialize(data, ManagementAdmission.Json), ManagementAdmission.Json)).Throws<JsonException>();
    }

    [Test]
    [Arguments("lost")]
    [Arguments("malformed")]
    [Arguments("foreign-lease")]
    public async Task OriginalRoleCaseReleasesByOriginalNonceAfterPrepareFailure(string fault)
    {
        string directory = Path.Combine(Path.GetTempPath(), "secretkit-role-release-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var journal = new RoleFixtureJournal(directory);
            FixtureSelector? requested = null;
            bool released = false;
            using JsonDocument settings = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                vaultUri = "https://owned-vault.vault.azure.net",
                setup = Credential("setup"),
                runtime = Credential("runtime"),
                denied = Credential("denied"),
                administrative = Credential("administrative"),
                observer = Credential("observer"),
                families = new Dictionary<string, object>
                {
                    ["RoleAdministration"] = new RoleAdministrationEffects.Input(
                        new(new("https://fixture.invalid/"), "offline", TimeSpan.FromSeconds(5)),
                        new(Setup: ArmToken("setup"), Administrative: ArmToken("administrative"), Denied: ArmToken("denied"), Observer: ArmToken("observer")),
                        Guid.NewGuid(), ResourceGroup: "owned", Location: "eastus", TenantId: Guid.NewGuid(), RoleDefinitionId: Guid.NewGuid(), IntendedPrincipalId: Guid.NewGuid(),
                        MaximumPages: 10, MaximumItems: 100, TimeSpan.FromSeconds(5))
                }
            }, new JsonSerializerOptions(ManagementAdmission.Json) { IgnoreReadOnlyProperties = false }));
            using OwnedAzureEnvironment env = OwnedAzureEnvironment.Create(settings.RootElement);
            var member = RoleAdministrationEffects.Members.Single(m => m.Operation.EndsWith(".GetRoleDefinitionAsync", StringComparison.Ordinal));
            var definition = new NativeCaseDefinition(
                new()
                {
                    Provider = "AzureKeyVault",
                    Operation = member.Operation,
                    Variant = "selector.exact",
                    Scope = "offline",
                    Case = "selected-contract"
                }, member.Member);
            var registry = new NativeCaseRegistry();
            RoleAdministrationEffects.Register(registry, env, [definition], endpoint =>
                new(endpoint, new Backend(async (request, token) =>
                {
                    using JsonDocument body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
                    if (request.RequestUri!.AbsolutePath == "/role/prepare")
                    {
                        requested = body.RootElement.GetProperty("selection").Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                        journal.Prepare("authenticated-owner", requested, [new(Owned, Borrowed: false)]);
                        if (fault == "lost") throw new HttpRequestException("offline-response-withheld");
                        if (fault == "malformed") return Json("{}");
                        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
                            ApiRevision: "2022-04-01", DateTimeOffset.UtcNow, [Owned]);
                        return Json(JsonSerializer.Serialize(new RoleAdministrationEffects.Lease(facts, "owned",
                            Guid.NewGuid(), RuntimeSecretName: "canary", RuntimeSecretVersion: new string('1', 32), RuntimeSecretSha256: new string('0', 64),
                            ObservedCall.Accepted), ManagementAdmission.Json));
                    }
                    FixtureSelector release = body.RootElement.Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                    await Assert.That(request.RequestUri!.AbsolutePath).IsEqualTo("/role/release");
                    await Assert.That(release).IsEqualTo(requested);
                    journal.Close("authenticated-owner", release);
                    // No dispatch happened; independent fixture storage reports absence.
                    journal.RecordAbsence("authenticated-owner", release, Owned);
                    released = journal.Read("authenticated-owner", release).Released;
                    return Json(JsonSerializer.Serialize(Complete(release), ManagementAdmission.Json));
                })));
            IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None);
            await Assert.That(results.Single().Passed).IsFalse();
            await Assert.That(released).IsTrue();
            await Assert.That(journal.Read("authenticated-owner", requested!).Closing).IsTrue();
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Test]
    [Arguments("lost", "unexpected-failure")]
    [Arguments("malformed", "observer-unavailable")]
    [Arguments("foreign-lease", "missing-prerequisite")]
    public async Task FailedReleaseDoesNotMaskPrimaryRolePrepareFailure(string fault, string expectedReason)
    {
        string directory = Path.Combine(Path.GetTempPath(), "secretkit-role-release-mask-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var journal = new RoleFixtureJournal(directory);
            FixtureSelector? requested = null;
            using JsonDocument settings = JsonDocument.Parse(JsonSerializer.Serialize(new
            {
                vaultUri = "https://owned-vault.vault.azure.net",
                setup = Credential("setup"),
                runtime = Credential("runtime"),
                denied = Credential("denied"),
                administrative = Credential("administrative"),
                observer = Credential("observer"),
                families = new Dictionary<string, object>
                {
                    ["RoleAdministration"] = new RoleAdministrationEffects.Input(
                        new(new("https://fixture.invalid/"), "offline", TimeSpan.FromSeconds(5)),
                        new(Setup: ArmToken("setup"), Administrative: ArmToken("administrative"), Denied: ArmToken("denied"), Observer: ArmToken("observer")),
                        Guid.NewGuid(), ResourceGroup: "owned", Location: "eastus", TenantId: Guid.NewGuid(), RoleDefinitionId: Guid.NewGuid(), IntendedPrincipalId: Guid.NewGuid(),
                        MaximumPages: 10, MaximumItems: 100, TimeSpan.FromSeconds(5))
                }
            }, new JsonSerializerOptions(ManagementAdmission.Json) { IgnoreReadOnlyProperties = false }));
            using OwnedAzureEnvironment env = OwnedAzureEnvironment.Create(settings.RootElement);
            var member = RoleAdministrationEffects.Members.Single(m => m.Operation.EndsWith(".GetRoleDefinitionAsync", StringComparison.Ordinal));
            var definition = new NativeCaseDefinition(
                new()
                {
                    Provider = "AzureKeyVault",
                    Operation = member.Operation,
                    Variant = "selector.exact",
                    Scope = "offline",
                    Case = "selected-contract"
                }, member.Member);
            var registry = new NativeCaseRegistry();
            RoleAdministrationEffects.Register(registry, env, [definition], endpoint =>
                new(endpoint, new Backend(async (request, token) =>
                {
                    using JsonDocument body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
                    if (request.RequestUri!.AbsolutePath == "/role/prepare")
                    {
                        requested = body.RootElement.GetProperty("selection").Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                        journal.Prepare("authenticated-owner", requested, [new(Owned, Borrowed: false)]);
                        if (fault == "lost") throw new HttpRequestException("offline-response-withheld");
                        if (fault == "malformed") return Json("{}");
                        var facts = new LeaseFacts(Nonce: Guid.NewGuid(), LeaseId: Guid.NewGuid(), ObserverIdentity: "observer", Origin: "https://management.azure.com",
                            ApiRevision: "2022-04-01", DateTimeOffset.UtcNow, [Owned]);
                        return Json(JsonSerializer.Serialize(new RoleAdministrationEffects.Lease(facts, "owned",
                            Guid.NewGuid(), RuntimeSecretName: "canary", RuntimeSecretVersion: new string('1', 32), RuntimeSecretSha256: new string('0', 64),
                            ObservedCall.Accepted), ManagementAdmission.Json));
                    }
                    FixtureSelector release = body.RootElement.Deserialize<FixtureSelector>(ManagementAdmission.Json)!;
                    journal.Close("authenticated-owner", release);
                    return Json(JsonSerializer.Serialize(
                        Complete(release) with { AbsentResourceIds = [], RemainingResourceIds = [Owned] },
                        ManagementAdmission.Json));
                })));
            NativeCaseResult result = (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
            await Assert.That(result.Passed).IsFalse();
            await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(env.PrerequisiteResults([new(Provider: "AzureKeyVault", Scope: "offline", Prerequisite: "approved-sandbox-cleanup")])
                .Single().Confirmed).IsFalse();
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    private static object Credential(string role) => new { token = role + "-offline", expiresAt = "2099-01-01T00:00:00Z" };
    private static AudienceToken ArmToken(string role) => new(role + "-arm-offline",
        new DateTimeOffset(year: 2099, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero), "https://management.azure.com/.default");
    private static HttpResponseMessage Json(string value) =>
        new(HttpStatusCode.OK) { Content = new StringContent(value, Encoding.UTF8, "application/json") };
    private sealed class Backend(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => send(request, token);
    }
}
