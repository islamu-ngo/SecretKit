using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed partial class InfisicalPermissionFamilyTests
{
    private const string PrivilegeDeployment = "privilege-declaration-fixture";
    private static readonly InfisicalLifecycleObservers.Settings PrivilegeChannel =
        new(new("https://privilege-expiry.invalid/"), Token: "fixture-channel", Identity: "fixture-privilege-source", 60);
    private static readonly JsonSerializerOptions PrivilegeJson = new(InfisicalLifecycleFamilies.Options)
    { IgnoreReadOnlyProperties = false };

    public static IEnumerable<(bool Legacy, string Declaration)> PrivilegeDeclarations() =>
        from legacy in new[] { false, true }
        from declaration in new[] { "matching", "missing-deployment", "missing", "other-deployment", "other-scope", "stale" }
        select (legacy, declaration);

    [Test]
    [MethodDataSource(nameof(PrivilegeDeclarations))]
    public async Task NativeTemporaryPrivilegeRequiresDeclaredManagementScopeBeforeSetup(bool legacy, string declaration)
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx"))) root = root.Parent;
        using var spec = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root!.FullName,
            "eng", "openapi", "infisical-wire-management.openapi.json")));
        string release = spec.RootElement.GetProperty("x-secretkit-source").GetProperty("release").GetString()!;
        var row = Definition(operation: "IdentityPrivilegeChangeOperations." +
            (legacy ? "CreateTemporaryLegacyPrivilege" : "UpdateProjectPrivilege"), variant: "lifetime.relative-minute");
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : PrivilegeDeployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        await using var backend = new Backend();
        using var observer = new LostPrivilegeArm(backend);
        using var environment = Environment(backend.Origin, temporalDuration: "1m",
            declarations: declaration == "missing" ? [] : [scope],
            configureFamily: family =>
            {
                family["observer"] = JsonSerializer.SerializeToNode(PrivilegeChannel, PrivilegeJson);
                var profile = family["scopes"]![row.Key.Scope]!["temporal"]!;
                profile["sourceProfile"] = "NativeProvider";
                if (declaration != "missing-deployment") profile["deploymentId"] = PrivilegeDeployment;
            });
        var registry = new NativeCaseRegistry();
        InfisicalPermissionFamilies.Register(registry, environment, [row], privilegeExpiryTransport: observer);

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        if (matching)
        {
            await Assert.That(observer.Routes.SequenceEqual(["/privilege-expiry/arm", "/privilege-expiry/close"])).IsTrue();
            await Assert.That(observer.Release).IsEqualTo(release);
            await Assert.That(observer.Deployment).IsEqualTo(PrivilegeDeployment);
            await Assert.That(observer.Armed?.Attempt.Version).IsEqualTo(legacy ? PrivilegeExpiryVersion.LegacyV1 : PrivilegeExpiryVersion.ProjectV2);
            await Assert.That(observer.Armed?.Attempt.Operation).IsEqualTo(row.Key.Operation);
            await Assert.That(observer.Armed?.RelativeDuration).IsEqualTo("1m");
            await Assert.That((observer.Armed?.Attempt.ExistingPrivilegeId is not null) == !legacy).IsTrue();
            await Assert.That(observer.SetupAtArm).IsEqualTo((2, legacy ? 0 : 1));
            await Assert.That(observer.Armed is not null && observer.Armed.Attempt == observer.Closed).IsTrue();
        }
        else
        {
            await Assert.That(backend.IngressWrites).IsEqualTo(0);
            await Assert.That(observer.Routes.Count).IsEqualTo(0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.OwnedCount).IsEqualTo(0);
    }

    private sealed class LostPrivilegeArm(Backend backend) : HttpMessageHandler
    {
        private JsonNode? original;
        internal List<string> Routes { get; } = [];
        internal PrivilegeExpiryIntent? Armed { get; private set; }
        internal PrivilegeExpiryAttempt? Closed { get; private set; }
        internal string? Release => original?["providerVersion"]?.GetValue<string>();
        internal string? Deployment => original?["deploymentId"]?.GetValue<string>();
        internal (int Projects, int Privileges) SetupAtArm { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Routes.Add(path);
            var body = (await JsonNode.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token))!;
            if (path == "/privilege-expiry/arm")
            {
                Armed = body["intent"].Deserialize<PrivilegeExpiryIntent>(PrivilegeJson);
                original = body["intent"]!["attempt"];
                SetupAtArm = backend.PrivilegeSetupInventory;
                throw new HttpRequestException("fixture-lost-arm-reply");
            }
            if (path != "/privilege-expiry/close" || Armed is null || !JsonNode.DeepEquals(node1: original, node2: body["attempt"]))
                return new(HttpStatusCode.BadRequest);

            var attempt = body["attempt"].Deserialize<PrivilegeExpiryAttempt>(PrivilegeJson)!;
            Closed = attempt;
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body["nonce"]!.GetValue<string>(),
                    observerIdentity = PrivilegeChannel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new PrivilegeExpiryCleanup(attempt, Closed: true, LateCreationFenced: true, MutationSettled: true, InventoryComplete: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: PrivilegeJson)
            };
        }
    }
}
