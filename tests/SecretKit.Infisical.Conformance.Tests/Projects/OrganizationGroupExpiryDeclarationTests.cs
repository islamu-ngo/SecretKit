using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed partial class InfisicalProjectFamilyTests
{
    private const string ExpiryDeployment = "organization-expiry-fixture";
    private static readonly InfisicalLifecycleObservers.Settings ExpiryChannel =
        new(new("https://organization-expiry.invalid/"), Token: "fixture-channel", Identity: "fixture-expiry-observer", 60);
    private static readonly JsonSerializerOptions ExpiryJson = new(InfisicalLifecycleFamilies.Options)
    { IgnoreReadOnlyProperties = false };

    public static IEnumerable<(string Method, string Declaration)> OrganizationExpiryDeclarations() =>
        from method in new[] { "AddOrganizationGroup", "UpdateOrganizationGroupRoles" }
        from declaration in new[] { "matching", "missing-deployment", "missing", "other-deployment", "other-scope", "stale" }
        select (method, declaration);

    [Test]
    [MethodDataSource(nameof(OrganizationExpiryDeclarations))]
    public async Task NativeOrganizationGroupExpiryRequiresDeclaredManagementScopeBeforeSetup(string method, string declaration)
    {
        string release = await ExpiryManagementRelease();
        bool update = method == "UpdateOrganizationGroupRoles";
        var row = Definition(operation: "MembershipOperations." + method, variant: "roles.relative-time");
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : ExpiryDeployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        await using var backend = new Backend("ownership-temporal-good", new AuthorizationClock());
        using var observer = new LostOrganizationArm(backend);
        using var environment = Environment(backend.Origin, temporal: true, organizationTemporalPolicy: "RetainedInactive",
            organizationTemporalFault: "native-without-source", organizationExpiryChannel: ExpiryChannel,
            organizationExpiryDeployment: declaration == "missing-deployment" ? null : ExpiryDeployment,
            declarations: declaration == "missing" ? [] : [scope]);
        var registry = new NativeCaseRegistry();
        InfisicalProjectFamilies.Register(registry, environment, [row], organizationExpiryTransport: observer);

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        if (matching)
        {
            await Assert.That(observer.Routes.SequenceEqual(["/organization-group-expiry/arm", "/organization-group-expiry/close"])).IsTrue();
            await Assert.That(observer.Armed?.Attempt.ProviderVersion).IsEqualTo(release);
            await Assert.That(observer.Armed?.Attempt.DeploymentId == ExpiryDeployment).IsTrue();
            await Assert.That(observer.Armed?.RelativeDuration).IsEqualTo("1m");
            await Assert.That(observer.Armed?.Attempt.Operation).IsEqualTo(row.Key.Operation);
            await Assert.That(observer.SetupAtArm).IsEqualTo((1, 1, 1, 1, 1, update ? 1 : 0));
            await Assert.That(observer.Armed is not null && observer.Armed.Attempt == observer.Closed).IsTrue();
            await Assert.That(backend.OwnedProjectDeletes).IsEqualTo(1);
            await Assert.That(backend.TargetUnlinks).IsEqualTo(update ? 1 : 0);
            await Assert.That(backend.OwnerUnlinkDispatches).IsEqualTo(0);
        }
        else
        {
            await Assert.That(backend.IngressWrites).IsEqualTo(0);
            await Assert.That(observer.Routes.Count).IsEqualTo(0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        await Assert.That(ExpiryInventory(backend)).IsEqualTo((0, 0, 0, 0, 0, 0));
    }

    private static (int Group, int Role, int Owner, int Link, int Project, int Target) ExpiryInventory(Backend backend) =>
        (backend.GroupCount, backend.OrganizationRoleCount, backend.OwnerAssignmentCount, backend.OwnerRuntimeLinkCount,
            backend.ProjectCount, backend.TargetLinkCount);

    private static async Task<string> ExpiryManagementRelease()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx"))) root = root.Parent;
        using var spec = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root!.FullName,
            "eng", "openapi", "infisical-wire-management.openapi.json")));
        return spec.RootElement.GetProperty("x-secretkit-source").GetProperty("release").GetString()!;
    }

    private sealed class LostOrganizationArm(Backend backend) : HttpMessageHandler
    {
        internal List<string> Routes { get; } = [];
        internal OrganizationGroupExpiryIntent? Armed { get; private set; }
        internal OrganizationGroupExpiryAttempt? Closed { get; private set; }
        internal (int, int, int, int, int, int) SetupAtArm { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Routes.Add(path);
            using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
            if (path == "/organization-group-expiry/arm")
            {
                Armed = body.RootElement.GetProperty("intent").Deserialize<OrganizationGroupExpiryIntent>(ExpiryJson);
                SetupAtArm = ExpiryInventory(backend);
                throw new HttpRequestException("fixture-lost-arm-reply");
            }
            if (path != "/organization-group-expiry/close" || Armed is not { } armed ||
                body.RootElement.GetProperty("attempt").Deserialize<OrganizationGroupExpiryAttempt>(ExpiryJson) is not { } attempt ||
                attempt != armed.Attempt)
                return new(HttpStatusCode.BadRequest);

            Closed = attempt;
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body.RootElement.GetProperty("nonce").GetString(),
                    observerIdentity = ExpiryChannel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new OrganizationGroupExpiryCleanup(armed.Attempt, Closed: true, LateCreationFenced: true, MutationSettled: true, InventoryComplete: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: ExpiryJson)
            };
        }
    }
}
