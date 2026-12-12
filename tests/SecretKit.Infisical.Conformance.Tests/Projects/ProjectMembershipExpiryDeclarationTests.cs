using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed partial class InfisicalProjectFamilyTests
{
    private const string ProjectExpiryDeployment = "project-expiry-fixture";

    public static IEnumerable<(bool User, string Declaration)> ProjectExpiryDeclarations() =>
        from user in new[] { false, true }
        from declaration in new[] { "matching", "missing-deployment", "missing", "other-deployment", "other-scope", "stale" }
        select (user, declaration);

    [Test]
    [MethodDataSource(nameof(ProjectExpiryDeclarations))]
    public async Task NativeProjectMembershipExpiryRequiresDeclaredManagementScopeBeforeSetup(bool user, string declaration)
    {
        string release = await ExpiryManagementRelease();
        var row = Definition(operation: user ? "ProjectMembershipOperations.UpdateProjectMembershipRoles" :
            "MembershipOperations.AddProjectGroup.Selection", variant: "roles.relative-time");
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : ProjectExpiryDeployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        var clock = new AuthorizationClock();
        await using var backend = new Backend("temporal-good", clock);
        using var observer = new LostProjectArm(backend);
        using var environment = Environment(backend.Origin, temporal: true,
            declarations: declaration == "missing" ? [] : [scope],
            configureFamilies: families =>
            {
                string family = user ? "C08-IM-ProjectMemberships" : "C08-IM-Memberships";
                families[family]!["observer"] = JsonSerializer.SerializeToNode(ExpiryChannel, ExpiryJson);
                var profile = families[family]!["scopes"]![row.Key.Scope]!["temporal"]!;
                profile["sourceProfile"] = "NativeProvider";
                if (declaration != "missing-deployment") profile["deploymentId"] = ProjectExpiryDeployment;
            });
        var registry = new NativeCaseRegistry();
        InfisicalProjectFamilies.Register(registry, environment, [row], membershipExpiryTransport: observer);

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        if (matching)
        {
            await Assert.That(observer.Routes.SequenceEqual(["/membership-expiry/arm", "/membership-expiry/close"])).IsTrue();
            await Assert.That(observer.Version).IsEqualTo(release);
            await Assert.That(observer.Deployment).IsEqualTo(ProjectExpiryDeployment);
            await Assert.That(observer.Armed?.RelativeDuration).IsEqualTo("1m");
            await Assert.That(observer.Armed?.Attempt.PrincipalKind).IsEqualTo(user ? MembershipExpiryPrincipal.User : MembershipExpiryPrincipal.Group);
            await Assert.That((observer.Armed?.Attempt.ExistingMembershipId is not null) == user).IsTrue();
            await Assert.That(observer.ProjectsAtArm).IsEqualTo(3);
            await Assert.That(observer.Armed is not null && observer.Armed.Attempt == observer.Closed).IsTrue();
            await Assert.That(backend.OwnedProjectDeletes).IsEqualTo(2);
        }
        else
        {
            await Assert.That(backend.IngressWrites).IsEqualTo(0);
            await Assert.That(observer.Routes.Count).IsEqualTo(0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ProjectCount).IsEqualTo(1);
        await Assert.That(backend.GroupCount).IsEqualTo(0);
    }

    private sealed class LostProjectArm(Backend backend) : HttpMessageHandler
    {
        private JsonNode? original;
        internal List<string> Routes { get; } = [];
        internal MembershipExpiryIntent? Armed { get; private set; }
        internal MembershipExpiryAttempt? Closed { get; private set; }
        internal string? Version => original?["providerVersion"]?.GetValue<string>();
        internal string? Deployment => original?["deploymentId"]?.GetValue<string>();
        internal int ProjectsAtArm { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Routes.Add(path);
            var body = (await JsonNode.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token))!;
            if (path == "/membership-expiry/arm")
            {
                Armed = body["intent"].Deserialize<MembershipExpiryIntent>(ExpiryJson);
                original = body["intent"]!["attempt"];
                ProjectsAtArm = backend.ProjectCount;
                throw new HttpRequestException("fixture-lost-arm-reply");
            }
            if (path != "/membership-expiry/close" || Armed is null || !JsonNode.DeepEquals(node1: original, node2: body["attempt"]))
                return new(HttpStatusCode.BadRequest);

            var attempt = body["attempt"].Deserialize<MembershipExpiryAttempt>(ExpiryJson)!;
            Closed = attempt;
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body["nonce"]!.GetValue<string>(),
                    observerIdentity = ExpiryChannel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new MembershipExpiryCleanup(attempt, Closed: true, LateCreationFenced: true, MutationSettled: true, InventoryComplete: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: ExpiryJson)
            };
        }
    }
}
