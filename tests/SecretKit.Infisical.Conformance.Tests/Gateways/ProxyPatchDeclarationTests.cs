using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class ProxyPatchDeclarationTests
{
    private const string Deployment = "proxy-declaration-fixture";
    private const string Projects = "/api/v1/projects";
    private static readonly InfisicalLifecycleObservers.Settings Channel =
        new(new("https://proxy-observer.invalid/"), Token: "fixture-channel", Identity: "proxy-effect-observer", 15);
    private static JsonSerializerOptions Json => InfisicalProxyPatchEffectTests.Options;

    public static IEnumerable<(bool Generic, string Declaration)> Cases() =>
        from generic in new[] { false, true }
        from declaration in new[] { "matching", "stale", "missing", "other-scope", "other-deployment" }
        select (generic, declaration);

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task NativeProxyPatchRequiresDeclaredManagementScopeBeforeProjectBootstrap(bool generic, string declaration)
    {
        string release = await ManagementRelease();
        const string boundary = "independent-effect";
        const string execute = "i.management.ManagementClient.ExecuteAsync";
        var row = generic ? new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = execute,
            Variant = "factory." + InfisicalProxyPatchEffectTests.Operation,
            Scope = "local",
            Case = boundary
        },
            InfisicalGovernanceFamilies.Bindings[execute].Member) : InfisicalProxyPatchEffectTests.Definition(variant: "patch.empty", boundary);
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : Deployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        await using var fixture = new InfisicalProxyPatchEffectFixture();
        var input = fixture.Input();
        input["proxyPatchWitness"] = JsonSerializer.SerializeToNode(
            new ProxyPatchWitnessInput(DeploymentId: Deployment, SourceProfile: "native-provider", RootNonce: "fixture-root", 15), Json);
        var family = new JsonObject
        {
            ["observer"] = JsonSerializer.SerializeToNode(Channel, Json),
            ["scopes"] = new JsonObject { [row.Key.Scope] = input }
        };
        using var environment = fixture.Environment(family, declaration == "missing" ? [] : [scope]);
        using var observer = new LostOpen(fixture);
        var registry = new NativeCaseRegistry();
        InfisicalGovernanceFamilies.Register(registry, environment, [row], new()
        {
            Proxy = fixture,
            ProxyPatchTransport = observer
        });

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        if (matching)
        {
            await Assert.That(observer.Requests.SequenceEqual(["/proxy-patch/open", "/proxy-patch/close"])).IsTrue();
            await Assert.That(observer.Opened?.ProviderVersion).IsEqualTo(release);
            await Assert.That(observer.OpenedAfterBootstrap).IsTrue();
            await Assert.That(observer.ClosedAfterProjectRecovery).IsTrue();
            await Assert.That(observer.Opened is not null && observer.Opened == observer.Closed).IsTrue();
        }
        else
        {
            await Assert.That(fixture.IngressWrites.Count).IsEqualTo(0);
            await Assert.That(observer.Requests.Count).IsEqualTo(0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        await Assert.That(fixture.ResidualCount).IsEqualTo(0);
    }

    private static async Task<string> ManagementRelease()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx"))) root = root.Parent;
        using var spec = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root!.FullName,
            "eng", "openapi", "infisical-wire-management.openapi.json")));
        return spec.RootElement.GetProperty("x-secretkit-source").GetProperty("release").GetString()!;
    }

    private sealed class LostOpen(InfisicalProxyPatchEffectFixture fixture) : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        internal ProxyPatchRootAttempt? Opened { get; private set; }
        internal ProxyPatchRootAttempt? Closed { get; private set; }
        internal bool OpenedAfterBootstrap { get; private set; }
        internal bool ClosedAfterProjectRecovery { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Requests.Add(path);
            using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
            var attempt = body.RootElement.GetProperty("attempt").Deserialize<ProxyPatchRootAttempt>(Json);
            if (path == "/proxy-patch/open" && attempt is not null)
            {
                Opened = attempt;
                lock (fixture.Gate)
                {
                    var bootstrap = fixture.IngressWrites.Where(write => write == ("POST", Projects) ||
                        write == ("POST", $"{Projects}/{attempt.ProjectId}/environments"));
                    OpenedAfterBootstrap = fixture.HasProject(attempt.ProjectId) && attempt.Environment == "witness" &&
                        bootstrap.SequenceEqual([("POST", Projects), ("POST", $"{Projects}/{attempt.ProjectId}/environments")]);
                }
                throw new HttpRequestException("fixture-lost-open-reply");
            }
            if (path != "/proxy-patch/close" || Opened is not { } original || attempt != original)
                return new(HttpStatusCode.BadRequest);

            Closed = attempt;
            lock (fixture.Gate)
            {
                ClosedAfterProjectRecovery = !fixture.HasProject(original.ProjectId) &&
                    fixture.IngressWrites.Count(write => write == ("DELETE", $"{Projects}/{original.ProjectId}")) == 1 &&
                    !fixture.IngressWrites.Any(write => write.Path.Contains("/proxied-services", StringComparison.Ordinal));
            }
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body.RootElement.GetProperty("nonce").GetString(),
                    observerIdentity = Channel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new ProxyPatchCleanup(original, Closed: true, OwnedRootRemoved: true, OwnedReferencesRemoved: true, ServicesAbsent: true, BorrowedStatePreserved: true, PrivateCopiesDestroyed: true, OriginalAttemptsSettled: true, LateCreationFenced: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: Json)
            };
        }
    }
}
