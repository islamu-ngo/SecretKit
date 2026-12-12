using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class GatewayPatchDeclarationTests
{
    private const string Deployment = "gateway-declaration-fixture";
    private static readonly InfisicalLifecycleObservers.Settings Channel =
        new(new("https://gateway-observer.invalid/"), Token: "fixture-channel", Identity: "gateway-effect-observer", 15);
    private static JsonSerializerOptions Json => InfisicalGatewayPatchEffectTests.Options;

    public static IEnumerable<(bool Generic, string Declaration)> Cases() =>
        from generic in new[] { false, true }
        from declaration in new[] { "matching", "stale", "missing", "other-label", "other-deployment" }
        select (generic, declaration);

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task NativeGatewayPatchRequiresDeclaredManagementScopeBeforeOpen(bool generic, string declaration)
    {
        string release = await ManagementRelease();
        const string variant = "patch.persistence-unestablished";
        const string boundary = "independent-effect";
        const string execute = "i.management.ManagementClient.ExecuteAsync";
        var row = generic ? new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = execute,
            Variant = "factory." + GatewayPatchEffects.Operation,
            Scope = "local",
            Case = boundary
        },
            InfisicalGovernanceFamilies.Bindings[execute].Member) : InfisicalGatewayPatchEffectTests.Definition(v: variant, b: boundary);
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-label" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : Deployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        using var environment = NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://gateway-provider.invalid/",
            setup = "setup",
            administrative = "administrative",
            observer = "observer",
            runtime = "runtime",
            denied = "denied",
            families = new Dictionary<string, object>
            {
                ["C08-IM-GatewayAdministration"] = new
                {
                    gatewayPatchObserver = Channel,
                    scopes = new Dictionary<string, object>
                    {
                        [row.Key.Scope] = new
                        {
                            organizationId = InfisicalGatewayPatchEffectFixture.Organization,
                            gatewayPatchWitness = new GatewayPatchWitnessInput(DeploymentId: Deployment, SourceProfile: "native-provider", RootNonce: "fixture-root", 15,
                                Baseline: InfisicalGatewayPatchEffectFixture.Baseline(variant),
                                Selected: InfisicalGatewayPatchEffectFixture.Selected(variant))
                        }
                    }
                }
            }
        }, Json), declaredScopes: declaration == "missing" ? [] : [scope]);
        using var observer = new LostOpen();
        var registry = new NativeCaseRegistry();
        InfisicalGovernanceFamilies.Register(registry, environment, [row], new()
        {
            Gateway = new InfisicalGatewayObserver(new(Channel, observer), environment.CreateManagementClient()),
            GatewayPatchTransport = observer
        });

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        await Assert.That(observer.Requests.SequenceEqual(matching
            ? ["/gateway-patch/open", "/gateway-patch/close"] : Array.Empty<string>())).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        if (matching)
        {
            await Assert.That(observer.Opened?.ProviderVersion).IsEqualTo(release);
            await Assert.That(observer.Opened is not null && observer.Opened == observer.Closed).IsTrue();
        }
    }

    private static async Task<string> ManagementRelease()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx"))) root = root.Parent;
        using var spec = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root!.FullName,
            "eng", "openapi", "infisical-wire-management.openapi.json")));
        return spec.RootElement.GetProperty("x-secretkit-source").GetProperty("release").GetString()!;
    }

    private sealed class LostOpen : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        internal GatewayPatchRootAttempt? Opened { get; private set; }
        internal GatewayPatchRootAttempt? Closed { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Requests.Add(path);
            using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
            var attempt = body.RootElement.GetProperty("attempt").Deserialize<GatewayPatchRootAttempt>(Json);
            if (path == "/gateway-patch/open")
            {
                Opened = attempt;
                throw new HttpRequestException("synthetic OPEN response lost");
            }
            if (path != "/gateway-patch/close" || Opened is not { } original || attempt != original)
                return new(HttpStatusCode.BadRequest);
            Closed = attempt;
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body.RootElement.GetProperty("nonce").GetString(),
                    observerIdentity = Channel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new GatewayPatchCleanup(original, Closed: true, OwnedRootRemoved: true, GatewaysAbsent: true, AgentsAndTokensAbsent: true, PrivateCopiesDestroyed: true, BorrowedAttachmentsPreserved: true, OriginalAttemptsSettled: true, LateCreationFenced: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: Json)
            };
        }
    }
}
