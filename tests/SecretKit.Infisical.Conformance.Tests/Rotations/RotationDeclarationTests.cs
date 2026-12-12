using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class RotationDeclarationTests
{
    public static IEnumerable<(bool Mutation, string Mode)> Cases() =>
        from mutation in new[] { false, true }
        from mode in new[] { "matching", "stale", "other-deployment", "other-scope", "missing" }
        select (mutation, mode);

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task NativeRotationRequiresDeclaredScopeBeforeOpen(bool mutation, string mode)
    {
        await using var fixture = new InfisicalRotationMutationFixture(InfisicalRotationProfile.PostgresCredentials);
        var original = fixture.Input();
        var material = original.Material with { Source = RotationMaterialSource.NativeProvider };
        var row = mutation ? InfisicalRotationMutationTests.Row(method: "RotateSecretsAsync", variant: "precondition.None", boundary: "independent-effect") :
            InfisicalRotationMaterialTests.Row(method: "GetAsync", variant: "profile.PostgresCredentials", boundary: "independent-effect");
        var scope = new NativeProviderScope
        {
            Label = mode == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = mode == "other-deployment" ? "other" : material.DeploymentId,
            ApiVersion = mode == "stale" ? "v0.166.3" : "v0.167.14",
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        var json = InfisicalRotationMutationFixture.Json;
        var selection = new JsonObject();
        if (mutation) selection[RotationMutationEffects.Selection] = JsonSerializer.SerializeToNode(original with { Material = material }, json);
        else selection[RotationMaterialEffects.Selection] = JsonSerializer.SerializeToNode(material, json);
        var family = new
        {
            observer = new InfisicalLifecycleObservers.Settings(new("https://source.invalid/"), Token: "fixture-channel", Identity: material.SourceIdentity, 15),
            scopes = new JsonObject
            {
                [row.Key.Scope] = new JsonObject
                {
                    [row.Key.Operation] = new JsonObject { [row.Key.Variant] = new JsonObject { [row.Key.Case] = selection } }
                }
            }
        };
        using var env = NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://rotation.invalid/",
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families = new Dictionary<string, object> { [InfisicalRotationClientEffects.Family] = family }
        }, json), declaredScopes: mode == "missing" ? [] : [scope]);
        using var transport = new Refusal();
        var registry = new NativeCaseRegistry();
        registry.Add(new(row, (probe, ct) => mutation ?
            RotationMutationEffects.ExecuteAsync(env, row, probe, source: null, offlineTransport: null, consumers: null, ct, transport) :
            RotationMaterialEffects.ExecuteAsync(env, row, probe, source: null, offlineTransport: null, consumerFactory: null, ct, transport)));
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();
        string route = mutation ? "/rotation-mutation/" : "/rotation-material/";
        await Assert.That(transport.Requests.ToArray()).IsEquivalentTo(mode == "matching" ?
            new[] { route + "open", route + "recover" } : Array.Empty<string>());
        await Assert.That(transport.Release).IsEqualTo(mode == "matching" ? scope.ApiVersion : null);
        await Assert.That(result.ReasonCode).IsEqualTo(mode == "matching" ? "observer-unavailable" : "missing-input");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(mode == "matching");
    }

    private sealed class Refusal : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];
        internal string? Release { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            Requests.Add(path);
            if (path.EndsWith("/open", StringComparison.Ordinal))
            {
                using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
                var root = body.RootElement.GetProperty("root");
                if (root.TryGetProperty("material", out var nested)) root = nested;
                Release = root.GetProperty("providerVersion").GetString();
            }
            return new(System.Net.HttpStatusCode.Forbidden);
        }
    }
}
