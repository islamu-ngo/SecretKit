using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class ControlledStaticFixture
{
    internal const string EnvironmentId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    private static readonly JsonSerializerOptions InputOptions = new(InfisicalStaticFamilies.Options)
    {
        IgnoreReadOnlyProperties = false
    };

    internal static StaticFixtureInput Fixture(params StaticSeed[] seeds) =>
        new(ProjectId: "project", Environment: "env", EnvironmentId, OwnedNamespace: "/owned", seeds, StaticApiRevision.SecretsV4FoldersV2);

    internal static JsonNode Node<T>(T input) => JsonSerializer.SerializeToNode(input, InputOptions)!;

    internal static JsonObject Family<T>(string name, NativeCaseDefinition definition, T input) =>
        new()
        {
            [name] = new JsonObject
            {
                ["scopes"] = new JsonObject
                {
                    [definition.Key.Scope] = new JsonObject
                    {
                        [definition.Key.Operation] = new JsonObject
                        {
                            [definition.Key.Variant] = new JsonObject { [definition.Key.Case] = Node(input) }
                        }
                    }
                }
            }
        };

    internal static NativeEnvironment Environment(Uri origin, JsonObject families) =>
        NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }));
}
