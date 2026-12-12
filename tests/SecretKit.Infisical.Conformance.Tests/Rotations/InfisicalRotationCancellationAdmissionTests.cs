using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalRotationCancellationAdmissionTests
{
    [Test]
    [Arguments("RotateSecretsAsync", "profile.PostgresCredentials", "cancellation-boundary", true)]
    [Arguments("RotateSecretsAsync", "profile.MysqlCredentials", "cancellation-boundary", true)]
    [Arguments("RotateSecretsAsync", "profile.MssqlCredentials", "cancellation-boundary", true)]
    [Arguments("SetAutomaticRotationAsync", "enabled.true", "cancellation-boundary", true)]
    [Arguments("SetAutomaticRotationAsync", "enabled.false", "cancellation-boundary", true)]
    [Arguments("GetAsync", "profile.PostgresCredentials", "cancellation-boundary", false)]
    [Arguments("ListAsync", "profile.PostgresCredentials", "cancellation-boundary", false)]
    [Arguments("RotateSecretsAsync", "precondition.RequireCompareAndSwap.rejected", "cancellation-boundary", false)]
    [Arguments("SetAutomaticRotationAsync", "precondition.RequireIdempotency.rejected", "cancellation-boundary", false)]
    [Arguments("RotateSecretsAsync", "precondition.None", "lost-response-no-replay", true)]
    [Arguments("SetAutomaticRotationAsync", "enabled.true", "lost-response-no-replay", true)]
    [Arguments("RotateSecretsAsync", "precondition.RequireCompareAndSwap.rejected", "lost-response-no-replay", false)]
    [Arguments("SetAutomaticRotationAsync", "precondition.RequireIdempotency.rejected", "lost-response-no-replay", false)]
    public async Task NativeUncertainMutationNeedsCompletionEvidenceBeforeOwnership(
        string method, string variant, string boundary, bool needsCompletion)
    {
        // Given: native transport with no server-completion witness.
        var profile = variant.EndsWith("MysqlCredentials", StringComparison.Ordinal) ?
            InfisicalRotationProfile.MysqlCredentials :
            variant.EndsWith("MssqlCredentials", StringComparison.Ordinal) ?
                InfisicalRotationProfile.MssqlCredentials : InfisicalRotationProfile.PostgresCredentials;
        var input = new InfisicalRotationClientEffects.RotationInput(
            new(ProjectId: "project", ProjectSlug: "project-slug", Environment: "env", EnvironmentId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Parent: "/owned"),
            "organization", profile, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            new(profile, "backend.invalid", 5432, Database: "database", Account: "account"),
            Username1: "account-a", Username2: "account-b", null, 1, Enabled: false, 128, AllowedActions: ["select"], DeniedActions: ["write"]);
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a =>
            a.Operation == "i.runtime.InfisicalRotationClient." + method);
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = variant,
            Scope = "owned-cancellation",
            Case = boundary
        }, admission.Member);
        var options = new JsonSerializerOptions(InfisicalLifecycleFamilies.Options)
        {
            IgnoreReadOnlyProperties = false
        };
        using var env = NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://rotation.invalid/",
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families = new JsonObject
            {
                [InfisicalRotationClientEffects.Family] = new JsonObject
                {
                    ["scopes"] = new JsonObject
                    {
                        [row.Key.Scope] = new JsonObject
                        {
                            [row.Key.Operation] = new JsonObject
                            {
                                [row.Key.Variant] = new JsonObject
                                {
                                    [row.Key.Case] = JsonSerializer.SerializeToNode(input, options)
                                }
                            }
                        }
                    }
                }
            }
        }, options));
        var owner = new OwnershipTripwire();
        var registry = new NativeCaseRegistry();
        InfisicalRotationClientEffects.Register(registry, env, [row], factory: owner);

        // When: the native scenario is admitted.
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        // Then: no ownership or provider dispatch can precede the missing witness.
        await Assert.That(result.ReasonCode).IsEqualTo(needsCompletion ? "observer-unavailable" : "missing-prerequisite");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(owner.Reached).IsEqualTo(!needsCompletion);
    }

    private sealed class OwnershipTripwire : IInfisicalRotationFixtureFactory
    {
        internal bool Reached { get; private set; }

        public ValueTask<IInfisicalRotationOwnedFixture> CreateAsync(NativeEnvironment env,
            InfisicalRotationClientEffects.RotationInput input, NativeCaseProbe probe, CancellationToken token)
        {
            Reached = true;
            // A wrong admission path cannot accidentally reach a native service.
            throw new NativeCaseFailureException("missing-prerequisite");
        }
    }
}
