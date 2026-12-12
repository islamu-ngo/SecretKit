using System.Net;
using System.Text.Json;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureRoleFixtureProvisionerTests
{
    public static IEnumerable<(string Operation, string Variant, string Boundary)> ServiceOriginalCases()
    {
        foreach (var member in RoleAdministrationEffects.Members)
            foreach (string variant in member.Variants)
                foreach (string boundary in new[] { "selected-contract", "independent-effect", "denied-authority",
                    "lost-response-no-replay", "cancellation-boundary" })
                {
                    if (!member.Mutation && boundary == "lost-response-no-replay") continue;
                    yield return (member.Operation, variant, boundary);
                }
    }

    public static IEnumerable<(string Operation, string Variant)> UnadmittedReadReplayCases() =>
        RoleAdministrationEffects.Members.Where(m => !m.Mutation)
            .SelectMany(m => m.Variants.Select(v => (m.Operation, v)));
    [Test]
    [MethodDataSource(nameof(UnadmittedReadReplayCases))]
    public async Task UnadmittedReadReplayCasesRemainRejectedBeforeEnrollment(string operation, string variant) =>
        await Assert.That(async () => await OriginalService(operation, variant, boundary: "lost-response-no-replay"))
            .Throws<InvalidOperationException>();

    [Test]
    [MethodDataSource(nameof(ServiceOriginalCases))]
    public async Task OriginalRoleEntrypointsUseIndependentlyCollectingOwnedService(
        string operation, string variant, string boundary)
    {
        var result = await OriginalService(operation, variant, boundary);
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode + ":" + operation + ":" + variant + ":" + boundary);
    }

    [Test]
    public async Task OriginalRoleCreationRejectsSuccessfulSdkAcknowledgementWithoutNativeEffect()
    {
        string operation = RoleAdministrationEffects.Members.Single(m =>
            m.Operation.EndsWith(".CreateRoleAssignmentAsync", StringComparison.Ordinal)).Operation;
        var result = await OriginalService(operation, variant: "scope.vault", boundary: "independent-effect", noOp: true);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
    }

    [Test]
    [Arguments(-1)]
    [Arguments(0)]
    public async Task OriginalRoleMutationRequiresNonOverlappingObservations(int startOffsetTicks)
    {
        string operation = RoleAdministrationEffects.Members.Single(m =>
            m.Operation.EndsWith(".CreateRoleAssignmentAsync", StringComparison.Ordinal)).Operation;
        var result = await OriginalService(operation, variant: "scope.vault", boundary: "independent-effect",
            afterStartOffsetTicks: startOffsetTicks);
        bool matches = startOffsetTicks == 0;
        await Assert.That(result.ReasonCode).IsEqualTo(matches ? "observed" : "observer-unavailable");
        await Assert.That(result.Passed).IsEqualTo(matches);
        await Assert.That(result.EffectObserved).IsEqualTo(matches);
        await Assert.That(result.CleanupIncomplete).IsFalse();
    }

    [Test]
    [Arguments("CreateRoleAssignmentAsync", "independent-effect")]
    [Arguments("DeleteRoleAssignmentAsync", "lost-response-no-replay")]
    [Arguments("CreateRoleAssignmentAsync", "denied-authority")]
    public async Task OriginalRoleMutationReportsPermissionObservationWithoutPrincipalAuthority(string method, string boundary)
    {
        string operation = RoleAdministrationEffects.Members.Single(m =>
            m.Operation.EndsWith("." + method, StringComparison.Ordinal)).Operation;
        NativePrerequisiteResult[] prerequisites = [];
        var result = await OriginalService(operation, variant: "scope.vault", boundary, observeReport: environment =>
            prerequisites = environment.PrerequisiteResults(
                [new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "selected-runtime-identity"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "selected-administrative-identity"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "scoped-administrative-rights"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "azure-arm-public-cloud-rights"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "azure-role-assignment-rights"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "intended-principal-permission-observer"),
                 new(Provider: "AzureKeyVault", Scope: "owned-source", Prerequisite: "approved-sandbox-cleanup")]));
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(prerequisites.Where(row => row.Confirmed).Select(row => row.Prerequisite))
            .IsEquivalentTo(["intended-principal-permission-observer", "approved-sandbox-cleanup"]);
    }

    private static async Task<NativeCaseResult> OriginalService(string operation, string variant, string boundary,
        bool noOp = false, Action<OwnedAzureEnvironment>? observeReport = null, int? afterStartOffsetTicks = null)
    {
        await using var fixture = new ServiceFixture(borrowed: true, advanceClock: afterStartOffsetTicks is not null);
        DateTimeOffset? baselineEnd = null;
        bool forwardedAfter = false;
        fixture.Native.State.SelectedAssignmentNoOp = noOp;
        using var settings = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            vaultUri = "https://owned-vault.vault.azure.net",
            setup = ServiceCredential("setup-secret"),
            runtime = ServiceCredential("intended-secret"),
            denied = ServiceCredential("denied-secret"),
            administrative = ServiceCredential("administrative-secret"),
            observer = ServiceCredential("observer-secret"),
            families = new Dictionary<string, object>
            {
                ["RoleAdministration"] = new RoleAdministrationEffects.Input(
                    new(new("https://fixture.invalid/"), "private-owner-capability", TimeSpan.FromSeconds(10)),
                    new(Setup: ServiceArm("setup-arm"), Administrative: ServiceArm("administrative-arm"), Denied: ServiceArm("denied-arm"), Observer: ServiceArm("observer-arm")),
                    Subscription, ResourceGroup: "fixture-group", Location: "eastus", TenantId: Tenant, RoleDefinitionId: DefinitionId, IntendedPrincipalId: PrincipalId, MaximumPages: 10, MaximumItems: 100, TimeSpan.FromSeconds(10))
            }
        }, new JsonSerializerOptions(ManagementAdmission.Json) { IgnoreReadOnlyProperties = false }));
        using var environment = OwnedAzureEnvironment.Create(settings.RootElement);
        using var secretBackend = new OriginalNativeBackend(fixture.Native.State, secret: true);
        using var secretHttp = new HttpClient(secretBackend);
        var member = RoleAdministrationEffects.Members.Single(m => m.Operation == operation);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = operation,
            Variant = variant,
            Scope = "owned-source",
            Case = boundary
        }, member.Member);
        var registry = new NativeCaseRegistry();
        RoleAdministrationEffects.Register(registry, environment, [definition], endpoint =>
            new(endpoint, new SourceForwarder(async (request, token) =>
            {
                if (request.RequestUri!.AbsolutePath == "/role/prepare")
                {
                    var input = JsonSerializer.Deserialize<RoleAdministrationEffects.Prepare>(
                        await request.Content!.ReadAsByteArrayAsync(token), ManagementAdmission.Json)!;
                    fixture.Native.Selector = input.Selection;
                }
                var response = await fixture.Service.DispatchAsync(request, token);
                if (afterStartOffsetTicks is not int offset || request.RequestUri.AbsolutePath != "/role/observe" ||
                    !response.IsSuccessStatusCode)
                    return response;
                var measurement = await fixture.Read<RoleAdministrationEffects.Measurement>(response);
                if (measurement.Phase == RoleAdministrationCollector.Phase.Baseline)
                {
                    baselineEnd = measurement.ObservedAt;
                    return response;
                }
                using (response)
                {
                    var end = baselineEnd ?? throw new InvalidOperationException("missing controlled baseline");
                    forwardedAfter = true;
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = fixture.Content(measurement with { StartedAt = end.AddTicks(offset) })
                    };
                }
            })), managementTransport: fixture.SelectedTransport, runtimeTransport: new HttpClientTransport(secretHttp));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var result = (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
        await Assert.That(fixture.Native.Read().Released).IsTrue();
        if (afterStartOffsetTicks is not null)
        {
            await Assert.That(forwardedAfter).IsTrue();
            await Assert.That(fixture.SelectedBackend.Requests).IsEqualTo(1);
        }
        await Assert.That(fixture.Native.State.VaultExists || fixture.Native.State.DeletedVaultExists).IsFalse();
        await Assert.That(fixture.Native.Credentials.All(c => !c.Disposed)).IsTrue();
        observeReport?.Invoke(environment);
        return result;
    }

    private static object ServiceCredential(string token) => new { token, expiresAt = "2099-01-01T00:00:00Z" };
    private static AudienceToken ServiceArm(string token) =>
        new(token, new(year: 2099, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero), "https://management.azure.com/.default");

    private sealed class SourceForwarder(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) => send(request, token);
    }
    private sealed class OriginalNativeBackend(WireState state, bool secret) : HttpMessageHandler
    {
        internal int Requests;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Interlocked.Increment(ref Requests);
            return state.Respond(request, request.Headers.Authorization?.Parameter ??
                (secret ? "intended-secret" : "administrative-arm"), token);
        }
    }
}
