using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Infisical.Conformance.Tests;

// A private source service for the controlled unit. Source state and provider
// journals are independent of the effect handler and owned host trial.
internal sealed class InfisicalRotationMutationFixtureSource(InfisicalRotationMutationFixture fixture)
    : HttpMessageHandler
{
    private RotationMutationRoot? root;
    private RotationMutationBinding? binding;
    private RotationMutationArm? arm;
    private string registration = "";
    private long sequence;
    internal List<byte[]> Buffers { get; } = [];
    internal int Opens { get; private set; }
    internal int Arms { get; private set; }
    internal int Recoveries { get; private set; }
    internal int Releases { get; private set; }
    internal int ReleaseRequests { get; private set; }
    internal int Registrations { get; private set; }
    internal RotationMutationRoot? OriginalRoot => root;
    internal RotationMutationStamp? RecoveryFence => fixture.RecoveryFence;
    internal RotationMutationStamp? RecoveredStamp { get; private set; }
    internal RotationMutationSettlement? Settlement { get; private set; }
    internal Action<string, JsonObject>? Change { get; set; }
    internal InfisicalRotationMutationSource Client() => new(new(
        new(new("https://source.invalid/private/"), Token: "mutation-source-token", Identity: "rotation-mutation-source", 15),
        this, length => { byte[] bytes = new byte[length]; Buffers.Add(bytes); return bytes; }),
        "rotation-mutation-source", RotationMaterialSource.ControlledFixture);
    private RotationMutationStamp Stamp() => new(root!, RegistrationId: registration, EventId: "mutation-event-" + ++sequence,
        sequence, InfisicalRotationMutationFixture.Clock.AddTicks(sequence), "provider-application-clock");

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        RotationMaterialTrial.Require(request.Headers.Authorization?.Parameter == "mutation-source-token");
        byte[] bodyBytes = await request.Content!.ReadAsByteArrayAsync(token);
        try
        {
            using var document = JsonDocument.Parse(bodyBytes);
            var body = document.RootElement;
            string route = request.RequestUri!.AbsolutePath.Split('/').Last();
            if (route == "close") return new(HttpStatusCode.Gone);
            object? facts = route switch
            {
                "open" => Open(body),
                "arm" => Arm(body),
                "settle" => await Settle(body, token),
                "authenticate" => Authenticate(body),
                "recover" => await Recover(body, token),
                "release" => Release(body),
                _ => throw new InvalidOperationException("fixture-route")
            };
            if (facts is null) return new(HttpStatusCode.Conflict);
            if (fixture.Mode == "lost-" + route) throw new HttpRequestException("controlled-source-response-withheld");
            var node = JsonSerializer.SerializeToNode(facts, InfisicalRotationMutationFixture.Json)!.AsObject();
            Change?.Invoke(route, node);
            byte[] response = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce = body.GetProperty("nonce").GetString(),
                observerIdentity = "rotation-mutation-source",
                observedAt = DateTimeOffset.UtcNow,
                facts = node
            }, InfisicalRotationMutationFixture.Json);
            Buffers.Add(response);
            return new(HttpStatusCode.OK)
            {
                Content = new PrivateContent(response)
            };
        }
        finally { CryptographicOperations.ZeroMemory(bodyBytes); }
    }

    private RotationMutationBinding Open(JsonElement body)
    {
        root = body.GetProperty("root").Deserialize<RotationMutationRoot>(InfisicalRotationMutationFixture.Json)!;
        Opens++;
        fixture.Provision(root, body.GetProperty("baseline"), body.GetProperty("setupCapability").GetString()!);
        registration = "mutation-root-registration";
        Registrations++;
        return binding = new(Stamp(), OwnedSetup: true, SetupSettled: true, ConfigurationAndMappingMatch: true, ExactMaterialKnown: true, CompleteBackendInventory: fixture.IdentityInventoryQualified,
            IndependentJournals: fixture.Mode != "echo-source", AdminAccepted: fixture.SetupAuthenticationJournal[0],
            WrongAdminRejected: !fixture.SetupAuthenticationJournal[1], ValidAdminRechecked: fixture.SetupAuthenticationJournal[2], fixture.Ownership());
    }

    private RotationMutationArm Arm(JsonElement body)
    {
        var selected = body.GetProperty("binding").Deserialize<RotationMutationBinding>(InfisicalRotationMutationFixture.Json)!;
        RotationMaterialTrial.Require(selected == binding);
        fixture.Arm(root!);
        Arms++;
        registration = "original-attempt-registration";
        Registrations++;
        return arm = new(Stamp(), selected, CaptureArmed: true, ExclusiveOriginalWindow: true);
    }

    private async ValueTask<RotationMutationSettlement> Settle(JsonElement body, CancellationToken token)
    {
        var selected = body.GetProperty("arm").Deserialize<RotationMutationArm>(InfisicalRotationMutationFixture.Json)!;
        var receipt = body.GetProperty("receipt").Deserialize<RotationMutationReceipt>(InfisicalRotationMutationFixture.Json)!;
        RotationMaterialTrial.Require(selected == arm && receipt.AttemptId == root!.AttemptId && receipt.Action == root.Action);
        await fixture.SettleOriginalAsync(root!, token);
        var outcome = fixture.Mode is "unknown-partial" or "partial-setting" ? RotationMutationOutcome.Partial :
            fixture.OriginalCommits == 0 ? RotationMutationOutcome.NonApplied : RotationMutationOutcome.Applied;
        bool applied = outcome == RotationMutationOutcome.Applied;
        bool manual = root!.Action == InfisicalRotationAction.RotateSecrets;
        bool configuration = manual || fixture.Enabled == (root.Action == InfisicalRotationAction.EnableAutomaticRotation);
        return Settlement = new(Stamp(), selected, receipt, outcome, OriginalRequests: fixture.RequestJournal.Count,
            fixture.OriginalCommits, OriginalBackendDeliveries: fixture.OriginalDeliveries, fixture.OriginalTerminal,
            fixture.ExcludesLateWork, CompleteDeliveryInventory: true, NoReplay: fixture.RequestJournal.Count <= 1 && fixture.Mode != "replay",
            PendingDeliveries: fixture.Pending, PendingWork: 0, ConfigurationMatchesOutcome: configuration || !applied, MappingPreserved: true, fixture.Enabled,
            applied || fixture.OriginalDeliveries > 0 ? manual ? RotationMutationEvent.OriginalManual : RotationMutationEvent.ScheduledOpportunity :
                RotationMutationEvent.None,
            fixture.AttributedAttempt, QualifiedOpportunity: fixture.SchedulerJournal.Count == 1,
            InjectedClock: fixture.Mode != "native-clock", QueueTerminalBeforeOpportunity: fixture.OriginalTerminal && fixture.Pending == 0,
            fixture.QueuedDeliveries, OpportunityBaselineGeneration: fixture.Label(fixture.OpportunityBaseline), Generation: fixture.Label(fixture.Generation), fixture.Fields(fixture.Generation),
            CompleteCredentialHistory: fixture.HistoryComplete, PreviousActiveAccepted: fixture.PreviousAccepted, fixture.OverwrittenRetired, IdentityRetirementQualified: fixture.IdentityInventoryQualified, fixture.Ownership());
    }

    private RotationMutationAuthentication Authenticate(JsonElement body)
    {
        var selected = body.GetProperty("arm").Deserialize<RotationMutationArm>(InfisicalRotationMutationFixture.Json)!;
        RotationMaterialTrial.Require(selected == arm && Settlement is not null);
        var actual = body.GetProperty("actual");
        bool valid = fixture.Authenticate(actual, wrong: false);
        bool wrong = fixture.Authenticate(body.GetProperty("wrong"), wrong: true);
        bool recheck = fixture.Authenticate(actual, wrong: false);
        bool allowed = fixture.Authenticate(actual, wrong: false, "read");
        bool denied = !fixture.Authenticate(actual, wrong: false, "write");
        return new(Stamp(), selected, fixture.Generation, ExactSuppliedMaterial: fixture.Exact(actual, fixture.Generation),
            CoherentGeneration: fixture.Generation == Settlement!.Generation, FreshSessions: true, IndependentBackend: true, Valid: Auth(valid), Wrong: Auth(wrong), Recheck: Auth(recheck),
            AllowedActions: allowed ? ["read"] : [], DeniedActions: denied ? ["write"] : []);
    }

    private async ValueTask<RotationMutationRecovery> Recover(JsonElement body, CancellationToken token)
    {
        var original = body.GetProperty("root").Deserialize<RotationMutationRoot>(InfisicalRotationMutationFixture.Json)!;
        RotationMaterialTrial.Require(original == root && Recoveries == 0, "cleanup-incomplete");
        Recoveries++;
        var result = await fixture.RecoverAsync(Stamp(), Registrations, token);
        RecoveredStamp = result.Stamp;
        return result;
    }

    private RotationMutationCleanup? Release(JsonElement body)
    {
        ReleaseRequests++;
        var fence = body.GetProperty("fence").Deserialize<RotationMutationStamp>(InfisicalRotationMutationFixture.Json)!;
        if (!body.TryGetProperty("censusHash", out var hash) || hash.ValueKind != JsonValueKind.String) return null;
        var result = fixture.Release(fence, hash.GetString()!, Registrations);
        if (result is null) return null;
        Releases++;
        Registrations = 0;
        return result;
    }

    private static BackendAuthentication Auth(bool accepted) => accepted ? BackendAuthentication.Accepted : BackendAuthentication.Rejected;

    // Settlement contains private material. The source owns its serialized
    // response as well as the channel's clearable received/request capacities.
    private sealed class PrivateContent : ByteArrayContent
    {
        private readonly byte[] owned;
        internal PrivateContent(byte[] bytes) : base(bytes) => owned = bytes;
        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(owned);
            base.Dispose(disposing);
        }
    }
}
