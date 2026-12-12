using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalPeriodicRenewalFixtureSource(InfisicalPeriodicRenewalFixture fixture) : HttpMessageHandler
{
    private readonly object stateGate = new();
    private readonly List<byte[]> buffers = [];
    private PeriodicRenewalRoot? root;
    private PeriodicRenewalBinding? binding;
    private PeriodicRenewalArm? arm;
    private SecretMaterial? copy;
    private long sequence;
    private string registration = "";
    private int opens;
    private int recoveries;
    private int releases;
    private int releaseRequests;
    private int deliveries;
    private int registrations;
    private PeriodicRenewalStamp? recoveredStamp;
    private PeriodicRenewalSettlement? settlement;
    internal int Opens { get { lock (stateGate) return opens; } }
    internal int Recoveries { get { lock (stateGate) return recoveries; } }
    internal int Releases { get { lock (stateGate) return releases; } }
    internal int ReleaseRequests { get { lock (stateGate) return releaseRequests; } }
    internal int Deliveries { get { lock (stateGate) return deliveries; } }
    internal int Registrations { get { lock (stateGate) return registrations; } }
    internal bool CopiesDestroyed { get { lock (stateGate) return copy is null; } }
    internal PeriodicRenewalRoot? OriginalRoot { get { lock (stateGate) return root; } }
    internal PeriodicRenewalStamp? RecoveryFence => fixture.RecoveryFence;
    internal PeriodicRenewalStamp? RecoveredStamp { get { lock (stateGate) return recoveredStamp; } }
    internal PeriodicRenewalSettlement? Settlement { get { lock (stateGate) return settlement; } }
    internal byte[][] Buffers { get { lock (stateGate) return buffers.ToArray(); } }
    internal Action<string, JsonObject>? Change { get; set; }
    internal InfisicalPeriodicRenewalSource Client() => new(new(
        new(new("https://source.invalid/private/"), Token: "private-channel-token", Identity: "periodic-original-source", 15),
        this, length => { var bytes = new byte[length]; lock (stateGate) buffers.Add(bytes); return bytes; }),
        "periodic-original-source", PeriodicRenewalSourceKind.ControlledFixture);

    private PeriodicRenewalStamp Stamp()
    {
        lock (stateGate)
        {
            long next = ++sequence;
            return new(root!, registration, Event: "event-" + next, next, fixture.Clock.GetUtcNow(), "provider-application-clock");
        }
    }

    private (int Registrations, bool CopyRetained) ReadSourceState()
    {
        lock (stateGate) return (registrations, copy is not null);
    }

    private void ClearSourceState()
    {
        lock (stateGate)
        {
            copy?.Dispose();
            copy = null;
            registrations = 0;
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.Headers.Authorization?.Parameter != "private-channel-token")
            return new(HttpStatusCode.Forbidden);
        byte[] bytes = await request.Content!.ReadAsByteArrayAsync(token);
        try
        {
            using var document = JsonDocument.Parse(bytes);
            var body = document.RootElement;
            string route = request.RequestUri!.AbsolutePath.Split('/').Last();
            if (route == "close") return new(HttpStatusCode.Gone);
            object? facts = route switch
            {
                "open" => Open(body),
                "expire" => Expire(body),
                "arm" => Arm(body),
                "boundary" => await Boundary(body, token),
                "settle" => await Settle(body, token),
                "delivery" => Delivery(body),
                "recover" => await Recover(body, token),
                "release" => Release(body),
                _ => throw new InvalidOperationException("fixture-source-route")
            };
            if (facts is null) return new(HttpStatusCode.Conflict);
            if (fixture.Mode == "lost-" + route) throw new HttpRequestException("controlled-reply-withheld");
            var node = JsonSerializer.SerializeToNode(facts, InfisicalPeriodicRenewalFixture.Json)!.AsObject();
            Change?.Invoke(route, node);
            byte[] response = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce = body.GetProperty("nonce").GetString(),
                observerIdentity = "periodic-original-source",
                observedAt = DateTimeOffset.UtcNow,
                facts = node
            }, InfisicalPeriodicRenewalFixture.Json);
            lock (stateGate) buffers.Add(response);
            return new(HttpStatusCode.OK) { Content = new PrivateContent(response) };
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private PeriodicRenewalBinding Open(JsonElement body)
    {
        var parsedRoot = body.GetProperty("root").Deserialize<PeriodicRenewalRoot>(InfisicalPeriodicRenewalFixture.Json)!;
        var credential = fixture.Open(parsedRoot, body.GetProperty("borrowed").GetString()!,
            body.GetProperty("capability").GetString()!);
        bool preserved = fixture.BorrowedPreserved;
        var lifetime = fixture.Current;
        lock (stateGate)
        {
            root = parsedRoot;
            opens++;
            copy = credential.Material.Copy();
            registration = Guid.NewGuid().ToString("N");
            registrations++;
            long next = ++sequence;
            var stamp = new PeriodicRenewalStamp(root, registration, Event: "event-" + next, next,
                fixture.Clock.GetUtcNow(), "provider-application-clock");
            return binding = new(stamp, credential.Handle, lifetime, ExactCredentialRowJoin: true,
                IndependentJournal: fixture.Mode != "echo-source", BorrowedIdentityAndGrants: preserved);
        }
    }

    private PeriodicRenewalExpiry Expire(JsonElement body)
    {
        var currentBinding = CheckBinding(body);
        fixture.Clock.AdvanceTo(currentBinding.Lifetime.ExpiresAt);
        var current = fixture.Current;
        bool preserved = fixture.BorrowedPreserved;
        return new(Stamp(), current, NaturalExpiry: true, PolicyAndGrantsUnchanged: preserved, InjectedClock: true);
    }

    private PeriodicRenewalArm Arm(JsonElement body)
    {
        var currentBinding = CheckBinding(body);
        string armedWindow = fixture.Arm();
        int pending = fixture.PendingWork;
        lock (stateGate)
            return arm = new(Stamp(), currentBinding, armedWindow, ExclusiveOriginalWindow: true, CaptureArmed: true, pending);
    }

    private async ValueTask<PeriodicRenewalArrival> Boundary(JsonElement body, CancellationToken token)
    {
        CheckArm(body);
        await fixture.Arrived.Task.WaitAsync(token);
        var request = fixture.OriginalRequest();
        PeriodicRenewalRoot currentRoot;
        lock (stateGate) currentRoot = root!;
        return new(Stamp(), request.Window, request.RequestId, request.CredentialHandle, currentRoot.Boundary, ResponseHeld: true);
    }

    private async ValueTask<PeriodicRenewalSettlement> Settle(JsonElement body, CancellationToken token)
    {
        var currentArm = CheckArm(body);
        var receipt = body.GetProperty("receipt").Deserialize<PeriodicRenewalReceipt>(InfisicalPeriodicRenewalFixture.Json)!;
        await fixture.FenceAsync(token);
        var result = fixture.SettleSnapshot(currentArm, receipt, Stamp);
        lock (stateGate) settlement = result;
        return result;
    }

    private PeriodicRenewalDelivery Delivery(JsonElement body)
    {
        CheckArm(body);
        lock (stateGate) deliveries++;
        return fixture.DeliverySnapshot(body.GetProperty("actual").GetString()!, Stamp);
    }

    private async ValueTask<PeriodicRenewalRecovery> Recover(JsonElement body, CancellationToken token)
    {
        var closing = body.GetProperty("root").Deserialize<PeriodicRenewalRoot>(InfisicalPeriodicRenewalFixture.Json)!;
        lock (stateGate)
        {
            PeriodicRenewalTrial.Require(closing == root && recoveries == 0, "cleanup-incomplete");
            recoveries++;
        }
        var result = await fixture.RecoverAsync(closing, Stamp, ReadSourceState, token);
        lock (stateGate) recoveredStamp = result.Stamp;
        return result;
    }

    private PeriodicRenewalCleanup? Release(JsonElement body)
    {
        lock (stateGate) releaseRequests++;
        var fence = body.GetProperty("fence").Deserialize<PeriodicRenewalStamp>(InfisicalPeriodicRenewalFixture.Json)!;
        if (!body.TryGetProperty("censusHash", out var hash) || hash.ValueKind != JsonValueKind.String) return null;
        var result = fixture.Release(fence, hash.GetString()!, ReadSourceState, ClearSourceState);
        if (result is null) return null;
        lock (stateGate) releases++;
        return result;
    }

    private PeriodicRenewalBinding CheckBinding(JsonElement body)
    {
        var supplied = body.GetProperty("binding").Deserialize<PeriodicRenewalBinding>(InfisicalPeriodicRenewalFixture.Json);
        lock (stateGate)
        {
            if (supplied != binding) throw new InvalidOperationException("fixture-binding-substitution");
            return binding!;
        }
    }

    private PeriodicRenewalArm CheckArm(JsonElement body)
    {
        var supplied = body.GetProperty("arm").Deserialize<PeriodicRenewalArm>(InfisicalPeriodicRenewalFixture.Json);
        lock (stateGate)
        {
            if (supplied != arm) throw new InvalidOperationException("fixture-arm-substitution");
            return arm!;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            lock (stateGate) { copy?.Dispose(); copy = null; }
        base.Dispose(disposing);
    }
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
