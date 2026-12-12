using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalSpiffeRefreshFixtureSource(InfisicalSpiffeRefreshFixture fixture) : HttpMessageHandler
{
    private sealed record RecoveryGrant(SpiffeRefreshRoot Root, string RecoverEvent, string CensusHash);

    private readonly object stateGate = new();
    private SpiffeRefreshRoot? root;
    private SpiffeRefreshBinding? binding;
    private SpiffeRefreshArm? arm;
    private SecretMaterial? capability;
    private RecoveryGrant? grant;
    private readonly HashSet<int> measuredLogins = [];
    private int opens, recoveries, releases, releaseRequests, registrations;
    internal int Opens { get { lock (stateGate) return opens; } }
    internal int Recoveries { get { lock (stateGate) return recoveries; } }
    internal int Releases { get { lock (stateGate) return releases; } }
    internal int ReleaseRequests { get { lock (stateGate) return releaseRequests; } }
    internal int Registrations { get { lock (stateGate) return registrations; } }
    internal bool CopiesDestroyed { get { lock (stateGate) return capability is null; } }
    internal Action<SpiffeRefreshRoot>? OnRecovered { get; set; }
    internal List<byte[]> Buffers { get; } = [];
    internal string? LostReply { get; set; }

    internal InfisicalSpiffeRefreshSource Client() => new(new(new(
        new("https://source.invalid/private/"), Token: "channel", Identity: "refresh-source", 20), this,
        size => { byte[] bytes = new byte[size]; lock (stateGate) Buffers.Add(bytes); return bytes; }),
        "refresh-source", SpiffeRefreshSourceKind.ControlledFixture);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.Headers.Authorization?.Parameter != "channel") return new(HttpStatusCode.Forbidden);
        string route = request.RequestUri!.AbsolutePath.Split('/').Last();
        if (route == "close") return new(HttpStatusCode.Gone);
        byte[] bytes = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(token);
        try
        {
            using var document = JsonDocument.Parse(bytes.Length == 0 ? "{}"u8.ToArray() : bytes);
            JsonElement body = document.RootElement;
            object facts;
            switch (route)
            {
                case "open":
                    lock (stateGate)
                    {
                        if (root is not null) throw new InvalidOperationException("fixture-open-replay");
                        root = body.GetProperty("root").Deserialize<SpiffeRefreshRoot>(InfisicalSpiffeRefreshFixture.Json)!;
                        string capabilityText = body.GetProperty("capability").GetString()!;
                        if (capabilityText != "exclusive-capability")
                            throw new InvalidOperationException("fixture-capability");
                        capability = SecretMaterial.FromText(capabilityText);
                        fixture.SelectIdentity(root.IdentityId);
                        opens++;
                        registrations++;
                        facts = binding = new(root, Registration: Guid.NewGuid().ToString("N"), BaselineKey: "old", NewKey: "new", WrongKey: "wrong", IndependentIssuer: true, IndependentCache: true,
                            fixture.BorrowedPreserved);
                    }
                    break;
                case "arm":
                    lock (stateGate)
                    {
                        CheckLocked(body);
                        if (arm is not null) throw new InvalidOperationException("fixture-arm-replay");
                        string window = Guid.NewGuid().ToString("N");
                        fixture.PublishAndArm(window);
                        facts = arm = new(binding!, window, BundleRevision: "overlap", ExclusiveIngress: true, ClockHeld: true, BaselineCachePreserved: fixture.HasKey("old"));
                    }
                    break;
                case "settle":
                    {
                        SpiffeRefreshArm selectedArm;
                        SpiffeRefreshReceipt receipt;
                        lock (stateGate)
                        {
                            CheckArmLocked(body);
                            selectedArm = arm!;
                            receipt = body.GetProperty("receipt").Deserialize<SpiffeRefreshReceipt>(InfisicalSpiffeRefreshFixture.Json)!;
                        }
                        await fixture.FenceAsync(token);
                        var snap = fixture.Snapshot();
                        facts = new SpiffeRefreshSettlement(selectedArm, receipt, snap.Requests,
                            snap.Fetches, snap.CacheCommits, snap.ForeignRequests, PendingWork: snap.Pending,
                            OriginalTerminal: snap.Terminal, ExcludesLateWork: snap.Fenced, NoReplay: snap.Requests <= 1, Complete: true,
                            OldKeyPresent: snap.CachedKeys.Contains("old", StringComparer.Ordinal),
                            NewKeyPresent: snap.CachedKeys.Contains("new", StringComparer.Ordinal),
                            WrongKeyPresent: snap.CachedKeys.Contains("wrong", StringComparer.Ordinal),
                            snap.BorrowedPreserved);
                    }
                    break;
                case "proof":
                    lock (stateGate)
                    {
                        CheckLocked(body);
                        if (body.GetProperty("arm").ValueKind != JsonValueKind.Null) CheckArmLocked(body);
                        string jwt = body.GetProperty("jwt").GetString()!;
                        string phase = body.GetProperty("phase").GetString()!;
                        string proof = body.GetProperty("proof").GetString()!;
                        string digest = InfisicalSpiffeRefreshFixture.Digest(jwt);
                        var (index, observed, issuerMatched) = fixture.FindProofLogin(digest, proof);
                        if (index < 0 || !measuredLogins.Add(index) || !issuerMatched ||
                            (phase == "before" ? arm is not null : phase != "after" || arm is null || !fixture.Fenced))
                            throw new InvalidOperationException("fixture-proof-join");
                        facts = new SpiffeRefreshProofFacts(arm, binding!.Registration,
                            phase, proof,
                            observed.Allowed, observed.TokenId is null ? 0 : 1, Complete: true);
                    }
                    break;
                case "recover":
                    {
                        SpiffeRefreshRoot? requestedRoot = body.TryGetProperty("root", out var rootProp)
                            ? rootProp.Deserialize<SpiffeRefreshRoot>(InfisicalSpiffeRefreshFixture.Json)
                            : null;
                        lock (stateGate)
                        {
                            if (root is null || requestedRoot != root)
                                return new(HttpStatusCode.Conflict);
                        }
                        // Non-destructive fence/drain; never deletes cache/tokens or drops registration.
                        await fixture.FenceAsync(token);
                        SpiffeRefreshRecovery recovery;
                        SpiffeRefreshRoot recoveredRoot;
                        Action<SpiffeRefreshRoot>? callback;
                        lock (stateGate)
                        {
                            if (root is null || requestedRoot != root)
                                return new(HttpStatusCode.Conflict);
                            recoveries++;
                            string eventId = Guid.NewGuid().ToString("N");
                            recovery = BuildRecoveryLocked(eventId);
                            recoveredRoot = root;
                            if (SpiffeRefreshRecovery.Releasable(root, recovery))
                                grant = new(root, RecoverEvent: eventId, CensusHash: recovery.Fingerprint());
                            else
                                grant = null;
                            callback = OnRecovered;
                        }
                        callback?.Invoke(recoveredRoot);
                        facts = recovery;
                    }
                    break;
                case "release":
                    {
                        if (!body.TryGetProperty("root", out var rootProp) ||
                            !body.TryGetProperty("recoverEvent", out var re) || re.ValueKind != JsonValueKind.String ||
                            !body.TryGetProperty("censusHash", out var ch) || ch.ValueKind != JsonValueKind.String)
                            return new(HttpStatusCode.Conflict);
                        SpiffeRefreshRoot? requestedRoot = rootProp.Deserialize<SpiffeRefreshRoot>(InfisicalSpiffeRefreshFixture.Json);
                        string recoverEvent = re.GetString()!;
                        string censusHash = ch.GetString()!;
                        lock (stateGate)
                        {
                            releaseRequests++;
                            // Single-use grant consumed unconditionally before re-measurement or removal.
                            RecoveryGrant? current = grant;
                            grant = null;
                            if (current is null || root is null || requestedRoot != root ||
                                current.Root != root || current.RecoverEvent != recoverEvent ||
                                current.CensusHash != censusHash)
                                return new(HttpStatusCode.Conflict);
                            // Re-measure live state atomically under lock (CWE-367 guard).
                            SpiffeRefreshRecovery live = BuildRecoveryLocked(current.RecoverEvent);
                            if (!SpiffeRefreshRecovery.Releasable(root, live) || live.Fingerprint() != current.CensusHash)
                                return new(HttpStatusCode.Conflict);
                            fixture.CloseOwned();
                            capability?.Dispose();
                            capability = null;
                            registrations = 0;
                            releases++;
                            var post = fixture.Snapshot();
                            facts = new SpiffeRefreshCleanup(root, OriginalTerminal: post.Terminal,
                                ExcludesLateWork: post.Fenced && post.ForeignRequests == 0, fixture.OwnedAbsent, post.BorrowedPreserved,
                                CopiesDestroyed: capability is null, registrations, PendingWork: post.Pending);
                        }
                    }
                    break;
                default: throw new InvalidOperationException("fixture-source-route");
            }
            if (route == LostReply) throw new HttpRequestException("controlled-reply-withheld");
            byte[] response = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce = body.GetProperty("nonce").GetString(),
                observerIdentity = "refresh-source",
                observedAt = DateTimeOffset.UtcNow,
                facts
            }, InfisicalSpiffeRefreshFixture.Json);
            lock (stateGate) Buffers.Add(response);
            return new(HttpStatusCode.OK) { Content = new PrivateContent(response) };
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private SpiffeRefreshRecovery BuildRecoveryLocked(string eventId)
    {
        var snap = fixture.Snapshot();
        return new SpiffeRefreshRecovery(
            root!,
            Registration: binding?.Registration ?? "",
            eventId,
            snap.Armed,
            snap.Window,
            snap.Requests,
            snap.Fetches,
            snap.CacheCommits,
            snap.ForeignRequests,
            PendingWork: snap.Pending,
            OriginalTerminal: snap.Terminal,
            ExcludesLateWork: snap.Fenced && snap.ForeignRequests == 0,
            NoReplay: snap.Requests <= 1,
            snap.BorrowedPreserved,
            snap.CachedKeys,
            snap.IssuedTokens,
            registrations);
    }

    private void CheckLocked(JsonElement body)
    {
        if (body.GetProperty("binding").Deserialize<SpiffeRefreshBinding>(InfisicalSpiffeRefreshFixture.Json) != binding)
            throw new InvalidOperationException("fixture-binding-substitution");
    }

    private void CheckArmLocked(JsonElement body)
    {
        if (body.GetProperty("arm").Deserialize<SpiffeRefreshArm>(InfisicalSpiffeRefreshFixture.Json) != arm)
            throw new InvalidOperationException("fixture-arm-substitution");
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            lock (stateGate)
            {
                capability?.Dispose();
                capability = null;
            }
        }
        base.Dispose(disposing);
    }

    private sealed class PrivateContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal PrivateContent(byte[] bytes) : base(bytes) => this.bytes = bytes;
        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
            base.Dispose(disposing);
        }
    }
}
