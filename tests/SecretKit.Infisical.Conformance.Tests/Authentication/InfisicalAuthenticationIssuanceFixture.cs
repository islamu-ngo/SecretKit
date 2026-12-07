using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Test-only fixture. Its seven journal writers own distinct keys. The coordinator
// below transports their signed output; it cannot sign with any writer's key.
// Lock ordering: fixture.gate -> server.state (never reverse; never await under gate).
internal sealed class InfisicalAuthenticationIssuanceFixture : IAsyncDisposable
{
    private readonly object gate = new();
    private readonly Dictionary<AuthenticationIssuanceJournal, Writer> writers =
        Enum.GetValues<AuthenticationIssuanceJournal>().ToDictionary(j => j, j => new Writer(j));
    private readonly Coordinator coordinator;
    private readonly List<byte[]> ownedBuffers = [];
    private AuthenticationIssuanceResource[] enrolled = [];
    private byte[]? key;
    private byte[]? captured;
    private string witness = "";
    private string captureEvent = "";
    private string issuerEvent = "";
    private bool faultReached;
    private bool closed;
    private int capturesTaken;
    private bool borrowedExists = true;
    private int recoveries;
    private int releases;
    private int releaseRequests;
    private int destructiveCleanupEntries;
    private (string RootHash, string RecoverEvent, string CensusHash, int Logins)? grant;
    private string recoveredEvent = "";
    private string recoveredCensusHash = "";
    internal InfisicalAuthenticationIssuanceServer Server { get; }
    internal string Fault { get; set; } = "";
    internal string SecondaryFault { get; set; } = "";
    internal bool FaultReached { get { lock (gate) return faultReached; } }
    internal bool Closed { get { lock (gate) return closed; } }
    internal int CapturesTaken { get { lock (gate) return capturesTaken; } }
    internal bool BorrowedExists { get { lock (gate) return borrowedExists; } }
    internal int Recoveries { get { lock (gate) return recoveries; } }
    internal int Releases { get { lock (gate) return releases; } }
    internal int ReleaseRequests { get { lock (gate) return releaseRequests; } }
    internal int DestructiveCleanupEntries { get { lock (gate) return destructiveCleanupEntries; } }
    internal bool HasRecoveryGrant { get { lock (gate) return grant is not null; } }
    internal string RecoveredEvent { get { lock (gate) return recoveredEvent; } }
    internal string RecoveredCensusHash { get { lock (gate) return recoveredCensusHash; } }
    internal Action? OnRecovered { get; set; }
    internal HttpMessageHandler Transport => coordinator;
    internal TaskCompletionSource DrainEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource DrainRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal InfisicalAuthenticationIssuanceSource Source { get; }

    internal InfisicalAuthenticationIssuanceFixture(bool tls = false)
    {
        Server = new(tls) { Exists = false };
        coordinator = new(this);
        Source = new(new(new(new Uri("https://issuance.invalid/"), "private-channel", "capture-coordinator", 15),
            coordinator, length => { var bytes = new byte[length]; TrackBuffer(bytes); return bytes; }),
            "capture-coordinator", AuthenticationIssuanceKind.ControlledFixture);
    }

    internal bool AllOwnedBuffersZeroed()
    {
        lock (gate) return ownedBuffers.All(b => b.All(value => value == 0));
    }

    internal void RecordBorrowedDamage()
    {
        lock (gate) borrowedExists = false;
    }

    private void TrackBuffer(byte[] bytes)
    {
        lock (gate) ownedBuffers.Add(bytes);
    }

    internal AuthenticationIssuanceRoot Root(string variant = "organizationSlug.omitted", bool proof = false,
        string boundary = "lost-response-no-replay") => new(Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N"),
        Server.Origin.AbsoluteUri, proof ? InfisicalProofAuthenticationEffects.Operation :
            InfisicalUniversalAuthenticationEffects.Operation, proof ? InfisicalProofAuthenticationEffects.Member :
            InfisicalUniversalAuthenticationEffects.Member, variant, boundary, "local", Source.Identity, Source.Kind,
        new("owned-local", "epoch-one", "controlled-only-v1", writers.Values.Select(w => w.Pin).ToArray()),
        InfisicalAuthenticationIssuanceServer.Organization, InfisicalAuthenticationIssuanceServer.Identity,
        proof ? Method(variant) : "universal-auth", "observer", "project", "dev", "/", "ALLOWED", "DENIED",
        new(600, variant == "maximumTTL.zero" ? 0 : 1200, 0, 0));

    internal static string Method(string variant) => variant switch
    {
        "proof.AliCloud" => "alicloud-auth",
        "proof.Azure" => "azure-auth",
        "proof.Gcp" => "gcp-auth",
        "proof.Kubernetes" => "kubernetes-auth",
        "proof.Oidc" => "oidc-auth",
        "proof.Spiffe.JWT-SVID" => "spiffe-auth",
        "proof.Ldap" => "ldap-auth",
        "proof.TlsCertificate.host-mtls" => "tls-cert-auth",
        _ when variant.StartsWith("proof.Aws.", StringComparison.Ordinal) => "aws-auth",
        _ when variant.StartsWith("proof.Oci.", StringComparison.Ordinal) => "oci-auth",
        _ => "jwt-auth"
    };

    internal NativeEnvironment Environment() => NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
    {
        origin = Server.Origin.AbsoluteUri,
        allowLoopbackDevelopmentHttp = true,
        setup = "setup",
        runtime = "runtime",
        denied = "denied",
        administrative = "administrative",
        observer = "observer",
        families = new { }
    }, new JsonSerializerOptions(NativeRunProtocol.JsonOptions) { IgnoreReadOnlyProperties = false }));

    private async ValueTask<AuthenticationIssuancePacket?> StepAsync(AuthenticationIssuanceRoot root,
        AuthenticationIssuanceStep step, JsonElement command, CancellationToken token)
    {
        if (step == AuthenticationIssuanceStep.Recover)
            return await RecoverStepAsync(root, token);
        if (step == AuthenticationIssuanceStep.Release)
            return ReleaseStep(root, command);

        if (step == AuthenticationIssuanceStep.Settle)
        {
            Server.FenceIssuance();
            await Server.DrainAsync(token);
        }

        lock (gate)
        {
            if (step == AuthenticationIssuanceStep.Reserve)
            {
                if (command.GetProperty("capability").GetString() != "owned-capability" || Server.Exists)
                    throw new NativeCaseFailureException("observer-unavailable");
                enrolled = Enum.GetValues<AuthenticationIssuanceResourceKind>().Select(k =>
                    new AuthenticationIssuanceResource(k, root.Id + "/" + k, root.Id, root.Nonce)).ToArray();
            }
            if (step == AuthenticationIssuanceStep.Open)
            {
                Server.Exists = true;
                Server.MaximumTtl = checked((int)root.Policy.MaximumTtl);
                if (HitLocked("lost-open")) throw new HttpRequestException("fixture-open-loss");
                if (HitLocked("cancel-open")) throw new OperationCanceledException(token);
            }
            if (step == AuthenticationIssuanceStep.Arm)
            {
                key = command.GetProperty("correlationKey").GetBytesFromBase64();
                ownedBuffers.Add(key);
                Server.Issued = () =>
                {
                    lock (gate)
                    {
                        if (closed || key is null) return;
                        byte[] bytes = Encoding.UTF8.GetBytes(Server.Credential);
                        ownedBuffers.Add(bytes);
                        captured = bytes;
                        witness = IndependentWitness(root, key, bytes);
                    }
                };
                while (Server.Reads.TryDequeue(out _)) { }
            }

            var snap = Server.Snapshot();
            var remaining = step == AuthenticationIssuanceStep.Reserve ?
                Array.Empty<AuthenticationIssuanceResource>() : enrolled;
            var owner = new AuthenticationIssuanceOwner(HeaderLocked(root, step, AuthenticationIssuanceJournal.Ownership),
                !HitAtLocked("collision", step, AuthenticationIssuanceStep.Reserve),
                !HitAtLocked("enrollment", step, AuthenticationIssuanceStep.Reserve), true,
                step >= AuthenticationIssuanceStep.Arm, step >= AuthenticationIssuanceStep.Arm,
                true, false,
                HitAtLocked("pending-issuer", step, AuthenticationIssuanceStep.Settle) ? 1 : 0,
                HitAtLocked("pending-capture", step, AuthenticationIssuanceStep.Settle) ? 1 : 0,
                HitAtLocked("pending-delivery", step, AuthenticationIssuanceStep.Settle) ? 1 : 0,
                1,
                HitAtLocked("wrong-nonce", step, AuthenticationIssuanceStep.Settle) ?
                    enrolled.Select(e => e with { Nonce = "other" }).ToArray() : enrolled,
                remaining,
                BorrowedLocked(),
                []);
            var packet = new AuthenticationIssuancePacket(SignLocked(owner, AuthenticationIssuanceJournal.Ownership),
                [], [], [], [], [], [], []);
            if (step == AuthenticationIssuanceStep.Settle)
            {
                var ingress = new AuthenticationIssuanceIngress(HeaderLocked(root, step, AuthenticationIssuanceJournal.Ingress),
                    snap.RequestId, snap.SelectedIdentity, snap.Method,
                    "/api/v1/auth/" + snap.Method + "/login", snap.Apply);
                var issued = new AuthenticationIssuanceIssuer(HeaderLocked(root, step, AuthenticationIssuanceJournal.Issuer),
                    snap.RequestId, snap.RequestId.Length == 0 ? "" : ingress.Header.Event,
                    snap.RequestId.Length == 0 ? root.Identity : snap.SelectedIdentity,
                    snap.RequestId.Length == 0 ? root.Method : snap.Method,
                    HitLocked("partial") ? AuthenticationIssuanceDisposition.Partial : snap.Applied ?
                        AuthenticationIssuanceDisposition.Applied : AuthenticationIssuanceDisposition.NonApplied,
                    snap.Applied ? InfisicalAuthenticationIssuanceServer.Metadata : "", snap.Applied ? witness : "",
                    "issuer-state-one");
                issuerEvent = issued.Header.Event;
                if (HitLocked("wrong-identity")) issued = issued with { Identity = "other-identity" };
                if (HitLocked("wrong-method")) issued = issued with { Method = "other-auth" };
                if (HitLocked("wrong-request")) issued = issued with { Request = "another-original" };
                if (HitLocked("wrong-ingress")) issued = issued with { IngressEvent = "another-ingress" };
                bool responseDelivered = snap.RequestId.Length > 0 && !snap.HoldResponse && !snap.HoldHeaders;
                var delivery = new AuthenticationIssuanceDelivery(HeaderLocked(root, step, AuthenticationIssuanceJournal.Delivery),
                    snap.RequestId, issuerEvent, true,
                    responseDelivered || HitLocked("contradictory-delivery"));
                packet = packet with
                {
                    Ingress = snap.RequestId.Length == 0 ? [] : [SignLocked(ingress, AuthenticationIssuanceJournal.Ingress)],
                    Issuers = [SignLocked(issued, AuthenticationIssuanceJournal.Issuer)],
                    Deliveries = [SignLocked(delivery, AuthenticationIssuanceJournal.Delivery)]
                };
                if (snap.Applied)
                {
                    var metadata = new AuthenticationIssuanceMetadata(HeaderLocked(root, step, AuthenticationIssuanceJournal.Metadata),
                        snap.RequestId, issuerEvent, snap.SelectedIdentity, snap.Method,
                        InfisicalAuthenticationIssuanceServer.Metadata, witness, "issuer-state-one",
                        new(600, snap.MaximumTtl, 0, 0), true);
                    if (HitLocked("wrong-metadata")) metadata = metadata with { MetadataId = Guid.NewGuid().ToString() };
                    if (HitLocked("wrong-policy")) metadata = metadata with { Policy = new(1, 1200, 0, 0) };
                    if (HitLocked("wrong-state")) metadata = metadata with { StateRevision = "unrelated-state" };
                    var capture = new AuthenticationIssuanceCapture(HeaderLocked(root, step, AuthenticationIssuanceJournal.Capture),
                        snap.RequestId, issuerEvent, snap.SelectedIdentity, snap.Method,
                        InfisicalAuthenticationIssuanceServer.Metadata, witness, "issuer-state-one", true);
                    captureEvent = capture.Header.Event;
                    if (HitLocked("wrong-capture")) capture = capture with { IssuerEvent = "another-issuance" };
                    packet = packet with
                    {
                        Metadata = [SignLocked(metadata, AuthenticationIssuanceJournal.Metadata)],
                        Captures = HitLocked("omitted-capture") ? [] : [SignLocked(capture, AuthenticationIssuanceJournal.Capture)]
                    };
                }
                if (HitLocked("contradictory-issuer")) packet = packet with { Issuers = [.. packet.Issuers, packet.Issuers[0]] };
            }
            if (step == AuthenticationIssuanceStep.Access)
            {
                var reads = new List<AuthenticationIssuanceSigned<AuthenticationIssuanceAccess>>();
                byte[] canaryBytes = Encoding.UTF8.GetBytes("owned-material");
                try
                {
                    while (Server.Reads.TryDequeue(out var read))
                    {
                        bool observer = read.Credential == "observer", authentic = observer || read.Credential == Server.Credential;
                        string credWitness = "";
                        if (!observer)
                        {
                            byte[] readBytes = Encoding.UTF8.GetBytes(read.Credential);
                            try { credWitness = IndependentWitness(root, key!, readBytes); }
                            finally { CryptographicOperations.ZeroMemory(readBytes); }
                        }
                        var access = new AuthenticationIssuanceAccess(HeaderLocked(root, step, AuthenticationIssuanceJournal.Access),
                            read.Request, issuerEvent, observer ? "observer" : authentic ? snap.SelectedIdentity : "",
                            credWitness, read.Key, authentic, read.Allowed,
                            read.Allowed ? IndependentWitness(root, key!, canaryBytes, "canary") : "");
                        if (HitLocked("wrong-access")) access = access with { Authenticated = !authentic };
                        reads.Add(SignLocked(access, AuthenticationIssuanceJournal.Access));
                    }
                }
                finally { CryptographicOperations.ZeroMemory(canaryBytes); }
                packet = packet with { Access = reads.ToArray() };
            }
            packet = ApplySealsLocked(root, step, packet,
                pendingCaptureSeal: HitAtLocked("pending-seal", step, AuthenticationIssuanceStep.Settle));
            if (HitAtLocked("missing-seal", step, AuthenticationIssuanceStep.Settle))
                packet = packet with { Seals = packet.Seals[..^1] };
            if (HitAtLocked("tampered-content", step, AuthenticationIssuanceStep.Settle))
                packet = packet with
                {
                    Issuers = [packet.Issuers[0] with
                    { Content = packet.Issuers[0].Content with { StateRevision = "unsigned-change" } }]
                };
            return packet;
        }
    }

    private async ValueTask<AuthenticationIssuancePacket> RecoverStepAsync(AuthenticationIssuanceRoot root,
        CancellationToken token)
    {
        Server.FenceIssuance();
        bool waitDrain;
        lock (gate) waitDrain = HitLocked("drain-barrier");
        if (waitDrain)
        {
            DrainEntered.TrySetResult();
            await DrainRelease.Task.WaitAsync(token);
        }
        await Server.DrainAsync(token);

        AuthenticationIssuancePacket packet;
        lock (gate)
        {
            recoveries++;
            var snap = Server.Snapshot();
            packet = BuildRecoverPacketLocked(root, snap);
            bool badSignature = HitLocked("recover-bad-signature");
            bool tampered = HitLocked("recover-tampered-content");
            if (tampered)
            {
                packet = packet with
                {
                    Issuers = [packet.Issuers[0] with
                    { Content = packet.Issuers[0].Content with { StateRevision = "unsigned-recover-change" } }]
                };
            }
            if (!badSignature && !tampered && AuthenticationIssuanceCensus.Releasable(root, packet))
            {
                var census = AuthenticationIssuanceCensus.From(packet);
                string fp = census.Fingerprint();
                grant = (AuthenticationIssuanceContract.Hash(root), census.RecoverEvent, fp, snap.Logins);
                recoveredEvent = census.RecoverEvent;
                recoveredCensusHash = fp;
            }
            else
            {
                grant = null;
            }
        }
        OnRecovered?.Invoke();
        return packet;
    }

    private AuthenticationIssuancePacket? ReleaseStep(AuthenticationIssuanceRoot root, JsonElement command)
    {
        lock (gate)
        {
            if (HitLocked("lost-release")) throw new HttpRequestException("fixture-release-loss");
            releaseRequests++;
            var active = grant;
            grant = null; // One-shot grant: consumed on first Release attempt regardless of outcome.
            if (!command.TryGetProperty("recoverEvent", out var eventEl) || eventEl.ValueKind != JsonValueKind.String ||
                !command.TryGetProperty("censusHash", out var hashEl) || hashEl.ValueKind != JsonValueKind.String)
                return null;
            string? reqEvent = eventEl.GetString();
            string? reqHash = hashEl.GetString();
            string rootHash = AuthenticationIssuanceContract.Hash(root);
            if (active is null ||
                !string.Equals(active.Value.RootHash, rootHash, StringComparison.Ordinal) ||
                !string.Equals(active.Value.RecoverEvent, reqEvent, StringComparison.Ordinal) ||
                !string.Equals(active.Value.CensusHash, reqHash, StringComparison.Ordinal))
                return null;

            // CWE-367: re-measure live server and borrowed state atomically under lock before destructive removal.
            var freshSnap = Server.Snapshot();
            if (freshSnap.Logins != active.Value.Logins) return null;
            var freshPacket = BuildRecheckRecoverPacketLocked(root, freshSnap, reqEvent!);
            if (!AuthenticationIssuanceCensus.Releasable(root, freshPacket) ||
                !string.Equals(AuthenticationIssuanceCensus.From(freshPacket).Fingerprint(), reqHash, StringComparison.Ordinal))
                return null;

            releases++;
            destructiveCleanupEntries++;
            bool wasApplied = freshSnap.Applied;
            Server.Revoked = true;
            Server.Exists = false;
            Server.Issued = null;
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (captured is not null) CryptographicOperations.ZeroMemory(captured);
            closed = true;
            if (HitLocked("borrowed-cleanup")) borrowedExists = false;

            var owner = new AuthenticationIssuanceOwner(
                HeaderLocked(root, AuthenticationIssuanceStep.Release, AuthenticationIssuanceJournal.Ownership),
                true, true, true, key is not null, key is not null, true,
                !HitLocked("key-cleanup"),
                0, 0, 0,
                HitLocked("registration-cleanup") ? 1 : 0,
                enrolled,
                HitLocked("remaining-cleanup") ? enrolled : [],
                BorrowedLocked(),
                wasApplied && !HitLocked("missing-revocation") ? [InfisicalAuthenticationIssuanceServer.Metadata] : []);
            var packet = new AuthenticationIssuancePacket(SignLocked(owner, AuthenticationIssuanceJournal.Ownership),
                [], [], [], [], [], [], []);
            return ApplySealsLocked(root, AuthenticationIssuanceStep.Release, packet, pendingCaptureSeal: false);
        }
    }

    private AuthenticationIssuancePacket BuildRecoverPacketLocked(AuthenticationIssuanceRoot root,
        InfisicalAuthenticationIssuanceServer.ServerSnapshot snap)
    {
        const AuthenticationIssuanceStep step = AuthenticationIssuanceStep.Recover;
        bool hasIngress = snap.RequestId.Length > 0;
        bool emitApplied = snap.Applied && !HitLocked("recover-wrong-disposition");
        var remaining = HitLocked("recover-wrong-remaining") ? [] : (snap.Exists ? enrolled : []);
        var borrowed = HitLocked("recover-borrowed-damage") ? [] : BorrowedLocked();
        var owner = new AuthenticationIssuanceOwner(HeaderLocked(root, step, AuthenticationIssuanceJournal.Ownership),
            true, true, true, key is not null, key is not null,
            true, false,
            HitLocked("recover-pending-issuer") ? 1 : 0,
            HitLocked("recover-pending-capture") ? 1 : 0,
            HitLocked("recover-pending-delivery") ? 1 : 0,
            1, enrolled, remaining, borrowed, []);

        AuthenticationIssuanceIngress? ingress = hasIngress
            ? new(HeaderLocked(root, step, AuthenticationIssuanceJournal.Ingress),
                snap.RequestId, snap.SelectedIdentity, snap.Method,
                "/api/v1/auth/" + snap.Method + "/login", snap.Apply)
            : null;
        string metadataId = emitApplied
            ? (HitLocked("recover-wrong-metadata") ? Guid.NewGuid().ToString("D") : InfisicalAuthenticationIssuanceServer.Metadata)
            : "";
        var disposition = HitLocked("recover-partial")
            ? AuthenticationIssuanceDisposition.Partial
            : emitApplied ? AuthenticationIssuanceDisposition.Applied : AuthenticationIssuanceDisposition.NonApplied;
        var issuer = new AuthenticationIssuanceIssuer(HeaderLocked(root, step, AuthenticationIssuanceJournal.Issuer),
            snap.RequestId, ingress?.Header.Event ?? "",
            hasIngress ? snap.SelectedIdentity : root.Identity,
            hasIngress ? snap.Method : root.Method,
            disposition,
            emitApplied ? metadataId : "",
            emitApplied ? witness : "",
            "issuer-state-one");
        bool responseDelivered = hasIngress && !snap.HoldResponse && !snap.HoldHeaders;
        if (HitLocked("recover-wrong-delivery")) responseDelivered = !responseDelivered;
        var delivery = new AuthenticationIssuanceDelivery(HeaderLocked(root, step, AuthenticationIssuanceJournal.Delivery),
            snap.RequestId, issuer.Header.Event, true, responseDelivered);

        var metadata = emitApplied
            ? new[] { SignLocked(new AuthenticationIssuanceMetadata(HeaderLocked(root, step, AuthenticationIssuanceJournal.Metadata),
                snap.RequestId, issuer.Header.Event, snap.SelectedIdentity, snap.Method,
                metadataId, witness, "issuer-state-one", new(600, snap.MaximumTtl, 0, 0), true),
                AuthenticationIssuanceJournal.Metadata) }
            : [];
        var captures = emitApplied && !HitLocked("recover-omitted-capture")
            ? new[] { SignLocked(new AuthenticationIssuanceCapture(HeaderLocked(root, step, AuthenticationIssuanceJournal.Capture),
                snap.RequestId, issuer.Header.Event, snap.SelectedIdentity, snap.Method,
                metadataId, witness, "issuer-state-one", true),
                AuthenticationIssuanceJournal.Capture) }
            : [];
        AuthenticationIssuanceSigned<AuthenticationIssuanceAccess>[] access = HitLocked("recover-unexpected-access")
            ? [SignLocked(new AuthenticationIssuanceAccess(HeaderLocked(root, step, AuthenticationIssuanceJournal.Access),
                Guid.NewGuid().ToString("N"), issuer.Header.Event, "observer", "", root.AllowedKey, true, true, ""),
                AuthenticationIssuanceJournal.Access)]
            : [];

        var packet = new AuthenticationIssuancePacket(
            SignLocked(owner, AuthenticationIssuanceJournal.Ownership),
            ingress is null ? [] : [SignLocked(ingress, AuthenticationIssuanceJournal.Ingress)],
            [SignLocked(issuer, AuthenticationIssuanceJournal.Issuer)],
            [SignLocked(delivery, AuthenticationIssuanceJournal.Delivery)],
            metadata, captures, access, []);
        return ApplySealsLocked(root, step, packet, pendingCaptureSeal: HitLocked("recover-pending-seal"));
    }

    private AuthenticationIssuancePacket BuildRecheckRecoverPacketLocked(AuthenticationIssuanceRoot root,
        InfisicalAuthenticationIssuanceServer.ServerSnapshot snap, string recoverEvent)
    {
        const AuthenticationIssuanceStep step = AuthenticationIssuanceStep.Recover;
        string rootHash = AuthenticationIssuanceContract.Hash(root);
        AuthenticationIssuanceHeader Synthetic(AuthenticationIssuanceJournal journal, string eventId) =>
            new(rootHash, journal, writers[journal].Pin.Writer, writers[journal].Pin.Channel,
                writers[journal].Pin.Schema, eventId, 0, step);
        bool hasIngress = snap.RequestId.Length > 0;
        var owner = new AuthenticationIssuanceOwner(Synthetic(AuthenticationIssuanceJournal.Ownership, recoverEvent),
            true, true, true, key is not null, key is not null, true, false,
            0, 0, 0, 1, enrolled, snap.Exists ? enrolled : [], BorrowedLocked(), []);
        AuthenticationIssuanceIngress? ingress = hasIngress
            ? new(Synthetic(AuthenticationIssuanceJournal.Ingress, "recheck-ingress"),
                snap.RequestId, snap.SelectedIdentity, snap.Method,
                "/api/v1/auth/" + snap.Method + "/login", snap.Apply)
            : null;
        string metadataId = snap.Applied ? InfisicalAuthenticationIssuanceServer.Metadata : "";
        var issuer = new AuthenticationIssuanceIssuer(Synthetic(AuthenticationIssuanceJournal.Issuer, "recheck-issuer"),
            snap.RequestId, ingress?.Header.Event ?? "",
            hasIngress ? snap.SelectedIdentity : root.Identity,
            hasIngress ? snap.Method : root.Method,
            snap.Applied ? AuthenticationIssuanceDisposition.Applied : AuthenticationIssuanceDisposition.NonApplied,
            metadataId, snap.Applied ? witness : "", "issuer-state-one");
        var delivery = new AuthenticationIssuanceDelivery(Synthetic(AuthenticationIssuanceJournal.Delivery, "recheck-delivery"),
            snap.RequestId, issuer.Header.Event, true, hasIngress && !snap.HoldResponse && !snap.HoldHeaders);
        AuthenticationIssuanceSigned<AuthenticationIssuanceMetadata>[] metadata = snap.Applied
            ? [new(new AuthenticationIssuanceMetadata(Synthetic(AuthenticationIssuanceJournal.Metadata, "recheck-metadata"),
                snap.RequestId, issuer.Header.Event, snap.SelectedIdentity, snap.Method,
                metadataId, witness, "issuer-state-one", new(600, snap.MaximumTtl, 0, 0), true), "")]
            : [];
        AuthenticationIssuanceSigned<AuthenticationIssuanceCapture>[] captures = snap.Applied
            ? [new(new AuthenticationIssuanceCapture(Synthetic(AuthenticationIssuanceJournal.Capture, "recheck-capture"),
                snap.RequestId, issuer.Header.Event, snap.SelectedIdentity, snap.Method,
                metadataId, witness, "issuer-state-one", true), "")]
            : [];
        var seals = Enum.GetValues<AuthenticationIssuanceJournal>().Select(j =>
            new AuthenticationIssuanceSigned<AuthenticationIssuanceSeal>(
                new(Synthetic(j, "recheck-seal-" + j), "", 0, true, 0), "")).ToArray();
        return new(new(owner, ""),
            ingress is null ? [] : [new(ingress, "")],
            [new(issuer, "")],
            [new(delivery, "")],
            metadata, captures, [], seals);
    }

    private AuthenticationIssuancePacket ApplySealsLocked(AuthenticationIssuanceRoot root, AuthenticationIssuanceStep step,
        AuthenticationIssuancePacket packet, bool pendingCaptureSeal)
    {
        var seals = new List<AuthenticationIssuanceSigned<AuthenticationIssuanceSeal>>(7);
        Seal([packet.Owner], AuthenticationIssuanceJournal.Ownership);
        Seal(packet.Ingress, AuthenticationIssuanceJournal.Ingress);
        Seal(packet.Issuers, AuthenticationIssuanceJournal.Issuer);
        Seal(packet.Deliveries, AuthenticationIssuanceJournal.Delivery);
        Seal(packet.Metadata, AuthenticationIssuanceJournal.Metadata);
        Seal(packet.Captures, AuthenticationIssuanceJournal.Capture);
        Seal(packet.Access, AuthenticationIssuanceJournal.Access);
        return packet with { Seals = seals.ToArray() };

        void Seal<T>(AuthenticationIssuanceSigned<T>[] entries, AuthenticationIssuanceJournal journal)
            where T : IAuthenticationIssuanceEvidence
        {
            var seal = new AuthenticationIssuanceSeal(HeaderLocked(root, step, journal),
                AuthenticationIssuanceContract.Hash(entries.Select(e => e.Content).ToArray()), entries.Length, true,
                pendingCaptureSeal && journal == AuthenticationIssuanceJournal.Capture ? 1 : 0);
            seals.Add(SignLocked(seal, journal));
        }
    }

    private AuthenticationIssuanceBorrowed[] BorrowedLocked() => borrowedExists
        ? [new("identity", "d1111111-1111-4111-8111-111111111111", "revision-one"),
           new("token", "e1111111-1111-4111-8111-111111111111", "revision-one")]
        : [];

    private AuthenticationIssuanceHeader HeaderLocked(AuthenticationIssuanceRoot root, AuthenticationIssuanceStep step,
        AuthenticationIssuanceJournal journal) => writers[journal].Header(root, step);

    private AuthenticationIssuanceSigned<T> SignLocked<T>(T content, AuthenticationIssuanceJournal journal)
        where T : IAuthenticationIssuanceEvidence => writers[journal].Sign(content);

    private bool HitLocked(string value)
    {
        if (Fault != value && SecondaryFault != value) return false;
        faultReached = true; return true;
    }

    private bool HitAtLocked(string value, AuthenticationIssuanceStep actual, AuthenticationIssuanceStep expected) =>
        actual == expected && HitLocked(value);

    private (string EventId, byte[] Material) TakeCapturePayload()
    {
        lock (gate)
        {
            capturesTaken++;
            if (HitLocked("lost-capture")) throw new HttpRequestException("fixture-capture-loss");
            bool wrong = HitLocked("wrong-credential");
            if (!wrong && captured is null) throw new NativeCaseFailureException("observer-unavailable");
            byte[] bytes = wrong
                ? Encoding.UTF8.GetBytes("different-credential")
                : (byte[])captured!.Clone();
            ownedBuffers.Add(bytes);
            return (captureEvent, bytes);
        }
    }

    private static string IndependentWitness(AuthenticationIssuanceRoot root, byte[] key, ReadOnlySpan<byte> material,
        string domain = "credential")
    {
        byte[] prefix = Encoding.UTF8.GetBytes(string.Join('\0', "secretkit-interrupted-issuance-v1",
            domain, root.Id, root.Nonce, root.Operation, root.Identity, root.Method, ""));
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
            hmac.AppendData(prefix);
            hmac.AppendData(material);
            Span<byte> digest = stackalloc byte[32];
            try
            {
                hmac.GetHashAndReset(digest);
                return Convert.ToBase64String(digest);
            }
            finally { CryptographicOperations.ZeroMemory(digest); }
        }
        finally { CryptographicOperations.ZeroMemory(prefix); }
    }

    private sealed class Writer(AuthenticationIssuanceJournal journal) : IDisposable
    {
        private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private long sequence;
        internal AuthenticationIssuancePin Pin => new(journal, journal + "-writer", journal + "-channel",
            "issuance-v1", Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
        internal AuthenticationIssuanceHeader Header(AuthenticationIssuanceRoot root, AuthenticationIssuanceStep step) =>
            new(AuthenticationIssuanceContract.Hash(root), journal, Pin.Writer, Pin.Channel, Pin.Schema,
                Guid.NewGuid().ToString("N"), ++sequence, step);
        internal AuthenticationIssuanceSigned<T> Sign<T>(T content) where T : IAuthenticationIssuanceEvidence
        {
            byte[] bytes = AuthenticationIssuanceContract.Bytes(content);
            try
            {
                return new(content, Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        public void Dispose() => key.Dispose();
    }

    private sealed class Coordinator(InfisicalAuthenticationIssuanceFixture fixture) : HttpMessageHandler
    {
        private readonly ECDsa unrelatedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Headers.Authorization?.Parameter != "private-channel") return new(HttpStatusCode.Forbidden);
            byte[] bytes = await request.Content!.ReadAsByteArrayAsync(token);
            fixture.TrackBuffer(bytes);
            try
            {
                using var document = JsonDocument.Parse(bytes);
                var command = document.RootElement;
                var root = command.GetProperty("root").Deserialize<AuthenticationIssuanceRoot>(AuthenticationIssuanceContract.Options)!;
                object facts;
                byte[]? capturedBytes = null;
                if (request.RequestUri!.AbsolutePath == "/authentication-issuance/step")
                {
                    var step = (AuthenticationIssuanceStep)command.GetProperty("step").GetInt32();
                    if (step == AuthenticationIssuanceStep.Close) return new(HttpStatusCode.Gone);
                    var packet = await fixture.StepAsync(root, step, command, token);
                    if (packet is null) return new(HttpStatusCode.Conflict);
                    bool corruptSig;
                    lock (fixture.gate)
                        corruptSig = fixture.HitAtLocked("bad-signature", step, AuthenticationIssuanceStep.Settle) ||
                            fixture.HitAtLocked("recover-bad-signature", step, AuthenticationIssuanceStep.Recover);
                    if (corruptSig)
                    {
                        var first = packet.Issuers[0];
                        byte[] content = AuthenticationIssuanceContract.Bytes(first.Content);
                        try
                        {
                            packet.Issuers[0] = first with
                            {
                                Signature = Convert.ToBase64String(unrelatedKey.SignData(
                                    content, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                            };
                        }
                        finally { CryptographicOperations.ZeroMemory(content); }
                    }
                    facts = packet;
                }
                else if (request.RequestUri.AbsolutePath == "/authentication-issuance/capture")
                {
                    (string eventId, capturedBytes) = fixture.TakeCapturePayload();
                    facts = new { captureEvent = eventId, material = capturedBytes };
                }
                else return new(HttpStatusCode.NotFound);
                try
                {
                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
                    {
                        schemaVersion = 1,
                        nonce = command.GetProperty("nonce").GetString(),
                        observerIdentity = "capture-coordinator",
                        observedAt = DateTimeOffset.UtcNow,
                        facts
                    }, AuthenticationIssuanceContract.Options);
                    fixture.TrackBuffer(payload);
                    return new(HttpStatusCode.OK) { Content = new ClearingContent(payload) };
                }
                finally { if (capturedBytes is not null) CryptographicOperations.ZeroMemory(capturedBytes); }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) unrelatedKey.Dispose();
            base.Dispose(disposing);
        }
    }

    private sealed class ClearingContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal ClearingContent(byte[] bytes) : base(bytes) => this.bytes = bytes;
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public async ValueTask DisposeAsync()
    {
        lock (gate)
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (captured is not null) CryptographicOperations.ZeroMemory(captured);
        }
        coordinator.Dispose();
        foreach (var writer in writers.Values) writer.Dispose();
        await Server.DisposeAsync();
    }
}
