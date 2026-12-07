using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// Coordinator transport alone is not evidence authentication. The trial checks
// host-pinned signatures. Protected capture is available ONLY through this private
// channel, never list-token inference or a retry of the original login.
internal sealed class InfisicalAuthenticationIssuanceSource(InfisicalLifecycleObservers channel,
    string identity, AuthenticationIssuanceKind kind = AuthenticationIssuanceKind.NativeProvider) : IAuthenticationIssuanceSource
{
    public string Identity => identity;
    public AuthenticationIssuanceKind Kind => kind;
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = [];
    private readonly HashSet<string> nonces = new(StringComparer.Ordinal);
    private sealed class Session(string hash)
    {
        internal string Hash { get; } = hash;
        internal int Stage;
        internal bool Busy, Failed, Closed, Released, Captured;
        internal (string RecoverEvent, string CensusHash)? Fence;
    }
    public async ValueTask<AuthenticationIssuancePacket> StepAsync(AuthenticationIssuanceRoot root,
        AuthenticationIssuanceStep step, SecretMaterial? capability, ReadOnlyMemory<byte> correlationKey,
        CancellationToken token)
    {
        AuthenticationIssuanceContract.Require(step is not (AuthenticationIssuanceStep.Close or
            AuthenticationIssuanceStep.Recover or AuthenticationIssuanceStep.Release));
        Session session;
        lock (gate)
        {
            string hash = AuthenticationIssuanceContract.Hash(root);
            if (step == AuthenticationIssuanceStep.Reserve)
                AuthenticationIssuanceContract.Require(root.Source == Identity && root.Kind == Kind &&
                    !sessions.ContainsKey(root.Id) && nonces.Add(root.Nonce) &&
                    sessions.TryAdd(root.Id, new(hash)), "missing-input");
            AuthenticationIssuanceContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                candidate.Hash == hash && !candidate.Busy && !candidate.Closed &&
                !candidate.Failed && candidate.Stage == (int)step &&
                (step == AuthenticationIssuanceStep.Arm ? correlationKey.Length == 32 : correlationKey.IsEmpty));
            session = candidate!; session.Busy = session.Failed = true;
            session.Stage++;
        }
        try
        {
            var packet = await channel.PostAsync<AuthenticationIssuancePacket>("authentication-issuance/step", w =>
            {
                w.WritePropertyName("root"); JsonSerializer.Serialize(w, root, AuthenticationIssuanceContract.Options);
                w.WriteNumber("step", (int)step);
                if (!correlationKey.IsEmpty) w.WriteBase64String("correlationKey", correlationKey.Span);
                if (capability is not null)
                    capability.Use(w, static (value, writer) => writer.WriteString("capability", value));
            }, token);
            lock (gate) session.Failed = false;
            return packet;
        }
        finally { lock (gate) session.Busy = false; }
    }
    public async ValueTask<AuthenticationIssuancePacket> RecoverAsync(AuthenticationIssuanceRoot root, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            string hash = AuthenticationIssuanceContract.Hash(root);
            AuthenticationIssuanceContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                candidate.Hash == hash && !candidate.Busy && !candidate.Closed, "cleanup-incomplete");
            session = candidate!;
            session.Busy = session.Failed = session.Closed = true;
        }
        try
        {
            var packet = await channel.PostAsync<AuthenticationIssuancePacket>("authentication-issuance/step", w =>
            {
                w.WritePropertyName("root"); JsonSerializer.Serialize(w, root, AuthenticationIssuanceContract.Options);
                w.WriteNumber("step", (int)AuthenticationIssuanceStep.Recover);
            }, token);
            if (AuthenticationIssuanceCensus.Releasable(root, packet))
            {
                var census = AuthenticationIssuanceCensus.From(packet);
                lock (gate) session.Fence = (census.RecoverEvent, census.Fingerprint());
            }
            lock (gate) session.Failed = false;
            return packet;
        }
        finally { lock (gate) session.Busy = false; }
    }
    public async ValueTask<AuthenticationIssuancePacket> ReleaseAsync(AuthenticationIssuanceRoot root,
        AuthenticationIssuanceRelease release, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            string hash = AuthenticationIssuanceContract.Hash(root);
            AuthenticationIssuanceContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                candidate.Hash == hash && !candidate.Busy && candidate.Closed && !candidate.Released &&
                candidate.Fence is { } fence && fence.RecoverEvent == release.RecoverEvent &&
                fence.CensusHash == release.CensusHash, "cleanup-incomplete");
            session = candidate!;
            session.Fence = null;
            session.Released = true;
            session.Busy = session.Failed = true;
        }
        try
        {
            var packet = await channel.PostAsync<AuthenticationIssuancePacket>("authentication-issuance/step", w =>
            {
                w.WritePropertyName("root"); JsonSerializer.Serialize(w, root, AuthenticationIssuanceContract.Options);
                w.WriteNumber("step", (int)AuthenticationIssuanceStep.Release);
                w.WriteString("recoverEvent", release.RecoverEvent);
                w.WriteString("censusHash", release.CensusHash);
            }, token);
            lock (gate) session.Failed = false;
            return packet;
        }
        finally { lock (gate) session.Busy = false; }
    }
    public async ValueTask<AuthenticationIssuanceCaptured> TakeCaptureAsync(AuthenticationIssuanceRoot root,
        string captureEvent, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            AuthenticationIssuanceContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                candidate.Hash == AuthenticationIssuanceContract.Hash(root) && !candidate.Busy &&
                !candidate.Closed && !candidate.Failed && !candidate.Captured && candidate.Stage == 4);
            session = candidate!; session.Busy = session.Failed = session.Captured = true;
        }
        try
        {
            var result = await channel.PostAsync<CaptureReply>("authentication-issuance/capture", w =>
            {
                w.WritePropertyName("root"); JsonSerializer.Serialize(w, root, AuthenticationIssuanceContract.Options);
                w.WriteString("captureEvent", captureEvent);
            }, token);
            try
            {
                AuthenticationIssuanceContract.Require(result.CaptureEvent == captureEvent &&
                    result.Material.Length is > 0 and <= 16384 &&
                    result.Material.All(b => b > 32 && b < 127));
                token.ThrowIfCancellationRequested();
                var captured = new AuthenticationIssuanceCaptured(result.CaptureEvent, SecretMaterial.FromUtf8(result.Material));
                lock (gate) session.Failed = false;
                return captured;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(result.Material);
            }
        }
        finally { lock (gate) session.Busy = false; }
    }
    private sealed record CaptureReply(string CaptureEvent, byte[] Material)
    {
        public override string ToString() => "[AuthenticationIssuanceCaptureReply]";
    }
}
