using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalAuditPermissionSource(InfisicalLifecycleObservers channel, string identity,
    MemberPermissionSourceKind kind = MemberPermissionSourceKind.NativeProvider) : IAuditPermissionSource
{
    public string Identity => identity;
    public MemberPermissionSourceKind Kind => kind;
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = [];
    private sealed class Session(string hash)
    {
        internal string Hash { get; } = hash;
        internal int Stage;
        internal bool Busy, Failed, Recovering, Closed;
    }
    public async ValueTask<AuditPermissionPacket> StepAsync(AuditPermissionRoot root, AuditPermissionStep step,
        SecretMaterial? capability, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            string hash = AuditPermissionContract.Hash(root);
            if (step == AuditPermissionStep.Reserve)
                AuditPermissionContract.Require(root.Source == Identity && root.Kind == Kind &&
                    sessions.TryAdd(root.Id, new(hash)), "missing-input");
            AuditPermissionContract.Require(sessions.TryGetValue(root.Id, out var candidate) &&
                candidate.Hash == hash && !candidate.Busy && !candidate.Closed &&
                Enum.IsDefined(step) && (step switch
                {
                    AuditPermissionStep.Recover => !candidate.Recovering,
                    AuditPermissionStep.Release => candidate.Recovering && !candidate.Failed,
                    _ => !candidate.Recovering && !candidate.Failed && candidate.Stage == (int)step
                }));
            session = candidate!;
            session.Busy = session.Failed = true;
            if (step == AuditPermissionStep.Recover) session.Recovering = true;
            else if (step == AuditPermissionStep.Release) session.Closed = true;
            else session.Stage++;
        }
        try
        {
            var json = await channel.PostAsync<JsonElement>("audit-permission/step", writer =>
            {
                writer.WritePropertyName("root"); JsonSerializer.Serialize(writer, root, AuditPermissionContract.Options);
                writer.WriteNumber("step", (int)step);
                if (capability is not null)
                {
                    char[] chars = capability.ExportCharacters();
                    try { writer.WriteString("capability", chars); } finally { Array.Clear(chars); }
                }
            }, token);
            var result = json.Deserialize<AuditPermissionPacket>(AuditPermissionContract.Options);
            AuditPermissionContract.Require(result is not null);
            lock (gate) session.Failed = false;
            return result!;
        }
        finally { lock (gate) session.Busy = false; }
    }
}
