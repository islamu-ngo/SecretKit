using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalAuthTemplatePermissionSource(InfisicalLifecycleObservers channel, string identity,
    MemberPermissionSourceKind kind = MemberPermissionSourceKind.NativeProvider) : IAuthTemplatePermissionSource
{
    public string Identity => identity;
    public MemberPermissionSourceKind Kind => kind;
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = [];
    private readonly HashSet<string> nonces = new(StringComparer.Ordinal);

    private sealed class Session(string hash)
    {
        internal string Hash { get; } = hash;
        internal int Stage;
        internal bool Busy, Failed, Recovering, Closed;
        internal (string RecoverHead, string CensusHash)? Fence;
    }

    public async ValueTask<AuthTemplatePermissionPacket> StepAsync(AuthTemplatePermissionRoot root, AuthTemplatePermissionStep step,
        SecretMaterial? capability, CancellationToken token)
    {
        AuthTemplatePermissionContract.Require(step is not (AuthTemplatePermissionStep.Close or AuthTemplatePermissionStep.Release),
            "cleanup-incomplete");
        Session session;
        lock (gate)
        {
            string hash = AuthTemplatePermissionContract.Hash(root);
            if (step == AuthTemplatePermissionStep.Reserve)
                AuthTemplatePermissionContract.Require(root.Source == Identity && root.Kind == Kind &&
                    nonces.Add(root.Nonce) && sessions.TryAdd(root.Id, new(hash)), "missing-input");
            AuthTemplatePermissionContract.Require(sessions.TryGetValue(root.Id, out var found) && found.Hash == hash &&
                !found.Closed && !found.Busy &&
                (step == AuthTemplatePermissionStep.Recover ? !found.Recovering :
                    !found.Recovering && !found.Failed && found.Stage == (int)step));
            session = found!;
            session.Busy = session.Failed = true;
            if (step == AuthTemplatePermissionStep.Recover)
            {
                session.Recovering = true;
                session.Fence = null;
            }
            else session.Stage++;
        }
        try
        {
            var json = await channel.PostAsync<JsonElement>("auth-template-permission/step", writer =>
            {
                writer.WritePropertyName("root");
                JsonSerializer.Serialize(writer, root, AuthTemplatePermissionContract.Options);
                writer.WriteNumber("step", (int)step);
                if (capability is not null)
                    capability.Use(writer, static (value, w) => w.WriteString("capability", value));
            }, token);
            var packet = Decode(json, step);
            lock (gate)
            {
                if (step == AuthTemplatePermissionStep.Recover &&
                    packet.Journals.Length == 8 &&
                    packet.Journals.Select(j => j.Content.Journal).Distinct().Count() == 8 &&
                    packet.Journals.All(j => j.Content.Terminal && j.Content.Fenced && j.Content.Pending == 0))
                {
                    string head = packet.Journals
                        .Single(j => j.Content.Journal == AuthTemplatePermissionJournal.Ownership).Content.Head;
                    session.Fence = (head, AuthTemplatePermissionRelease.Fingerprint(packet));
                }
                session.Failed = false;
            }
            return packet;
        }
        finally { lock (gate) session.Busy = false; }
    }

    public async ValueTask<AuthTemplatePermissionPacket> ReleaseAsync(AuthTemplatePermissionRoot root,
        AuthTemplatePermissionRelease release, CancellationToken token)
    {
        Session session;
        lock (gate)
        {
            string hash = AuthTemplatePermissionContract.Hash(root);
            AuthTemplatePermissionContract.Require(sessions.TryGetValue(root.Id, out var found) && found.Hash == hash &&
                !found.Closed && !found.Busy && found.Recovering && found.Fence is { } fence &&
                fence.RecoverHead == release.RecoverHead && fence.CensusHash == release.CensusHash,
                "cleanup-incomplete");
            session = found!;
            session.Fence = null;
            session.Closed = true;
            session.Busy = true;
        }
        try
        {
            var json = await channel.PostAsync<JsonElement>("auth-template-permission/release", writer =>
            {
                writer.WritePropertyName("root");
                JsonSerializer.Serialize(writer, root, AuthTemplatePermissionContract.Options);
                writer.WriteString("recoverHead", release.RecoverHead);
                writer.WriteString("censusHash", release.CensusHash);
            }, token);
            return Decode(json, AuthTemplatePermissionStep.Release);
        }
        finally
        {
            lock (gate)
            {
                session.Busy = false;
                sessions.Remove(root.Id);
            }
        }
    }

    private static AuthTemplatePermissionPacket Decode(JsonElement json, AuthTemplatePermissionStep step)
    {
        // The existing channel's 1 MiB budget remains unchanged. This bounded
        // profile rejects overflow rather than dropping any journal history.
        var actors = new List<AuthTemplatePermissionActor>();
        bool returned = false;
        try
        {
            AuthTemplatePermissionContract.Require(json.EnumerateObject().Select(p => p.Name).Order().SequenceEqual(new[] { "actors", "journals" }));
            var journals = json.GetProperty("journals").Deserialize<AuthTemplatePermissionSigned[]>(AuthTemplatePermissionContract.Options);
            foreach (var actor in json.GetProperty("actors").EnumerateArray())
            {
                AuthTemplatePermissionContract.Require(step == AuthTemplatePermissionStep.Open &&
                    actor.EnumerateObject().Select(p => p.Name).Order().SequenceEqual(new[] { "credential", "identity" }));
                var credential = actor.GetProperty("identity").Deserialize<AuthTemplatePermissionCredential>(AuthTemplatePermissionContract.Options);
                AuthTemplatePermissionContract.Require(credential is not null);
                actors.Add(new(credential!, actor.GetProperty("credential").GetBytesFromBase64()));
            }
            AuthTemplatePermissionContract.Require(journals is not null);
            returned = true;
            return new(journals!, actors.ToArray());
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException or KeyNotFoundException)
        { throw new NativeCaseFailureException("observer-unavailable"); }
        finally { if (!returned) foreach (var actor in actors) actor.Erase(); }
    }
}
