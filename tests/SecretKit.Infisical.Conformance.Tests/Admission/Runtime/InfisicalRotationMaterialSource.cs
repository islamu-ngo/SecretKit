using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Concrete client for the separately selected private source capability. It
// executes no vendor payload and exposes no new management surface. Native
// provisioning/observation still require an independently qualified service.
internal sealed class InfisicalRotationMaterialSource(InfisicalLifecycleObservers channel,
    string identity, RotationMaterialSource source = RotationMaterialSource.NativeProvider) : IInfisicalRotationMaterialSource
{
    private readonly Dictionary<string, RotationMaterialRoot> roots = new(StringComparer.Ordinal);
    private readonly HashSet<string> nonces = new(StringComparer.Ordinal);
    private readonly HashSet<string> calls = new(StringComparer.Ordinal);
    private readonly HashSet<string> recovering = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string RecoverEventId, string CensusHash)> fences = new(StringComparer.Ordinal);
    private readonly HashSet<string> closed = new(StringComparer.Ordinal);

    public async ValueTask<RotationMaterialBinding> OpenAsync(RotationMaterialRoot root,
        RotationMaterialPacket packet, SecretMaterial setupCapability, CancellationToken token)
    {
        lock (roots)
        {
            RotationMaterialTrial.Require(root.SourceIdentity == identity && root.Source == source &&
                root.ProviderVersion == NativeEnvironment.AdmittedRuntimeRelease && !roots.ContainsKey(root.Id) &&
                nonces.Add(root.Nonce) && root.Profile == packet.Profile &&
                root.Kind == packet.Kind && root.Generation == packet.Generation, "missing-input");
            roots.Add(root.Id, root); // Recovery survives a lost Open reply.
        }
        var result = await Post<RotationMaterialBinding>(root, "open", writer =>
        {
            Write(writer, "root", root);
            packet.Write(writer, "material");
            setupCapability.Use(writer, static (value, w) => w.WriteString("setupCapability", value));
        }, token);
        RotationMaterialTrial.Require(result.Stamp.Root == root);
        return result;
    }

    public ValueTask<RotationMaterialArm> ArmAsync(RotationMaterialBinding binding, CancellationToken token) =>
        Post<RotationMaterialArm>(binding.Stamp.Root, "arm", writer => Write(writer, "binding", binding), token);

    public ValueTask<RotationMaterialAuthentication> AuthenticateAsync(RotationMaterialArm arm,
        RotationMaterialPacket actual, RotationMaterialPacket wrong, CancellationToken token) =>
        Post<RotationMaterialAuthentication>(arm.Stamp.Root, "authenticate", writer =>
        {
            Write(writer, "arm", arm);
            actual.Write(writer, "actual");
            wrong.Write(writer, "wrong");
        }, token);

    public ValueTask<RotationMaterialWindow> CompleteAsync(RotationMaterialArm arm, SecretErrorCategory? status,
        CancellationToken token) => Post<RotationMaterialWindow>(arm.Stamp.Root, "complete", writer =>
        {
            Write(writer, "arm", arm);
            if (status is { } failureCategory) Write(writer, "status", failureCategory);
                else writer.WriteNull("status");
        }, token);

    public async ValueTask<RotationMaterialRecovery> RecoverAsync(RotationMaterialRoot root, CancellationToken token)
    {
        lock (roots)
        {
            RotationMaterialTrial.Require(roots.TryGetValue(root.Id, out var original) && original == root &&
                !closed.Contains(root.Id) && recovering.Add(root.Id), "cleanup-incomplete");
            fences.Remove(root.Id);
        }
        var result = await channel.PostAsync<RotationMaterialRecovery>("rotation-material/recover",
            writer => Write(writer, "root", root), token);
        RotationMaterialTrial.Require(result.Stamp is not null && result.Stamp.Root == root, "cleanup-incomplete");
        lock (roots)
        {
            if (result.Releasable)
                fences[root.Id] = (result.Stamp.EventId, RotationMaterialRelease.Fingerprint(result));
        }
        return result;
    }

    public ValueTask<RotationMaterialCleanup> ReleaseAsync(RotationMaterialRoot root,
        RotationMaterialRelease release, CancellationToken token)
    {
        RotationMaterialTrial.Require(release is not null, "cleanup-incomplete");
        lock (roots)
        {
            RotationMaterialTrial.Require(roots.TryGetValue(root.Id, out var original) && original == root &&
                !closed.Contains(root.Id) && recovering.Contains(root.Id) &&
                fences.TryGetValue(root.Id, out var fence) &&
                fence.RecoverEventId == release!.RecoverEventId &&
                fence.CensusHash == release.CensusHash, "cleanup-incomplete");
            // Single-use fence consumed unconditionally before dispatching destructive release.
            fences.Remove(root.Id);
            closed.Add(root.Id);
        }
        return channel.PostAsync<RotationMaterialCleanup>("rotation-material/release", writer =>
        {
            Write(writer, "root", root);
            writer.WriteString("recoverEventId", release!.RecoverEventId);
            writer.WriteString("censusHash", release.CensusHash);
        }, token);
    }

    private ValueTask<T> Post<T>(RotationMaterialRoot root, string method, Action<Utf8JsonWriter> fields,
        CancellationToken token) where T : notnull
    {
        lock (roots)
        {
            RotationMaterialTrial.Require(roots.TryGetValue(root.Id, out var original) && original == root &&
                !closed.Contains(root.Id) && !recovering.Contains(root.Id) && calls.Add(root.Id + "/" + method));
        }
        return channel.PostAsync<T>("rotation-material/" + method, fields, token);
    }

    private static void Write<T>(Utf8JsonWriter writer, string name, T value)
    {
        writer.WritePropertyName(name);
        JsonSerializer.Serialize(writer, value, InfisicalLifecycleFamilies.Options);
    }
    public override string ToString() => "[InfisicalRotationMaterialSource]";
}
