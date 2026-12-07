using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// Closed private capability client. Service/infrastructure qualification remains
// external; this adapter neither executes vendor JSON nor adds management APIs.
internal sealed class InfisicalRotationMutationSource(InfisicalLifecycleObservers channel,
    string identity, RotationMaterialSource source = RotationMaterialSource.NativeProvider)
    : IInfisicalRotationMutationSource
{
    private readonly Dictionary<string, RotationMutationRoot> roots = new(StringComparer.Ordinal);
    private readonly HashSet<string> calls = new(StringComparer.Ordinal);
    private readonly HashSet<string> closed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RotationMutationStamp> fences = new(StringComparer.Ordinal);

    public ValueTask<RotationMutationBinding> OpenAsync(RotationMutationRoot root,
        RotationMaterialPacket baseline, SecretMaterial setupCapability, CancellationToken token)
    {
        lock (roots)
        {
            RotationMaterialTrial.Require(root.Material.SourceIdentity == identity && root.Material.Source == source &&
                root.Material.ProviderVersion == NativeEnvironment.AdmittedRuntimeRelease &&
                RotationMaterialTrial.Text(root.AttemptId) &&
                !roots.ContainsKey(root.Material.Id) &&
                roots.Values.All(r => r.AttemptId != root.AttemptId && r.Material.Nonce != root.Material.Nonce) &&
                root.Material.Profile == baseline.Profile && root.Material.Kind == baseline.Kind &&
                root.Material.Generation == baseline.Generation, "missing-input");
            roots.Add(root.Material.Id, root);
        }
        return Post<RotationMutationBinding>(root, "open", writer =>
        {
            Write(writer, "root", root);
            baseline.Write(writer, "baseline");
            char[] capability = setupCapability.ExportCharacters();
            try { writer.WriteString("setupCapability", capability); }
            finally { Array.Clear(capability); }
        }, token);
    }

    public ValueTask<RotationMutationArm> ArmAsync(RotationMutationBinding binding, CancellationToken token) =>
        Post<RotationMutationArm>(binding.Stamp.Root, "arm", w => Write(w, "binding", binding), token);

    public ValueTask<RotationMutationSettlement> SettleAsync(RotationMutationArm arm,
        RotationMutationReceipt receipt, CancellationToken token) =>
        Post<RotationMutationSettlement>(arm.Stamp.Root, "settle", w =>
        {
            Write(w, "arm", arm);
            Write(w, "receipt", receipt);
        }, token);

    public ValueTask<RotationMutationAuthentication> AuthenticateAsync(RotationMutationArm arm,
        RotationMaterialPacket actual, RotationMaterialPacket wrong, CancellationToken token) =>
        Post<RotationMutationAuthentication>(arm.Stamp.Root, "authenticate", w =>
        {
            Write(w, "arm", arm);
            actual.Write(w, "actual");
            wrong.Write(w, "wrong");
        }, token);

    public async ValueTask<RotationMutationRecovery> RecoverAsync(RotationMutationRoot root, CancellationToken token)
    {
        var result = await Post<RotationMutationRecovery>(root, "recover", w => Write(w, "root", root), token);
        RotationMaterialTrial.Require(result.Stamp.Root == root, "cleanup-incomplete");
        if (result.Releasable)
            lock (roots) fences.Add(root.Material.Id, result.Stamp);
        return result;
    }

    public ValueTask<RotationMutationCleanup> ReleaseAsync(RotationMutationRelease release, CancellationToken token)
    {
        var stamp = release.Fence;
        lock (roots) RotationMaterialTrial.Require(fences.Remove(stamp.Root.Material.Id, out var saved) && stamp == saved, "cleanup-incomplete");
        return Post<RotationMutationCleanup>(stamp.Root, "release", w =>
        {
            Write(w, "fence", stamp);
            w.WriteString("censusHash", release.CensusHash);
        }, token);
    }

    private ValueTask<T> Post<T>(RotationMutationRoot root, string method, Action<Utf8JsonWriter> fields,
        CancellationToken token) where T : notnull
    {
        lock (roots)
        {
            RotationMaterialTrial.Require(roots.TryGetValue(root.Material.Id, out var original) && original == root &&
                (!closed.Contains(root.Material.Id) || method == "release") && calls.Add(root.Material.Id + "/" + method));
            if (method == "recover") closed.Add(root.Material.Id);
        }
        return channel.PostAsync<T>("rotation-mutation/" + method, fields, token);
    }

    private static void Write<T>(Utf8JsonWriter writer, string name, T value)
    {
        writer.WritePropertyName(name);
        JsonSerializer.Serialize(writer, value, InfisicalLifecycleFamilies.Options);
    }
    public override string ToString() => "[InfisicalRotationMutationSource]";
}
