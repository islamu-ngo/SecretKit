using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// Closed capability client only. A native source service and independent
// qualification of its all-ingress fence are external prerequisites.
internal sealed class InfisicalPeriodicRenewalSource(InfisicalLifecycleObservers channel,
    string identity, PeriodicRenewalSourceKind kind = PeriodicRenewalSourceKind.NativeProvider)
    : IInfisicalPeriodicRenewalSource
{
    private readonly Dictionary<string, PeriodicRenewalRoot> roots = new(StringComparer.Ordinal);
    private readonly HashSet<string> calls = new(StringComparer.Ordinal);
    private readonly HashSet<string> closed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PeriodicRenewalStamp> fences = new(StringComparer.Ordinal);

    public ValueTask<PeriodicRenewalBinding> OpenAsync(PeriodicRenewalRoot root, SecretMaterial borrowed,
        SecretMaterial capability, CancellationToken token)
    {
        lock (roots)
        {
            PeriodicRenewalTrial.Require(root.SourceIdentity == identity && root.Source == kind &&
                root.ProviderVersion == NativeEnvironment.AdmittedRuntimeRelease && !roots.ContainsKey(root.Id) &&
                roots.Values.All(r => r.Nonce != root.Nonce), "missing-input");
            roots.Add(root.Id, root); // retained even if the Open reply is lost
            PeriodicRenewalTrial.Require(calls.Add(root.Id + "/open"));
        }
        return channel.PostAsync<PeriodicRenewalBinding>("periodic-renewal/open", w =>
        {
            Write(w, "root", root);
            Material(w, "borrowed", borrowed);
            Material(w, "capability", capability);
        }, token);
    }

    public ValueTask<PeriodicRenewalExpiry> ExpireAsync(PeriodicRenewalBinding binding, CancellationToken token) =>
        Post<PeriodicRenewalExpiry>(binding.Stamp.Root, "expire", w => Write(w, "binding", binding), token);
    public ValueTask<PeriodicRenewalArm> ArmAsync(PeriodicRenewalBinding binding, CancellationToken token) =>
        Post<PeriodicRenewalArm>(binding.Stamp.Root, "arm", w => Write(w, "binding", binding), token);
    public ValueTask<PeriodicRenewalArrival> AwaitBoundaryAsync(PeriodicRenewalArm arm, CancellationToken token) =>
        Post<PeriodicRenewalArrival>(arm.Stamp.Root, "boundary", w => Write(w, "arm", arm), token);
    public ValueTask<PeriodicRenewalSettlement> SettleAsync(PeriodicRenewalArm arm,
        PeriodicRenewalReceipt receipt, CancellationToken token) =>
        Post<PeriodicRenewalSettlement>(arm.Stamp.Root, "settle", w =>
        {
            Write(w, "arm", arm);
            Write(w, "receipt", receipt);
        }, token);
    public ValueTask<PeriodicRenewalDelivery> InspectDeliveryAsync(PeriodicRenewalArm arm,
        SecretMaterial actualSdkMaterial, CancellationToken token) =>
        Post<PeriodicRenewalDelivery>(arm.Stamp.Root, "delivery", w =>
        {
            Write(w, "arm", arm);
            Material(w, "actual", actualSdkMaterial);
        }, token);
    public async ValueTask<PeriodicRenewalRecovery> RecoverAsync(PeriodicRenewalRoot root, CancellationToken token)
    {
        var result = await Post<PeriodicRenewalRecovery>(root, "recover", w => Write(w, "root", root), token);
        PeriodicRenewalTrial.Require(result.Stamp.Root == root, "cleanup-incomplete");
        if (result.Releasable)
            lock (roots) fences.Add(root.Id, result.Stamp);
        return result;
    }

    public ValueTask<PeriodicRenewalCleanup> ReleaseAsync(PeriodicRenewalRelease release, CancellationToken token)
    {
        var stamp = release.Fence;
        lock (roots) PeriodicRenewalTrial.Require(fences.Remove(stamp.Root.Id, out var saved) && stamp == saved, "cleanup-incomplete");
        return Post<PeriodicRenewalCleanup>(stamp.Root, "release", w =>
        {
            Write(w, "fence", stamp);
            w.WriteString("censusHash", release.CensusHash);
        }, token);
    }

    private ValueTask<T> Post<T>(PeriodicRenewalRoot root, string method,
        Action<Utf8JsonWriter> fields, CancellationToken token) where T : notnull
    {
        lock (roots)
        {
            PeriodicRenewalTrial.Require(roots.TryGetValue(root.Id, out var registered) && registered == root &&
                (!closed.Contains(root.Id) || method == "release") && calls.Add(root.Id + "/" + method));
            if (method == "recover") closed.Add(root.Id);
        }
        return channel.PostAsync<T>("periodic-renewal/" + method, fields, token);
    }

    private static void Material(Utf8JsonWriter writer, string name, SecretMaterial material) =>
        material.Use((writer, name), static (value, state) => state.writer.WriteString(state.name, value));
    private static void Write<T>(Utf8JsonWriter writer, string name, T value)
    {
        writer.WritePropertyName(name);
        JsonSerializer.Serialize(writer, value, InfisicalLifecycleFamilies.Options);
    }
    public override string ToString() => "[InfisicalPeriodicRenewalSource]";
}
