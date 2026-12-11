using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Interface facts retrieved separately through Tavily on 2026-10-14:
// https://infisical.com/docs/documentation/platform/identities/spiffe-auth
// https://infisical.com/docs/api-reference/endpoints/machine-identities/spiffe-auth/refresh-bundle
// HTTPS bundles are fetched on demand and cached; this endpoint forces a fetch.
// Static refresh and immediate retirement are NOT established by those contracts.
// This private service protocol is independently designed, not a vendor API.
internal enum SpiffeRefreshSourceKind { NativeProvider, ControlledFixture }

internal sealed record SpiffeRefreshRoot(
    [property: JsonRequired] string Id,
    [property: JsonRequired] string Nonce,
    [property: JsonRequired] string OrganizationId,
    [property: JsonRequired] string IdentityId,
    [property: JsonRequired] string Case,
    [property: JsonRequired] string Deployment,
    [property: JsonRequired] string SourceIdentity,
    [property: JsonRequired] SpiffeRefreshSourceKind Source,
    [property: JsonRequired] string ProviderRevision,
    [property: JsonRequired] string Operation,
    [property: JsonRequired] string Variant,
    [property: JsonRequired] string Scope)
{
    public override string ToString() => "[SpiffeRefreshRoot]";
}

internal sealed record SpiffeRefreshBinding(
    [property: JsonRequired] SpiffeRefreshRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string BaselineKey,
    [property: JsonRequired] string NewKey,
    [property: JsonRequired] string WrongKey,
    [property: JsonRequired] bool IndependentIssuer,
    [property: JsonRequired] bool IndependentCache,
    [property: JsonRequired] bool BorrowedPreserved)
{
    public override string ToString() => "[SpiffeRefreshBinding]";
}

internal sealed record SpiffeRefreshArm(
    [property: JsonRequired] SpiffeRefreshBinding Binding,
    [property: JsonRequired] string Window,
    [property: JsonRequired] string BundleRevision,
    [property: JsonRequired] bool ExclusiveIngress,
    [property: JsonRequired] bool ClockHeld,
    [property: JsonRequired] bool BaselineCachePreserved)
{
    public override string ToString() => "[SpiffeRefreshArm]";
}

internal sealed record SpiffeRefreshReceipt(
    [property: JsonRequired] DispatchEvidence Evidence,
    [property: JsonRequired] SecretErrorCategory? Status,
    [property: JsonRequired] bool Cancelled);

internal sealed record SpiffeRefreshSettlement(
    [property: JsonRequired] SpiffeRefreshArm Arm,
    [property: JsonRequired] SpiffeRefreshReceipt Receipt,
    [property: JsonRequired] int Requests,
    [property: JsonRequired] int Fetches,
    [property: JsonRequired] int CacheCommits,
    [property: JsonRequired] int ForeignRequests,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] bool Complete,
    [property: JsonRequired] bool OldKeyPresent,
    [property: JsonRequired] bool NewKeyPresent,
    [property: JsonRequired] bool WrongKeyPresent,
    [property: JsonRequired] bool BorrowedPreserved)
{
    public override string ToString() => "[SpiffeRefreshSettlement]";
}

internal sealed record SpiffeRefreshProofFacts(
    SpiffeRefreshArm? Arm,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string Phase,
    [property: JsonRequired] string Proof,
    [property: JsonRequired] bool Allowed,
    [property: JsonRequired] int IssuedTokens,
    [property: JsonRequired] bool Complete)
{
    public override string ToString() => "[SpiffeRefreshProofFacts]";
}

internal sealed record SpiffeRefreshRecovery(
    [property: JsonRequired] SpiffeRefreshRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string EventId,
    [property: JsonRequired] bool Armed,
    string? Window,
    [property: JsonRequired] int Requests,
    [property: JsonRequired] int Fetches,
    [property: JsonRequired] int CacheCommits,
    [property: JsonRequired] int ForeignRequests,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] string[] CachedKeys,
    [property: JsonRequired] int IssuedTokens,
    [property: JsonRequired] int Registrations)
{
    internal static bool Releasable(SpiffeRefreshRoot root, SpiffeRefreshRecovery recovery)
    {
        if (recovery is null || recovery.Root != root ||
            !InfisicalSpiffeRefreshSource.Text(recovery.Registration) ||
            !InfisicalSpiffeRefreshSource.Text(recovery.EventId) ||
            !recovery.OriginalTerminal || !recovery.ExcludesLateWork || !recovery.NoReplay ||
            !recovery.BorrowedPreserved || recovery.ForeignRequests != 0 || recovery.PendingWork != 0 ||
            recovery.Registrations != 1 || recovery.Requests is < 0 or > 1 ||
            recovery.Fetches < 0 || recovery.CacheCommits < 0 || recovery.IssuedTokens < 0 ||
            (recovery.Armed ? !InfisicalSpiffeRefreshSource.Text(recovery.Window) :
                recovery.Window is not null || recovery.Requests != 0 || recovery.Fetches != 0 || recovery.CacheCommits != 0) ||
            recovery.CachedKeys is null ||
            recovery.CachedKeys.Any(k => !InfisicalSpiffeRefreshSource.Text(k)) ||
            recovery.CachedKeys.Distinct(StringComparer.Ordinal).Count() != recovery.CachedKeys.Length)
            return false;
        return true;
    }

    internal string Fingerprint() => InfisicalSpiffeRefreshSource.Hash(this with
    {
        CachedKeys = CachedKeys.Order(StringComparer.Ordinal).ToArray()
    });

    public override string ToString() => "[SpiffeRefreshRecovery]";
}

internal sealed class SpiffeRefreshRelease
{
    internal string RecoverEvent { get; }
    internal string CensusHash { get; }
    private SpiffeRefreshRelease(string recoverEvent, string censusHash) =>
        (RecoverEvent, CensusHash) = (recoverEvent, censusHash);

    internal static SpiffeRefreshRelease Admit(
        SpiffeRefreshRoot root,
        SpiffeRefreshRecovery recovery,
        SpiffeRefreshBinding? binding,
        SpiffeRefreshArm? arm,
        DispatchEvidence? liveReceipt,
        SpiffeRefreshSettlement? settlement)
    {
        InfisicalSpiffeRefreshSource.Require(SpiffeRefreshRecovery.Releasable(root, recovery), "cleanup-incomplete");
        if (binding is not null)
            InfisicalSpiffeRefreshSource.Require(recovery.Registration == binding.Registration, "cleanup-incomplete");
        if (arm is not null)
            InfisicalSpiffeRefreshSource.Require(recovery.Armed && recovery.Window == arm.Window, "cleanup-incomplete");
        if (liveReceipt is null or DispatchEvidence.NotDispatched)
            InfisicalSpiffeRefreshSource.Require(recovery.Requests == 0 && recovery.Fetches == 0 && recovery.CacheCommits == 0,
                "cleanup-incomplete");
        else if (liveReceipt == DispatchEvidence.Rejected)
            InfisicalSpiffeRefreshSource.Require(recovery.Fetches == 0 && recovery.CacheCommits == 0, "cleanup-incomplete");
        else if (liveReceipt == DispatchEvidence.Applied)
            InfisicalSpiffeRefreshSource.Require(recovery.Requests == 1, "cleanup-incomplete");
        if (settlement is not null)
        {
            InfisicalSpiffeRefreshSource.Require(
                recovery.Requests == settlement.Requests &&
                recovery.Fetches == settlement.Fetches &&
                recovery.CacheCommits == settlement.CacheCommits &&
                recovery.ForeignRequests == settlement.ForeignRequests &&
                recovery.PendingWork == settlement.PendingWork, "cleanup-incomplete");
        }
        return new(recovery.EventId, recovery.Fingerprint());
    }

    public override string ToString() => "[SpiffeRefreshRelease]";
}

internal sealed record SpiffeRefreshCleanup(
    [property: JsonRequired] SpiffeRefreshRoot Root,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool OwnedAbsent,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] bool CopiesDestroyed,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingWork)
{
    public override string ToString() => "[SpiffeRefreshCleanup]";
}

internal interface IInfisicalSpiffeRefreshSource
{
    ValueTask<SpiffeRefreshBinding> OpenAsync(SpiffeRefreshRoot root, SecretMaterial capability, CancellationToken token);
    ValueTask<SpiffeRefreshArm> ArmAsync(SpiffeRefreshBinding binding, CancellationToken token);
    ValueTask<SpiffeRefreshSettlement> SettleAsync(SpiffeRefreshArm arm, SpiffeRefreshReceipt receipt, CancellationToken token);
    ValueTask<SpiffeRefreshProofFacts> ProofAsync(SpiffeRefreshBinding binding, SpiffeRefreshArm? arm,
        string phase, string proof, SecretMaterial jwt, CancellationToken token);
    ValueTask<SpiffeRefreshRecovery> RecoverAsync(SpiffeRefreshRoot root, CancellationToken token);
    ValueTask<SpiffeRefreshCleanup> ReleaseAsync(SpiffeRefreshRoot root, SpiffeRefreshRelease release, CancellationToken token);
}

// Concrete capability client; native all-ingress fencing and journal independence
// require separate service qualification. The transport remains host-owned.
internal sealed class InfisicalSpiffeRefreshSource(InfisicalLifecycleObservers channel,
    string identity, SpiffeRefreshSourceKind kind = SpiffeRefreshSourceKind.NativeProvider)
    : IInfisicalSpiffeRefreshSource
{
    private readonly Dictionary<string, SpiffeRefreshRoot> roots = new(StringComparer.Ordinal);
    private readonly HashSet<string> nonces = new(StringComparer.Ordinal);
    private readonly HashSet<string> calls = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string RecoverEvent, string CensusHash)> fences = new(StringComparer.Ordinal);
    private readonly HashSet<string> released = new(StringComparer.Ordinal);

    public ValueTask<SpiffeRefreshBinding> OpenAsync(SpiffeRefreshRoot root, SecretMaterial capability, CancellationToken token)
    {
        lock (roots)
        {
            Require(root.SourceIdentity == identity && root.Source == kind &&
                root.Operation == "i.management.ExternalIdentityAuthenticationOperations.RefreshSpiffeBundle" &&
                root.Variant == "input.organizationId-identityId" &&
                Text(root.ProviderRevision) && Text(root.Scope) && Text(root.Id) && Text(root.Nonce) &&
                root.Case is "selected-contract" or "independent-effect" or "denied-authority" or
                    "cancellation-boundary" or "lost-response-no-replay" &&
                !roots.ContainsKey(root.Id) && nonces.Add(root.Nonce) && roots.TryAdd(root.Id, root), "missing-input");
        }
        return Post<SpiffeRefreshBinding>(root, "open", w =>
        {
            Write(w, "root", root);
            capability.Use(w, static (value, writer) => writer.WriteString("capability", value));
        }, token);
    }

    public ValueTask<SpiffeRefreshArm> ArmAsync(SpiffeRefreshBinding binding, CancellationToken token) =>
        Post<SpiffeRefreshArm>(binding.Root, "arm", w => Write(w, "binding", binding), token);

    public ValueTask<SpiffeRefreshSettlement> SettleAsync(SpiffeRefreshArm arm, SpiffeRefreshReceipt receipt,
        CancellationToken token) => Post<SpiffeRefreshSettlement>(arm.Binding.Root, "settle", w =>
        {
            Write(w, "arm", arm);
            Write(w, "receipt", receipt);
        }, token);

    public ValueTask<SpiffeRefreshProofFacts> ProofAsync(SpiffeRefreshBinding binding, SpiffeRefreshArm? arm,
        string phase, string proof, SecretMaterial jwt, CancellationToken token) =>
        Post<SpiffeRefreshProofFacts>(binding.Root, phase + "-" + proof, w =>
        {
            Require(phase is "before" or "after" &&
                proof is "old" or "new" or "wrong-key" or "wrong-domain" or "wrong-audience");
            Write(w, "binding", binding);
            Write(w, "arm", arm);
            w.WriteString("phase", phase);
            w.WriteString("proof", proof);
            jwt.Use(w, static (value, writer) => writer.WriteString("jwt", value));
        }, token, "proof");

    public async ValueTask<SpiffeRefreshRecovery> RecoverAsync(SpiffeRefreshRoot root, CancellationToken token)
    {
        lock (roots)
        {
            Require(roots.TryGetValue(root.Id, out var registered) && registered == root &&
                !released.Contains(root.Id) && calls.Add(root.Id + "/recover"), "cleanup-incomplete");
            fences.Remove(root.Id);
        }
        var facts = await channel.PostAsync<SpiffeRefreshRecovery>("spiffe-refresh/recover",
            w => Write(w, "root", root), token);
        if (SpiffeRefreshRecovery.Releasable(root, facts))
        {
            lock (roots)
            {
                if (roots.TryGetValue(root.Id, out var registered) && registered == root && !released.Contains(root.Id))
                    fences[root.Id] = (facts.EventId, facts.Fingerprint());
            }
        }
        return facts;
    }

    public async ValueTask<SpiffeRefreshCleanup> ReleaseAsync(SpiffeRefreshRoot root,
        SpiffeRefreshRelease release, CancellationToken token)
    {
        lock (roots)
        {
            Require(roots.TryGetValue(root.Id, out var registered) && registered == root &&
                !released.Contains(root.Id) &&
                fences.Remove(root.Id, out var fence) &&
                fence.RecoverEvent == release.RecoverEvent &&
                fence.CensusHash == release.CensusHash &&
                calls.Add(root.Id + "/release"), "cleanup-incomplete");
            released.Add(root.Id); // single-use; never retry destructive release
        }
        try
        {
            return await channel.PostAsync<SpiffeRefreshCleanup>("spiffe-refresh/release", w =>
            {
                Write(w, "root", root);
                w.WriteString("recoverEvent", release.RecoverEvent);
                w.WriteString("censusHash", release.CensusHash);
            }, token);
        }
        finally
        {
            lock (roots)
            {
                roots.Remove(root.Id);
                fences.Remove(root.Id);
            }
        }
    }

    private ValueTask<T> Post<T>(SpiffeRefreshRoot root, string call, Action<Utf8JsonWriter> fields,
        CancellationToken token, string? route = null) where T : notnull
    {
        lock (roots)
        {
            Require(roots.TryGetValue(root.Id, out var registered) && registered == root &&
                !released.Contains(root.Id) && !calls.Contains(root.Id + "/recover") &&
                calls.Add(root.Id + "/" + call));
        }
        return channel.PostAsync<T>("spiffe-refresh/" + (route ?? call), fields, token);
    }

    private static void Write<T>(Utf8JsonWriter w, string name, T value)
    {
        w.WritePropertyName(name);
        JsonSerializer.Serialize(w, value, InfisicalLifecycleFamilies.Options);
    }

    internal static bool Text(string? value) => value is { Length: > 0 and <= 2048 } &&
        !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);

    internal static string Hash<T>(T value)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, InfisicalLifecycleFamilies.Options);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static void Require(bool condition, string reason = "effect-mismatch")
    {
        if (!condition) throw new NativeCaseFailureException(reason);
    }

    public override string ToString() => "[InfisicalSpiffeRefreshSource]";
}

internal sealed record SpiffeRefreshInput(InfisicalLifecycleObservers.Settings Observer, string Deployment,
    string Capability, SpiffeRefreshSourceKind Source, string ProviderRevision, string BundleEndpoint, string CaCertificate,
    string TrustDomain, string SpiffeId, string Audience, string OldJwt, string NewJwt,
    string WrongKeyJwt, string WrongDomainJwt, string WrongAudienceJwt)
{
    internal static SpiffeRefreshInput? FromInputs(NativeEnvironment environment)
    {
        JsonElement family = environment.RequireFamilyInput("ExternalIdentityAuthentication");
        if (!family.TryGetProperty("spiffeRefresh", out var selected)) return null;
        try
        {
            NativeRunProtocol.RejectDuplicates(selected);
            var input = selected.Deserialize<SpiffeRefreshInput>(InfisicalLifecycleFamilies.Options);
            InfisicalSpiffeRefreshSource.Require(input is not null, "missing-input");
            input!.Validate();
            return input;
        }
        catch (Exception e) when (e is JsonException or ArgumentException or InvalidOperationException)
        { throw new NativeCaseFailureException("missing-input"); }
    }
    internal void Validate()
    {
        InfisicalSpiffeRefreshSource.Require(Enum.IsDefined(Source) &&
            new[] { Deployment, Capability, ProviderRevision, CaCertificate, TrustDomain, SpiffeId, Audience, OldJwt, NewJwt,
                WrongKeyJwt, WrongDomainJwt, WrongAudienceJwt }.All(s => !string.IsNullOrWhiteSpace(s)) &&
            new[] { OldJwt, NewJwt, WrongKeyJwt, WrongDomainJwt, WrongAudienceJwt }.Distinct().Count() == 5 &&
            Uri.TryCreate(BundleEndpoint, UriKind.Absolute, out var endpoint) && endpoint.Scheme == "https" &&
            endpoint.UserInfo.Length == 0 && endpoint.Fragment.Length == 0 &&
            Uri.TryCreate(SpiffeId, UriKind.Absolute, out var id) && id.Scheme == "spiffe" &&
            id.Host == TrustDomain, "missing-input");
        _ = new InfisicalLifecycleObservers(Observer); // validate before ownership
    }
    internal string Jwt(string proof) => proof switch
    {
        "old" => OldJwt,
        "new" => NewJwt,
        "wrong-key" => WrongKeyJwt,
        "wrong-domain" => WrongDomainJwt,
        "wrong-audience" => WrongAudienceJwt,
        _ => throw new NativeCaseFailureException("missing-input")
    };
    public override string ToString() => "[SpiffeRefreshInput]";
}
