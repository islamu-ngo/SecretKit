using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal enum BulkAuxiliarySourceKind { NativeProvider, ControlledFixture }

// Private capability, not a vendor JSON escape hatch. The string map is restricted
// to two interop annotations; neither key is assigned provider-specific meaning.
// Primary interface facts retrieved through Tavily on 2026-10-14:
// https://infisical.com/docs/api-reference/endpoints/secrets/create-many.md
// https://infisical.com/docs/api-reference/endpoints/secrets/update-many.md
// https://infisical.com/docs/api-reference/endpoints/secrets/delete-many
// These establish typed field vocabulary/defaults, nullable reminders and three
// batch modes. They do NOT establish native omission/replacement persistence,
// encryption-at-rest, interop annotation interpretation or approval semantics.
internal sealed record BulkAuxiliaryInput(NativeBulkEffects.BulkInput Bulk,
    BulkAuxiliaryRow[] Baseline, BulkAuxiliaryRow[] Expected, string ProviderRevision,
    string DeploymentId, string SourceProfile, string RootNonce, int TimeoutSeconds)
{
    public override string ToString() => "[BulkAuxiliaryInput]";
}

internal sealed record BulkAuxiliaryRoot(string Id, string CaseIdentity, string Origin,
    string ProjectId, string Environment, string Namespace, string Folder, string FolderId,
    string Method, string Shape, NativeIdentityRole Role, string ProviderRevision,
    string DeploymentId, string SourceProfile, string Nonce, BulkAuxiliarySourceKind Source)
{
    public override string ToString() => "[BulkAuxiliaryRoot]";
}

// Plaintext field bytes are independent storage reads, not the SDK response.
// Encrypted metadata carries a separate stored representation and authenticated
// decryption measurement. No key or ciphertext is included in a report.
internal sealed record BulkAuxiliaryMetadata(string Key, byte[] Plaintext, bool Encrypted,
    byte[] Stored, bool AuthenticatedDecryption)
{
    public override string ToString() => "[BulkAuxiliaryMetadata]";
}

internal sealed record BulkAuxiliaryRow(string Key, byte[] Material, byte[] Comment,
    BulkAuxiliaryMetadata[] Metadata, string[] TagIds, Dictionary<string, string> CreationMetadata,
    bool? SkipMultilineEncoding, byte[]? ReminderNote, double? ReminderRepeatDays, int Version)
{
    internal void Erase()
    {
        CryptographicOperations.ZeroMemory(Material);
        CryptographicOperations.ZeroMemory(Comment);
        if (ReminderNote is not null) CryptographicOperations.ZeroMemory(ReminderNote);
        foreach (var field in Metadata)
        {
            CryptographicOperations.ZeroMemory(field.Plaintext);
            CryptographicOperations.ZeroMemory(field.Stored);
        }
    }
    public override string ToString() => "[BulkAuxiliaryRow]";
}

internal sealed record BulkAuxiliaryBinding(
    [property: JsonRequired] BulkAuxiliaryRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string SourceIdentity,
    [property: JsonRequired] string ClockAuthority,
    [property: JsonRequired] string ClockEpoch,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] bool NamespaceCollisionCheckedBeforeSetup,
    [property: JsonRequired] bool RootInitiallyAbsent,
    [property: JsonRequired] bool ProtectedStorageQualified,
    [property: JsonRequired] bool OriginalCaptureArmed,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] BulkAuxiliaryRow[] Baseline)
{
    public override string ToString() => "[BulkAuxiliaryBinding]";
}

internal sealed record BulkAuxiliaryFence(
    [property: JsonRequired] BulkAuxiliaryRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string EventId,
    [property: JsonRequired] string? RequestId,
    [property: JsonRequired] int OriginalRequests,
    [property: JsonRequired] int CommittedRows,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] DispatchEvidence Receipt,
    [property: JsonRequired] bool ExactOriginalScopeIdentityMethodShape,
    [property: JsonRequired] bool Settled,
    [property: JsonRequired] bool LateWorkExcluded,
    [property: JsonRequired] bool NoReplay)
{
    public override string ToString() => "[BulkAuxiliaryFence]";
}

internal sealed record BulkAuxiliarySnapshot(
    [property: JsonRequired] BulkAuxiliaryRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string FenceEvent,
    [property: JsonRequired] string EventId,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] bool FullBatchMappedBackendInventory,
    [property: JsonRequired] bool IndependentProtectedStorageRead,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] BulkAuxiliaryRow[] Rows)
{
    public override string ToString() => "[BulkAuxiliarySnapshot]";
}

internal sealed record BulkAuxiliaryRecovery(
    [property: JsonRequired] BulkAuxiliaryRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string EventId,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] bool OriginalSettled,
    [property: JsonRequired] bool LateWorkExcluded,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] int OriginalRequests,
    [property: JsonRequired] int CommittedRows,
    [property: JsonRequired] string? RequestId,
    [property: JsonRequired] bool RootPresent,
    [property: JsonRequired] string[] OwnedKeys,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingDeliveries,
    [property: JsonRequired] int PendingWork)
{
    internal static bool Releasable(BulkAuxiliaryRoot root, BulkAuxiliaryRecovery recovery)
    {
        if (recovery is null || recovery.Root != root ||
            !BulkAuxiliaryContract.Text(recovery.Registration) ||
            !BulkAuxiliaryContract.Text(recovery.EventId) ||
            recovery.Sequence < 0 || recovery.At == default || recovery.At.Offset != TimeSpan.Zero ||
            !recovery.OriginalSettled || !recovery.LateWorkExcluded || !recovery.NoReplay ||
            !recovery.BorrowedPreserved || recovery.Registrations != 1 ||
            recovery.PendingDeliveries != 0 || recovery.PendingWork != 0 ||
            recovery.OriginalRequests is < 0 or > 1 || recovery.CommittedRows < 0 ||
            (recovery.OriginalRequests == 0 ? recovery.RequestId is not null || recovery.CommittedRows != 0 :
                !BulkAuxiliaryContract.Text(recovery.RequestId)) ||
            recovery.OwnedKeys is null ||
            recovery.OwnedKeys.Any(k => !BulkAuxiliaryContract.Text(k)) ||
            recovery.OwnedKeys.Distinct(StringComparer.Ordinal).Count() != recovery.OwnedKeys.Length ||
            (!recovery.RootPresent && recovery.OwnedKeys.Length != 0))
            return false;
        return true;
    }

    internal string Fingerprint() => BulkAuxiliaryContract.Hash(this with
    {
        OwnedKeys = OwnedKeys.Order(StringComparer.Ordinal).ToArray()
    });

    public override string ToString() => "[BulkAuxiliaryRecovery]";
}

internal sealed class BulkAuxiliaryRelease
{
    internal string RecoverEvent { get; }
    internal string CensusHash { get; }
    private BulkAuxiliaryRelease(string recoverEvent, string censusHash) =>
        (RecoverEvent, CensusHash) = (recoverEvent, censusHash);

    internal static BulkAuxiliaryRelease Admit(
        BulkAuxiliaryRoot root,
        BulkAuxiliaryRecovery recovery,
        BulkAuxiliaryBinding? binding,
        DispatchEvidence? liveReceipt,
        BulkAuxiliaryFence? fence,
        long sequence,
        DateTimeOffset at,
        IReadOnlyCollection<string>? observedKeys = null)
    {
        BulkAuxiliaryContract.Require(BulkAuxiliaryRecovery.Releasable(root, recovery), "cleanup-incomplete");
        if (binding is not null)
        {
            BulkAuxiliaryContract.Require(recovery.Registration == binding.Registration &&
                recovery.Sequence > sequence && recovery.At >= at && recovery.RootPresent, "cleanup-incomplete");
        }
        if (liveReceipt is null or DispatchEvidence.NotDispatched)
        {
            BulkAuxiliaryContract.Require(recovery.OriginalRequests == 0 && recovery.CommittedRows == 0 &&
                recovery.RequestId is null, "cleanup-incomplete");
        }
        else if (liveReceipt == DispatchEvidence.Rejected)
        {
            BulkAuxiliaryContract.Require(recovery.CommittedRows == 0, "cleanup-incomplete");
        }
        else if (liveReceipt == DispatchEvidence.Applied)
        {
            BulkAuxiliaryContract.Require(recovery.OriginalRequests == 1, "cleanup-incomplete");
        }
        if (fence is not null)
        {
            BulkAuxiliaryContract.Require(recovery.OriginalRequests == fence.OriginalRequests &&
                recovery.CommittedRows == fence.CommittedRows &&
                recovery.RequestId == fence.RequestId, "cleanup-incomplete");
        }
        if (observedKeys is not null)
        {
            BulkAuxiliaryContract.Require(recovery.RootPresent &&
                recovery.OwnedKeys.Order(StringComparer.Ordinal)
                    .SequenceEqual(observedKeys.Order(StringComparer.Ordinal)),
                "cleanup-incomplete");
        }
        return new(recovery.EventId, recovery.Fingerprint());
    }

    public override string ToString() => "[BulkAuxiliaryRelease]";
}

internal sealed record BulkAuxiliaryCleanup(
    [property: JsonRequired] BulkAuxiliaryRoot Root,
    [property: JsonRequired] bool OriginalSettled,
    [property: JsonRequired] bool LateWorkExcluded,
    [property: JsonRequired] bool RootAbsent,
    [property: JsonRequired] bool FullInventoryEmpty,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] bool PrivateCopiesReleased,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingDeliveries)
{
    public override string ToString() => "[BulkAuxiliaryCleanup]";
}

internal interface IBulkAuxiliarySource
{
    BulkAuxiliarySourceKind Kind { get; }
    string Identity { get; }
    ValueTask<BulkAuxiliaryBinding> OpenAsync(BulkAuxiliaryRoot root,
        BulkAuxiliaryRow[] baseline, CancellationToken token);
    ValueTask<BulkAuxiliaryFence> CompleteAsync(BulkAuxiliaryRoot root,
        DispatchEvidence receipt, CancellationToken token);
    ValueTask<BulkAuxiliarySnapshot> ObserveAsync(BulkAuxiliaryRoot root, CancellationToken token);
    ValueTask<BulkAuxiliaryRecovery> RecoverAsync(BulkAuxiliaryRoot root, CancellationToken token);
    ValueTask<BulkAuxiliaryCleanup> ReleaseAsync(BulkAuxiliaryRoot root,
        BulkAuxiliaryRelease release, CancellationToken token);
}

internal static class BulkAuxiliaryContract
{
    internal static JsonSerializerOptions Options { get; } = new(InfisicalStaticFamilies.Options)
    { IgnoreReadOnlyProperties = false };
    internal const string Prefix = "i.runtime.InfisicalClient.";
    internal static readonly string[] Methods = ["CreateSecretsAsync", "UpdateSecretsAsync", "DeleteSecretsAsync"];
    internal static readonly string[] Cases = ["selected-contract", "denied-authority",
        "cancellation-boundary", "independent-effect", "lost-response-no-replay"];
    internal static bool Gated(string variant) => variant is "type.Personal" or
        "result.approval-pending" or "result.unobserved-items";
    internal static string Method(NativeCaseDefinition d) => d.Key.Operation switch
    {
        Prefix + "CreateSecretsAsync" => "POST",
        Prefix + "UpdateSecretsAsync" => "PATCH",
        Prefix + "DeleteSecretsAsync" => "DELETE",
        _ => throw new NativeCaseFailureException("contract-mismatch")
    };
    internal static string Member(string method) => "SecretKit.Infisical.InfisicalSecretClient." + method +
        "(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>," +
        "SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt," +
        (method == "UpdateSecretsAsync" ? "SecretKit.Infisical.InfisicalBulkUpdateMode," : "") +
        "System.Threading.CancellationToken)";

    // Canonical closed input shape: source must reconstruct it from the ORIGINAL
    // batch. It is never the SDK response or a hash of an arbitrary vendor object.
    internal static string Shape(NativeBulkEffects.BulkSecretInput[] items, InfisicalBulkUpdateMode mode)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new { items, mode }, Options);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static string Hash<T>(T value)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, Options);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static bool Text(string? value) => value is { Length: > 0 and <= 2048 } &&
        !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);
    internal static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);
    internal static bool Equal(BulkAuxiliaryRow[] actual, BulkAuxiliaryRow[] expected, bool storage)
    {
        if (actual.Length != expected.Length || actual.Select(r => r.Key).Distinct().Count() != actual.Length) return false;
        return expected.All(e => actual.SingleOrDefault(a => a.Key == e.Key) is { } a &&
            CryptographicOperations.FixedTimeEquals(a.Material, e.Material) &&
            CryptographicOperations.FixedTimeEquals(a.Comment, e.Comment) &&
            a.Version == e.Version && a.SkipMultilineEncoding == e.SkipMultilineEncoding &&
            a.ReminderRepeatDays == e.ReminderRepeatDays &&
            (a.ReminderNote is null ? e.ReminderNote is null :
                e.ReminderNote is not null && CryptographicOperations.FixedTimeEquals(a.ReminderNote, e.ReminderNote)) &&
            a.TagIds.Order(StringComparer.Ordinal).SequenceEqual(e.TagIds.Order(StringComparer.Ordinal)) &&
            a.CreationMetadata.Count == e.CreationMetadata.Count &&
            e.CreationMetadata.All(p => a.CreationMetadata.TryGetValue(p.Key, out var v) && v == p.Value) &&
            a.Metadata.Length == e.Metadata.Length && a.Metadata.Select(m => m.Key).Distinct().Count() == a.Metadata.Length &&
            e.Metadata.All(m => a.Metadata.SingleOrDefault(n => n.Key == m.Key) is { } n &&
                CryptographicOperations.FixedTimeEquals(n.Plaintext, m.Plaintext) && n.Encrypted == m.Encrypted &&
                (!storage || (n.Encrypted ? n.AuthenticatedDecryption && n.Stored.Length >= 28 &&
                    !CryptographicOperations.FixedTimeEquals(n.Stored, n.Plaintext) :
                    !n.AuthenticatedDecryption && CryptographicOperations.FixedTimeEquals(n.Stored, n.Plaintext)))));
    }
    internal static void Require(bool condition, string code = "observer-unavailable")
    { if (!condition) throw new NativeCaseFailureException(code); }
}
