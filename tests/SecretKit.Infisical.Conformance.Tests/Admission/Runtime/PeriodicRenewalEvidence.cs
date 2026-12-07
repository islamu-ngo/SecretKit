using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

internal enum PeriodicRenewalSourceKind { NativeProvider, ControlledFixture }
internal enum PeriodicRenewalOutcome { NonApplied, Applied, Partial }
internal enum PeriodicRenewalBoundary { None, RequestCaptured, ResponseWithheld }

internal sealed record PeriodicRenewalInput(
    [property: JsonRequired] string Deployment,
    [property: JsonRequired] string SourceIdentity,
    [property: JsonRequired] string Epoch,
    [property: JsonRequired] PeriodicRenewalSourceKind Source,
    [property: JsonRequired] string IdentityId,
    [property: JsonRequired] string TokenRow,
    [property: JsonRequired] string Capability,
    [property: JsonRequired] string AllowedKey,
    [property: JsonRequired] string DeniedKey)
{
    public override string ToString() => "[PeriodicRenewalInput]";
}

internal sealed record PeriodicRenewalLifetime(
    [property: JsonRequired] DateTimeOffset OriginalIssuedAt,
    [property: JsonRequired] DateTimeOffset ExpiresAt,
    [property: JsonRequired] InfisicalTokenLifetime Lifetime,
    [property: JsonRequired] TimeSpan ReportedMaximumTtl,
    [property: JsonRequired] TimeSpan? Period,
    [property: JsonRequired] DateTimeOffset? AbsoluteLifetimeLimit)
{
    internal static PeriodicRenewalLifetime From(InfisicalTokenLifetimeEvidence e) =>
        new(e.OriginalIssuedAt, e.ExpiresAt, e.Lifetime, e.ReportedMaximumTtl, e.Period, e.AbsoluteLifetimeLimit);
    public override string ToString() => "[PeriodicRenewalLifetime]";
}

// Local identity, never sent to the SDK/provider as a header or idempotency key.
internal sealed record PeriodicRenewalRoot(
    [property: JsonRequired] string Id,
    [property: JsonRequired] string Nonce,
    [property: JsonRequired] string CaseIdentity,
    [property: JsonRequired] string Operation,
    [property: JsonRequired] string Variant,
    [property: JsonRequired] string Case,
    [property: JsonRequired] string ProviderVersion,
    [property: JsonRequired] string Deployment,
    [property: JsonRequired] string SourceIdentity,
    [property: JsonRequired] string Epoch,
    [property: JsonRequired] PeriodicRenewalSourceKind Source,
    [property: JsonRequired] string IdentityId,
    [property: JsonRequired] string TokenRow,
    [property: JsonRequired] bool ExpectsRequest,
    [property: JsonRequired] PeriodicRenewalBoundary Boundary)
{
    public override string ToString() => "[PeriodicRenewalRoot]";
}

internal sealed record PeriodicRenewalStamp(
    [property: JsonRequired] PeriodicRenewalRoot Root,
    [property: JsonRequired] string Registration,
    [property: JsonRequired] string Event,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] string ClockAuthority)
{
    public override string ToString() => "[PeriodicRenewalStamp]";
}

internal sealed record PeriodicRenewalBinding(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] PeriodicRenewalLifetime Lifetime,
    [property: JsonRequired] bool ExactCredentialRowJoin,
    [property: JsonRequired] bool IndependentJournal,
    [property: JsonRequired] bool BorrowedIdentityAndGrants)
{
    public override string ToString() => "[PeriodicRenewalBinding]";
}

// ExclusiveOriginalWindow is a source qualification requirement, not a host
// mutex. The source must cover every ingress for this exact credential, forbid
// foreign requests, and own the response gate before acknowledging Arm.
internal sealed record PeriodicRenewalArm(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] PeriodicRenewalBinding Binding,
    [property: JsonRequired] string Window,
    [property: JsonRequired] bool ExclusiveOriginalWindow,
    [property: JsonRequired] bool CaptureArmed,
    [property: JsonRequired] int PendingWork)
{
    public override string ToString() => "[PeriodicRenewalArm]";
}

internal sealed record PeriodicRenewalArrival(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] string Window,
    [property: JsonRequired] string RequestId,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] PeriodicRenewalBoundary Boundary,
    [property: JsonRequired] bool ResponseHeld)
{
    public override string ToString() => "[PeriodicRenewalArrival]";
}

internal sealed record PeriodicRenewalReceipt(
    [property: JsonRequired] InfisicalRenewalEvidence? Evidence,
    [property: JsonRequired] SecretStatus Status)
{
    public override string ToString() => "[PeriodicRenewalReceipt]";
}

internal sealed record PeriodicRenewalSettlement(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] PeriodicRenewalArm Arm,
    [property: JsonRequired] PeriodicRenewalReceipt Receipt,
    [property: JsonRequired] string RequestId,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] PeriodicRenewalOutcome Outcome,
    [property: JsonRequired] int OriginalRequests,
    [property: JsonRequired] int OriginalCommits,
    [property: JsonRequired] int ForeignRequests,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] int PendingDeliveries,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteInventory,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] bool BorrowedIdentityAndGrants,
    [property: JsonRequired] PeriodicRenewalLifetime OriginalLifetime,
    [property: JsonRequired] PeriodicRenewalLifetime? CapturedLifetime,
    [property: JsonRequired] string? CapturedTokenRow,
    [property: JsonRequired] string? CapturedCredentialHandle)
{
    public override string ToString() => "[PeriodicRenewalSettlement]";
}

internal sealed record PeriodicRenewalDelivery(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] string Window,
    [property: JsonRequired] string TokenRow,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] PeriodicRenewalLifetime Lifetime,
    [property: JsonRequired] bool ExactSuppliedCredential)
{
    public override string ToString() => "[PeriodicRenewalDelivery]";
}

internal sealed record PeriodicRenewalExpiry(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] PeriodicRenewalLifetime Lifetime,
    [property: JsonRequired] bool NaturalExpiry,
    [property: JsonRequired] bool PolicyAndGrantsUnchanged,
    [property: JsonRequired] bool InjectedClock)
{
    public override string ToString() => "[PeriodicRenewalExpiry]";
}

internal sealed record PeriodicRenewalCapturedCredential(
    [property: JsonRequired] string TokenRow,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] PeriodicRenewalLifetime Lifetime)
{
    public override string ToString() => "[PeriodicRenewalCapturedCredential]";
}

// Root-only non-destructive recovery census: drains admitted work and reports
// complete owned captures, registrations and borrowed lifetime before any removal.
internal sealed record PeriodicRenewalRecovery(
    [property: JsonRequired] PeriodicRenewalStamp Stamp,
    [property: JsonRequired] string Window,
    [property: JsonRequired] string RequestId,
    [property: JsonRequired] string CredentialHandle,
    [property: JsonRequired] int OriginalRequests,
    [property: JsonRequired] int OriginalCommits,
    [property: JsonRequired] int ForeignRequests,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] int PendingDeliveries,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteInventory,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] bool BorrowedIdentityAndGrants,
    [property: JsonRequired] bool PrivateCopyRetained,
    [property: JsonRequired] PeriodicRenewalLifetime OriginalLifetime,
    [property: JsonRequired] PeriodicRenewalLifetime? CapturedLifetime,
    [property: JsonRequired] string? CapturedTokenRow,
    [property: JsonRequired] string? CapturedCredentialHandle,
    [property: JsonRequired] PeriodicRenewalCapturedCredential[] OwnedCaptures)
{
    internal bool Releasable => OriginalTerminal && ExcludesLateWork && CompleteInventory && NoReplay &&
        BorrowedIdentityAndGrants && PrivateCopyRetained &&
        Registrations == 1 && PendingWork == 0 && PendingDeliveries == 0 &&
        ForeignRequests == 0 && OriginalRequests is 0 or 1 && OriginalCommits is 0 or 1 &&
        OriginalCommits <= OriginalRequests &&
        PeriodicRenewalTrial.Text(CredentialHandle) &&
        (OriginalRequests == 0 ? RequestId == "" : PeriodicRenewalTrial.Text(RequestId)) &&
        OwnedCaptures is not null &&
        OwnedCaptures.All(c => c is not null && PeriodicRenewalTrial.Text(c.TokenRow) &&
            PeriodicRenewalTrial.Text(c.CredentialHandle) &&
            c.CredentialHandle != CredentialHandle &&
            c.TokenRow != Stamp.Root.TokenRow) &&
        OwnedCaptures.Select(c => c.CredentialHandle).Distinct(StringComparer.Ordinal).Count() == OwnedCaptures.Length &&
        OwnedCaptures.Select(c => c.TokenRow).Distinct(StringComparer.Ordinal).Count() == OwnedCaptures.Length &&
        (OriginalCommits == 0
            ? CapturedLifetime is null && CapturedTokenRow is null &&
              CapturedCredentialHandle is null && OwnedCaptures.Length == 0
            : CapturedLifetime is not null &&
              PeriodicRenewalTrial.Text(CapturedTokenRow) &&
              PeriodicRenewalTrial.Text(CapturedCredentialHandle) &&
              (CapturedCredentialHandle == CredentialHandle
                  ? CapturedTokenRow == Stamp.Root.TokenRow &&
                    CapturedLifetime == OriginalLifetime &&
                    OwnedCaptures.Length == 0
                  : CapturedTokenRow != Stamp.Root.TokenRow &&
                    OwnedCaptures.Length == 1 &&
                    OwnedCaptures[0].TokenRow == CapturedTokenRow &&
                    OwnedCaptures[0].CredentialHandle == CapturedCredentialHandle &&
                    OwnedCaptures[0].Lifetime == CapturedLifetime));

    internal string Fingerprint()
    {
        using var buffer = new InfisicalLifecycleObservers.OwnedJsonBuffer(static length => new byte[length]);
        using (var writer = new Utf8JsonWriter(buffer))
            JsonSerializer.Serialize(writer, this, InfisicalLifecycleFamilies.Options);
        return Convert.ToHexString(SHA256.HashData(buffer.Buffer.AsSpan(0, buffer.WrittenCount)));
    }

    public override string ToString() => "[PeriodicRenewalRecovery]";
}

internal sealed class PeriodicRenewalRelease
{
    internal PeriodicRenewalStamp Fence { get; }
    internal string CensusHash { get; }
    private PeriodicRenewalRelease(PeriodicRenewalRecovery census) => (Fence, CensusHash) = (census.Stamp, census.Fingerprint());

    internal static PeriodicRenewalRelease Admit(
        PeriodicRenewalRoot root,
        PeriodicRenewalLifetime baseline,
        PeriodicRenewalRecovery r,
        PeriodicRenewalReceipt? local,
        PeriodicRenewalBinding? opened,
        PeriodicRenewalArm? armedHandle,
        PeriodicRenewalArrival? arrival,
        PeriodicRenewalSettlement? accepted,
        bool armAttempted)
    {
        bool sent = local?.Evidence is not null and not InfisicalRenewalEvidence.NotDispatched;
        bool applied = local?.Evidence == InfisicalRenewalEvidence.Applied;
        bool rejected = local?.Evidence == InfisicalRenewalEvidence.Rejected;
        PeriodicRenewalTrial.Require(r.Stamp.Root == root && r.Releasable, "cleanup-incomplete");
        PeriodicRenewalTrial.Require(
            (opened is null || opened.Stamp.Root == root && r.CredentialHandle == opened.CredentialHandle &&
                opened.Lifetime == baseline) &&
            (armedHandle is not null ? armedHandle.Stamp.Root == root && r.Window == armedHandle.Window :
                armAttempted ? (r.Window == "" || PeriodicRenewalTrial.Text(r.Window)) : r.Window == "") &&
            (arrival is null || arrival.Stamp.Root == root && r.Window == arrival.Window &&
                r.RequestId == arrival.RequestId && r.CredentialHandle == arrival.CredentialHandle &&
                r.OriginalRequests == 1),
            "cleanup-incomplete");
        PeriodicRenewalTrial.Require(
            (root.ExpectsRequest || local?.Evidence is null) &&
            r.OriginalRequests == (sent ? 1 : 0) &&
            (!applied || r.OriginalCommits == 1) &&
            (!rejected || r.OriginalCommits == 0) &&
            (local?.Status != SecretStatus.Success || !sent || r.OriginalCommits == 1),
            "cleanup-incomplete");
        if (r.OriginalCommits == 0)
        {
            PeriodicRenewalTrial.Require(
                r.OriginalLifetime == baseline &&
                r.CapturedLifetime is null && r.CapturedTokenRow is null &&
                r.CapturedCredentialHandle is null && r.OwnedCaptures.Length == 0,
                "cleanup-incomplete");
        }
        else
        {
            PeriodicRenewalTrial.Require(
                r.OriginalRequests == 1 && r.OriginalCommits == 1 &&
                r.CapturedLifetime is not null &&
                PeriodicRenewalTrial.Text(r.CapturedTokenRow) &&
                PeriodicRenewalTrial.Text(r.CapturedCredentialHandle) &&
                PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline, r.OriginalLifetime) &&
                PeriodicRenewalTrial.QualifiedRenewalLifetime(baseline, r.CapturedLifetime),
                "cleanup-incomplete");
            if (r.CapturedCredentialHandle == r.CredentialHandle)
            {
                PeriodicRenewalTrial.Require(
                    r.CapturedTokenRow == root.TokenRow &&
                    r.CapturedLifetime == r.OriginalLifetime &&
                    r.OwnedCaptures.Length == 0,
                    "cleanup-incomplete");
            }
            else
            {
                PeriodicRenewalTrial.Require(
                    r.CapturedTokenRow != root.TokenRow &&
                    r.OwnedCaptures.Length == 1 &&
                    r.OwnedCaptures[0].TokenRow == r.CapturedTokenRow &&
                    r.OwnedCaptures[0].CredentialHandle == r.CapturedCredentialHandle &&
                    r.OwnedCaptures[0].Lifetime == r.CapturedLifetime,
                    "cleanup-incomplete");
            }
        }
        if (accepted is not null)
        {
            PeriodicRenewalTrial.Require(
                accepted.Stamp.Root == root &&
                accepted.Receipt == local &&
                accepted.Arm.Window == r.Window &&
                accepted.RequestId == r.RequestId &&
                accepted.CredentialHandle == r.CredentialHandle &&
                accepted.OriginalRequests == r.OriginalRequests &&
                accepted.OriginalCommits == r.OriginalCommits &&
                accepted.ForeignRequests == r.ForeignRequests &&
                accepted.OriginalLifetime == r.OriginalLifetime &&
                accepted.CapturedLifetime == r.CapturedLifetime &&
                accepted.CapturedTokenRow == r.CapturedTokenRow &&
                accepted.CapturedCredentialHandle == r.CapturedCredentialHandle,
                "cleanup-incomplete");
        }
        return new(r);
    }
}

internal sealed record PeriodicRenewalCleanup(
    [property: JsonRequired] PeriodicRenewalRoot Root,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteInventory,
    [property: JsonRequired] bool BorrowedIdentityAndGrants,
    [property: JsonRequired] bool QualifiedLifetimePreserved,
    [property: JsonRequired] bool OwnedCapturedResourcesAbsent,
    [property: JsonRequired] bool PrivateCopiesDestroyed,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] int PendingDeliveries)
{
    public override string ToString() => "[PeriodicRenewalCleanup]";
}

internal interface IInfisicalPeriodicRenewalSource
{
    ValueTask<PeriodicRenewalBinding> OpenAsync(PeriodicRenewalRoot root, SecretMaterial borrowed,
        SecretMaterial capability, CancellationToken token);
    ValueTask<PeriodicRenewalExpiry> ExpireAsync(PeriodicRenewalBinding binding, CancellationToken token);
    ValueTask<PeriodicRenewalArm> ArmAsync(PeriodicRenewalBinding binding, CancellationToken token);
    ValueTask<PeriodicRenewalArrival> AwaitBoundaryAsync(PeriodicRenewalArm arm, CancellationToken token);
    ValueTask<PeriodicRenewalSettlement> SettleAsync(PeriodicRenewalArm arm,
        PeriodicRenewalReceipt receipt, CancellationToken token);
    ValueTask<PeriodicRenewalDelivery> InspectDeliveryAsync(PeriodicRenewalArm arm,
        SecretMaterial actualSdkMaterial, CancellationToken token);
    ValueTask<PeriodicRenewalRecovery> RecoverAsync(PeriodicRenewalRoot root, CancellationToken token);
    ValueTask<PeriodicRenewalCleanup> ReleaseAsync(PeriodicRenewalRelease release, CancellationToken token);
}
