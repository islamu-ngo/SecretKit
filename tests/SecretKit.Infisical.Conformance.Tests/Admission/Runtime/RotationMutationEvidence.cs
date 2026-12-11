using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

internal enum RotationMutationOutcome { NonApplied, Applied, Partial }
internal enum RotationMutationEvent { None, OriginalManual, ScheduledOpportunity }

internal sealed record RotationMutationInput(
    [property: JsonRequired] RotationMaterialInput Material,
    [property: JsonRequired] bool Enabled,
    [property: JsonRequired] int MaximumOriginalDeliveries)
{
    public override string ToString() => "[RotationMutationInput]";
}

// This is a local attempt identity, never a vendor idempotency/job token.
// The root exists before Open, including recovery of a lost Open/arm reply.
internal sealed record RotationMutationRoot(
    [property: JsonRequired] RotationMaterialRoot Material,
    [property: JsonRequired] string AttemptId,
    [property: JsonRequired] InfisicalRotationAction Action,
    [property: JsonRequired] InfisicalRotationPrecondition Precondition)
{
    public override string ToString() => "[RotationMutationRoot]";
}

internal sealed record RotationMutationReceipt(
    [property: JsonRequired] string AttemptId,
    [property: JsonRequired] InfisicalRotationAction Action,
    [property: JsonRequired] InfisicalRotationDispatch Dispatch,
    [property: JsonRequired] InfisicalRotationEffect Effect,
    [property: JsonRequired] SecretErrorCategory? Status)
{
    internal static RotationMutationReceipt Capture(RotationMutationRoot root,
        InfisicalRotationReceipt receipt, SecretErrorCategory? status) =>
        new(root.AttemptId, receipt.Action, receipt.Dispatch, receipt.Effect, status);
    public override string ToString() => "[RotationMutationReceipt]";
}

internal sealed record RotationMutationStamp(
    [property: JsonRequired] RotationMutationRoot Root,
    [property: JsonRequired] string RegistrationId,
    [property: JsonRequired] string EventId,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset At,
    [property: JsonRequired] string ClockAuthority)
{
    public override string ToString() => "[RotationMutationStamp]";
}

internal sealed record RotationMutationBinding(
    [property: JsonRequired] RotationMutationStamp Stamp,
    [property: JsonRequired] bool OwnedSetup,
    [property: JsonRequired] bool SetupSettled,
    [property: JsonRequired] bool ConfigurationAndMappingMatch,
    [property: JsonRequired] bool ExactMaterialKnown,
    [property: JsonRequired] bool CompleteBackendInventory,
    [property: JsonRequired] bool IndependentJournals,
    [property: JsonRequired] bool AdminAccepted,
    [property: JsonRequired] bool WrongAdminRejected,
    [property: JsonRequired] bool ValidAdminRechecked,
    [property: JsonRequired] RotationMutationOwnership Ownership)
{
    public override string ToString() => "[RotationMutationBinding]";
}

internal sealed record RotationMutationArm(
    [property: JsonRequired] RotationMutationStamp Stamp,
    [property: JsonRequired] RotationMutationBinding Binding,
    [property: JsonRequired] bool CaptureArmed,
    [property: JsonRequired] bool ExclusiveOriginalWindow)
{
    public override string ToString() => "[RotationMutationArm]";
}

// A terminal attributable inventory, not a latest GET/status/job projection.
// Protected final material travels only on this private source channel.
internal sealed record RotationMutationSettlement(
    [property: JsonRequired] RotationMutationStamp Stamp,
    [property: JsonRequired] RotationMutationArm Arm,
    [property: JsonRequired] RotationMutationReceipt Receipt,
    [property: JsonRequired] RotationMutationOutcome Outcome,
    [property: JsonRequired] int OriginalRequests,
    [property: JsonRequired] int OriginalCommits,
    [property: JsonRequired] int OriginalBackendDeliveries,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteDeliveryInventory,
    [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] int PendingDeliveries,
    [property: JsonRequired] int PendingWork,
    [property: JsonRequired] bool ConfigurationMatchesOutcome,
    [property: JsonRequired] bool MappingPreserved,
    [property: JsonRequired] bool Enabled,
    [property: JsonRequired] RotationMutationEvent Event,
    [property: JsonRequired] string EventAttemptId,
    [property: JsonRequired] bool QualifiedOpportunity,
    [property: JsonRequired] bool InjectedClock,
    [property: JsonRequired] bool QueueTerminalBeforeOpportunity,
    [property: JsonRequired] int QueuedBackendDeliveries,
    [property: JsonRequired] long OpportunityBaselineGeneration,
    [property: JsonRequired] long Generation,
    [property: JsonRequired] RotationMaterialFieldInput[] Fields,
    [property: JsonRequired] bool CompleteCredentialHistory,
    [property: JsonRequired] bool PreviousActiveAccepted,
    [property: JsonRequired] bool OverwrittenRetired,
    [property: JsonRequired] bool IdentityRetirementQualified,
    [property: JsonRequired] RotationMutationOwnership Ownership)
{
    public override string ToString() => "[RotationMutationSettlement]";
}

internal sealed record RotationMutationAuthentication(
    [property: JsonRequired] RotationMutationStamp Stamp,
    [property: JsonRequired] RotationMutationArm Arm,
    [property: JsonRequired] long Generation,
    [property: JsonRequired] bool ExactSuppliedMaterial,
    [property: JsonRequired] bool CoherentGeneration,
    [property: JsonRequired] bool FreshSessions,
    [property: JsonRequired] bool IndependentBackend,
    [property: JsonRequired] BackendAuthentication Valid,
    [property: JsonRequired] BackendAuthentication Wrong,
    [property: JsonRequired] BackendAuthentication Recheck,
    [property: JsonRequired] string[] AllowedActions,
    [property: JsonRequired] string[] DeniedActions)
{
    public override string ToString() => "[RotationMutationAuthentication]";
}

// Root-only fence: all inventories still exist. No caller-supplied receipt or
// returned coordinate selects the original work that the source must drain.
internal sealed record RotationMutationGeneration([property: JsonRequired] long Generation,
    [property: JsonRequired] string Identity, [property: JsonRequired] string Resource, [property: JsonRequired] bool Accepted,
    [property: JsonRequired] bool IdentityOwned, [property: JsonRequired] bool ResourceOwned)
{
    public override string ToString() => "[RotationMutationGeneration]";
}

// A historical row's backend coordinates never change when later credentials retire.
internal enum RotationMutationObject { Identity, Resource }
internal sealed record RotationMutationRetirement([property: JsonRequired] string AttemptId,
    [property: JsonRequired] long DeliveryGeneration, [property: JsonRequired] bool Queued,
    [property: JsonRequired] long CredentialGeneration, [property: JsonRequired] RotationMutationObject Kind,
    [property: JsonRequired] string Id)
{
    public override string ToString() => "[RotationMutationRetirement]";
}

internal sealed record RotationMutationOwnership([property: JsonRequired] string SetupResource,
    [property: JsonRequired] RotationMutationGeneration[] Generations,
    [property: JsonRequired] string[] OwnedIdentities, [property: JsonRequired] string[] OwnedResources,
    [property: JsonRequired] RotationMutationRetirement[] Retirements)
{
    public bool Equals(RotationMutationOwnership? other) => other is not null &&
        SetupResource == other.SetupResource && Generations.SequenceEqual(other.Generations) &&
        OwnedIdentities.SequenceEqual(other.OwnedIdentities) && OwnedResources.SequenceEqual(other.OwnedResources) &&
        Retirements.SequenceEqual(other.Retirements);
    public override int GetHashCode() => HashCode.Combine(SetupResource, Generations.Length);
    internal bool Continues(RotationMutationOwnership prior) =>
        Generations.Length == prior.Generations.Length ? Equals(prior) :
        SetupResource == prior.SetupResource && Generations.Length > prior.Generations.Length &&
        Retirements.Take(prior.Retirements.Length).SequenceEqual(prior.Retirements) &&
        DroppedObjectsAccountedFor(prior.OwnedIdentities, OwnedIdentities, RotationMutationObject.Identity, prior) &&
        DroppedObjectsAccountedFor(prior.OwnedResources, OwnedResources, RotationMutationObject.Resource, prior) &&
        prior.Generations.Select((g, i) => g.Generation == Generations[i].Generation &&
            g.Identity == Generations[i].Identity && g.Resource == Generations[i].Resource).All(v => v);

    private bool DroppedObjectsAccountedFor(string[] before, string[] after, RotationMutationObject kind, RotationMutationOwnership prior) =>
        before.Except(after, StringComparer.Ordinal).All(id => Retirements.Skip(prior.Retirements.Length)
            .Any(r => r.Kind == kind && r.Id == id && r.DeliveryGeneration > prior.Generations[^1].Generation));

    internal bool AccountsForRetirements(RotationMutationRoot root, long final, int queued)
    {
        var missing = Generations.Where(g => !OwnedIdentities.Contains(g.Identity)).Select(g => (RotationMutationObject.Identity, g.Identity))
            .Concat(Generations.Where(g => !OwnedResources.Contains(g.Resource)).Select(g => (RotationMutationObject.Resource, g.Resource))).ToHashSet();
        foreach (var r in Retirements)
        {
            if (r.AttemptId != root.AttemptId || r.DeliveryGeneration <= root.Material.Generation || r.DeliveryGeneration > final ||
                r.Queued != (r.DeliveryGeneration - root.Material.Generation <= queued) ||
                r.CredentialGeneration >= r.DeliveryGeneration || !missing.Remove((r.Kind, r.Id)) ||
                !Generations.Any(g => g.Generation == r.CredentialGeneration && !g.Accepted &&
                    (r.Kind == RotationMutationObject.Identity ? g.Identity : g.Resource) == r.Id)) return false;
        }
        return missing.Count == 0;
    }
    public override string ToString() => "[RotationMutationOwnership]";
}

internal sealed record RotationMutationRecovery(
    [property: JsonRequired] RotationMutationStamp Stamp,
    [property: JsonRequired] bool OriginalTerminal, [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteInventory, [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] bool OwnedSetup, [property: JsonRequired] string SetupResource, [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingDeliveries, [property: JsonRequired] int PendingWork,
    [property: JsonRequired] string[] Requests, [property: JsonRequired] bool Rejected, [property: JsonRequired] bool NoReplay,
    [property: JsonRequired] int OriginalCommits, [property: JsonRequired] string[] Deliveries,
    [property: JsonRequired] int QueuedDeliveries, [property: JsonRequired] long OpportunityBaseline,
    [property: JsonRequired] bool Opportunity, [property: JsonRequired] bool Enabled,
    [property: JsonRequired] long Generation, [property: JsonRequired] RotationMutationGeneration[] CapturedGenerations,
    [property: JsonRequired] RotationMaterialFieldInput[] Mappings,
    [property: JsonRequired] string[] OwnedIdentities, [property: JsonRequired] string[] OwnedResources,
    [property: JsonRequired] RotationMutationRetirement[] Retirements)
{
    internal bool Releasable => OriginalTerminal && ExcludesLateWork && NoReplay && CompleteInventory &&
        BorrowedPreserved && OwnedSetup && Registrations is 1 or 2 && PendingDeliveries == 0 && PendingWork == 0 &&
        Stamp.Root.Material.Generation >= 0 && Generation >= Stamp.Root.Material.Generation &&
        QueuedDeliveries >= 0 && Generation - Stamp.Root.Material.Generation == (long)QueuedDeliveries + Deliveries.Length;
    public override string ToString() => "[RotationMutationRecovery]";
    internal string Fingerprint()
    {
        using var buffer = new InfisicalLifecycleObservers.OwnedJsonBuffer(static length => new byte[length]);
        using (var writer = new Utf8JsonWriter(buffer))
            JsonSerializer.Serialize(writer, this, InfisicalLifecycleFamilies.Options);
        return Convert.ToHexString(SHA256.HashData(buffer.Buffer.AsSpan(0, buffer.WrittenCount)));
    }
}

internal sealed class RotationMutationRelease
{
    internal RotationMutationStamp Fence { get; }
    internal string CensusHash { get; }
    private RotationMutationRelease(RotationMutationRecovery census) => (Fence, CensusHash) = (census.Stamp, census.Fingerprint());
    internal static RotationMutationRelease Admit(RotationMutationRoot root, RotationMutationInput input,
        RotationMutationRecovery r, RotationMutationReceipt? local, RotationMutationSettlement? accepted, RotationMutationBinding? opened)
    {
        static bool Inventory(string[] ids) => ids.Length > 0 && ids.All(RotationMaterialTrial.Text) &&
            ids.Distinct(StringComparer.Ordinal).Count() == ids.Length;
        bool sent = local is not null && local.Dispatch != InfisicalRotationDispatch.NotDispatched;
        bool rejected = local?.Dispatch == InfisicalRotationDispatch.Rejected;
        RotationMaterialTrial.Require(root.Material.Generation >= 0 && r.Generation >= root.Material.Generation, "cleanup-incomplete");
        long advance = r.Generation - root.Material.Generation;
        var ownership = new RotationMutationOwnership(r.SetupResource, r.CapturedGenerations, r.OwnedIdentities, r.OwnedResources, r.Retirements);
        RotationMaterialTrial.Require(ownership.AccountsForRetirements(root, r.Generation, r.QueuedDeliveries) &&
            (opened is null || opened.Stamp.Root == root && ownership.Continues(opened.Ownership)) &&
            (accepted is null || accepted.Stamp.Root == root && ownership.Equals(accepted.Ownership)), "cleanup-incomplete");
        RotationMaterialTrial.Require(r.Stamp.Root == root && r.Releasable &&
            (local is null || local.Action == root.Action && local.AttemptId == root.AttemptId) &&
            r.Requests.Length == (sent ? 1 : 0) && r.Requests.All(id => id == root.AttemptId) &&
            r.Rejected == rejected && (!sent || r.Registrations == 2) &&
            r.OriginalCommits is 0 or 1 && r.OriginalCommits <= r.Requests.Length &&
            (!rejected || r.OriginalCommits == 0) &&
            (local?.Dispatch != InfisicalRotationDispatch.ResponseObserved || r.OriginalCommits == 1) &&
            r.Deliveries.Length <= input.MaximumOriginalDeliveries && r.Deliveries.All(id => id == root.AttemptId) &&
            (sent && !rejected || r.Deliveries.Length == 0) &&
            r.QueuedDeliveries >= 0 && r.QueuedDeliveries <= input.MaximumOriginalDeliveries &&
            advance == (long)r.QueuedDeliveries + r.Deliveries.Length &&
            (root.Action != InfisicalRotationAction.RotateSecrets || !r.Opportunity && r.QueuedDeliveries == 0) &&
            (r.Opportunity ? r.OriginalCommits == 1 && r.OpportunityBaseline == root.Material.Generation + r.QueuedDeliveries :
                r.OpportunityBaseline == r.Generation) &&
            advance >= 0 && r.CapturedGenerations.Length == advance + 2 && r.CapturedGenerations.Select((g, i) =>
                g.Generation == root.Material.Generation - 1 + i && RotationMaterialTrial.Text(g.Identity) &&
                RotationMaterialTrial.Text(g.Resource) && (!g.Accepted || g.IdentityOwned && g.ResourceOwned) &&
                g.IdentityOwned == r.OwnedIdentities.Contains(g.Identity) && g.ResourceOwned == r.OwnedResources.Contains(g.Resource)).All(v => v) &&
            Inventory(r.OwnedIdentities) && Inventory(r.OwnedResources) &&
            r.OwnedResources.Contains(r.SetupResource) && r.OwnedResources.All(id => id == r.SetupResource ||
                r.CapturedGenerations.Any(g => g.Resource == id && g.ResourceOwned)) &&
            r.OwnedIdentities.All(id => r.CapturedGenerations.Any(g => g.Identity == id && g.IdentityOwned)) &&
            r.Mappings.Select(f => (f.Field, f.Destination)).SequenceEqual(input.Material.Fields.Select(f => (f.Field, f.Destination))) &&
            (advance != 0 || r.Mappings.SequenceEqual(input.Material.Fields)), "cleanup-incomplete");
        if (accepted is not null)
            RotationMaterialTrial.Require(accepted.Receipt == local && accepted.OriginalRequests == r.Requests.Length &&
                accepted.OriginalCommits == r.OriginalCommits && accepted.OriginalBackendDeliveries == r.Deliveries.Length &&
                accepted.QueuedBackendDeliveries == r.QueuedDeliveries && accepted.Generation == r.Generation &&
                accepted.OpportunityBaselineGeneration == r.OpportunityBaseline && accepted.QualifiedOpportunity == r.Opportunity &&
                accepted.Enabled == r.Enabled && accepted.Fields.SequenceEqual(r.Mappings) &&
                r.CapturedGenerations[^1].Accepted && accepted.PreviousActiveAccepted == r.CapturedGenerations[^2].Accepted &&
                accepted.OverwrittenRetired == r.CapturedGenerations.SkipLast(2).All(g => !g.Accepted), "cleanup-incomplete");
        return new(r);
    }
}

internal sealed record RotationMutationCleanup(
    [property: JsonRequired] RotationMutationRoot Root,
    [property: JsonRequired] bool OriginalTerminal,
    [property: JsonRequired] bool ExcludesLateWork,
    [property: JsonRequired] bool CompleteInventory,
    [property: JsonRequired] bool CapturedSetsRetired,
    [property: JsonRequired] bool OwnedIdentitiesAbsent,
    [property: JsonRequired] bool OwnedResourcesAbsent,
    [property: JsonRequired] bool NativeSetupAbsent,
    [property: JsonRequired] bool MappedSecretsAbsent,
    [property: JsonRequired] bool BorrowedPreserved,
    [property: JsonRequired] bool PrivateDestroyed,
    [property: JsonRequired] int Registrations,
    [property: JsonRequired] int PendingDeliveries,
    [property: JsonRequired] int PendingWork)
{
    public override string ToString() => "[RotationMutationCleanup]";
}

internal interface IInfisicalRotationMutationSource
{
    ValueTask<RotationMutationBinding> OpenAsync(RotationMutationRoot root, RotationMaterialPacket baseline,
        SecretMaterial setupCapability, CancellationToken token);
    ValueTask<RotationMutationArm> ArmAsync(RotationMutationBinding binding, CancellationToken token);
    ValueTask<RotationMutationSettlement> SettleAsync(RotationMutationArm arm,
        RotationMutationReceipt receipt, CancellationToken token);
    ValueTask<RotationMutationAuthentication> AuthenticateAsync(RotationMutationArm arm,
        RotationMaterialPacket actual, RotationMaterialPacket wrong, CancellationToken token);
    ValueTask<RotationMutationRecovery> RecoverAsync(RotationMutationRoot root, CancellationToken token);
    ValueTask<RotationMutationCleanup> ReleaseAsync(RotationMutationRelease release, CancellationToken token);
}
