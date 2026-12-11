using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class RotationMutationTrial : IAsyncDisposable
{
    private readonly IInfisicalRotationMutationSource source;
    private readonly RotationMutationInput input;
    private readonly RotationMaterialPacket baseline;
    private readonly HashSet<string> events = new(StringComparer.Ordinal);
    private long sequence = -1;
    private DateTimeOffset at;
    private bool armed;
    private bool settled;
    private bool authenticated;
    private bool closed;
    private InfisicalRotationReceipt? live;
    private RotationMutationReceipt? returned;
    internal RotationMutationRoot Root { get; }
    internal RotationMutationBinding Binding { get; private set; } = null!;
    internal RotationMutationArm Arm { get; private set; } = null!;
    internal RotationMutationSettlement Settlement { get; private set; } = null!;

    private RotationMutationTrial(IInfisicalRotationMutationSource source, RotationMutationInput input,
        RotationMutationRoot root, RotationMaterialPacket baseline)
    {
        this.source = source;
        this.input = input;
        Root = root;
        this.baseline = baseline;
    }

    internal static async ValueTask<RotationMutationTrial> OpenAsync(IInfisicalRotationMutationSource source,
        RotationMutationInput input, NativeCaseDefinition row, InfisicalRotationAction action,
        InfisicalRotationPrecondition precondition, NativeCaseProbe probe, CancellationToken token)
    {
        var m = input.Material;
        Require(RotationMaterialTrial.Text(m.DeploymentId) && RotationMaterialTrial.Text(m.SourceIdentity) &&
            m.SourceIdentity is not ("setup" or "runtime" or "denied" or "administrative" or "observer") &&
            RotationMaterialTrial.Text(m.ClockEpoch) && Enum.IsDefined(m.Source) &&
            Guid.TryParseExact(m.ProjectId, "D", out var project) && project != Guid.Empty &&
            Guid.TryParseExact(m.RotationId, "D", out var rotation) && rotation != Guid.Empty &&
            RotationMaterialTrial.Text(m.Environment) && RotationMaterialTrial.Text(m.Folder) &&
            m.Folder.StartsWith('/') && m.Folder != "/" && RotationMaterialTrial.Text(m.SetupCapability) &&
            m.TimeoutSeconds is >= 1 and <= 900 && m.MaximumItems is > 0 and <= 4096 &&
            input.MaximumOriginalDeliveries is > 0 and <= 4096 &&
            m.AllowedActions is { Length: > 0 } && m.DeniedActions is { Length: > 0 } &&
            m.AllowedActions.All(RotationMaterialTrial.Text) && m.DeniedActions.All(RotationMaterialTrial.Text) &&
            !m.AllowedActions.Intersect(m.DeniedActions, StringComparer.Ordinal).Any() &&
            (!row.Key.Variant.StartsWith("profile.", StringComparison.Ordinal) ||
                row.Key.Variant == "profile." + m.Profile), "missing-input");
        var packet = new RotationMaterialPacket(m.Profile, m.Kind, m.Generation, m.Fields);
        var materialRoot = new RotationMaterialRoot(Guid.NewGuid().ToString("D"), Guid.NewGuid().ToString("N"),
            row.Key.Identity, NativeEnvironment.AdmittedRuntimeRelease, m.DeploymentId, m.SourceIdentity, m.ClockEpoch, m.Source,
            m.ProjectId, m.Environment, m.Folder, m.RotationId, m.Profile, m.Kind, m.Generation);
        var root = new RotationMutationRoot(materialRoot, Guid.NewGuid().ToString("N"), action, precondition);
        var trial = new RotationMutationTrial(source, input, root, packet);
        try
        {
            using var capability = SecretMaterial.FromText(m.SetupCapability);
            using var deadline = trial.Deadline(token);
            var binding = await source.OpenAsync(root, packet, capability, deadline.Token);
            trial.Stamp(binding.Stamp);
            Require(binding.OwnedSetup && binding.SetupSettled && binding.ConfigurationAndMappingMatch &&
                binding.ExactMaterialKnown && binding.CompleteBackendInventory && binding.IndependentJournals &&
                binding.AdminAccepted && binding.WrongAdminRejected && binding.ValidAdminRechecked);
            trial.RequireOpenOwnership(binding);
            trial.Binding = binding;
            return trial;
        }
        catch
        {
            try { await trial.DisposeAsync(); }
            catch (Exception) { probe.MarkCleanupIncomplete(); }
            throw;
        }
    }

    internal async ValueTask ArmAsync(InfisicalRotationReceipt receipt, CancellationToken token)
    {
        Require(!closed && !armed && receipt.Action == Root.Action && receipt.Dispatch == InfisicalRotationDispatch.NotDispatched);
        live = receipt;
        armed = true;
        using var deadline = Deadline(token);
        var arm = await source.ArmAsync(Binding, deadline.Token);
        Stamp(arm.Stamp);
        Require(arm.Binding == Binding && arm.CaptureArmed && arm.ExclusiveOriginalWindow &&
            arm.Stamp.RegistrationId != Binding.Stamp.RegistrationId);
        Arm = arm;
    }
    internal RotationMutationReceipt Snapshot(SecretErrorCategory? status) =>
        returned = RotationMutationReceipt.Capture(Root, live ?? throw new NativeCaseFailureException("contract-mismatch"), status);

    internal async ValueTask<RotationMaterialInput> SettleAsync(RotationMutationReceipt receipt, CancellationToken token)
    {
        Require(!closed && armed && !settled && Arm is not null);
        settled = true;
        Require(receipt.AttemptId == Root.AttemptId && receipt.Action == Root.Action);
        using var deadline = Deadline(token);
        var s = await source.SettleAsync(Arm!, receipt, deadline.Token);
        Stamp(s.Stamp, Arm!.Stamp.RegistrationId);
        Require(s.Arm == Arm && s.Receipt == receipt && Enum.IsDefined(s.Outcome) &&
            s.OriginalRequests is >= 0 and <= 1 && s.OriginalCommits is >= 0 and <= 1 &&
            s.OriginalCommits <= s.OriginalRequests &&
            s.OriginalBackendDeliveries >= 0 && s.OriginalBackendDeliveries <= input.MaximumOriginalDeliveries &&
            s.QueuedBackendDeliveries >= 0 && s.QueuedBackendDeliveries <= input.MaximumOriginalDeliveries &&
            s.OriginalTerminal && s.ExcludesLateWork && s.CompleteDeliveryInventory && s.NoReplay &&
            s.PendingDeliveries == 0 && s.PendingWork == 0);
        bool noDispatch = receipt.Dispatch == InfisicalRotationDispatch.NotDispatched;
        bool rejected = receipt.Dispatch == InfisicalRotationDispatch.Rejected;
        Require(!noDispatch || s.OriginalRequests == 0);
        Require(!rejected || s.OriginalRequests == 1 && s.OriginalCommits == 0);
        Require(!(noDispatch || rejected) || s.Outcome == RotationMutationOutcome.NonApplied &&
            s.OriginalBackendDeliveries == 0);
        // Unknown is a dispatch classification, not a non-occurrence oracle.
        // Partial is a terminal source outcome, never silently promoted to Applied.
        Require(receipt.Status != null || s.Outcome == RotationMutationOutcome.Applied &&
            s.OriginalRequests == 1 && s.OriginalCommits == 1, "effect-mismatch");
        Require(s.Outcome != RotationMutationOutcome.NonApplied || s.OriginalCommits == 0 &&
            s.OriginalBackendDeliveries == 0, "effect-mismatch");
        Require(s.Outcome != RotationMutationOutcome.Applied || s.OriginalRequests == 1 &&
            s.OriginalCommits == 1, "effect-mismatch");
        Require(s.Outcome != RotationMutationOutcome.Partial || s.OriginalRequests == 1 &&
            (s.OriginalCommits > 0 || s.OriginalBackendDeliveries > 0), "effect-mismatch");
        Require(s.ConfigurationMatchesOutcome && s.MappingPreserved &&
            s.CompleteCredentialHistory && s.IdentityRetirementQualified, "effect-mismatch");
        if (s.OriginalBackendDeliveries > 0)
            Require(s.EventAttemptId == Root.AttemptId && s.Event == (Root.Action == InfisicalRotationAction.RotateSecrets ?
                RotationMutationEvent.OriginalManual : RotationMutationEvent.ScheduledOpportunity), "effect-mismatch");

        long initialGeneration = input.Material.Generation;
        bool changed = s.Generation != initialGeneration;
        // Even a partial original outcome must include the already-accounted queued work.
        Require(s.Generation >= initialGeneration &&
            s.Generation - initialGeneration >= s.QueuedBackendDeliveries, "effect-mismatch");
        if (s.Outcome != RotationMutationOutcome.Partial)
        {
            int originalAdvance = s.Outcome == RotationMutationOutcome.Applied &&
                Root.Action != InfisicalRotationAction.DisableAutomaticRotation ? 1 : 0;
            Require(s.Generation - initialGeneration == (long)s.QueuedBackendDeliveries + originalAdvance,
                "effect-mismatch");
        }
        if (s.Outcome == RotationMutationOutcome.Applied)
        {
            bool manual = Root.Action == InfisicalRotationAction.RotateSecrets;
            bool enable = Root.Action == InfisicalRotationAction.EnableAutomaticRotation;
            Require(s.EventAttemptId == Root.AttemptId, "effect-mismatch");
            if (manual)
                Require(s.Event == RotationMutationEvent.OriginalManual && changed &&
                    s.OriginalBackendDeliveries > 0, "effect-mismatch");
            else
                Require(s.Enabled == enable && s.Event == RotationMutationEvent.ScheduledOpportunity &&
                    s.QualifiedOpportunity && s.QueueTerminalBeforeOpportunity &&
                    s.InjectedClock == (Root.Material.Source == RotationMaterialSource.ControlledFixture) &&
                    s.OpportunityBaselineGeneration == initialGeneration + s.QueuedBackendDeliveries &&
                    (enable ? s.OriginalBackendDeliveries > 0 :
                        s.OriginalBackendDeliveries == 0), "effect-mismatch");
        }
        else if (s.Outcome == RotationMutationOutcome.NonApplied)
            Require(s.Event == RotationMutationEvent.None, "effect-mismatch");
        if (changed && s.Outcome != RotationMutationOutcome.Partial)
            Require(s.PreviousActiveAccepted == RotationMaterialProfile.For(Root.Material.Profile).Overlap &&
                s.OverwrittenRetired, "effect-mismatch");
        if (Root.Material.Profile == InfisicalRotationProfile.GcpServiceAccountKey)
        {
            // One complete key file, not split mappings. A key change cannot
            // silently replace the immutable selected service-account target.
            byte[] before = [];
            byte[] after = [];
            try
            {
                Require(s.Fields is { Length: 1 } && s.Fields[0].Field == "serviceAccountKey", "effect-mismatch");
                before = Encoding.UTF8.GetBytes(input.Material.Fields[0].Value);
                after = Encoding.UTF8.GetBytes(s.Fields[0].Value);
                using var oldKey = JsonDocument.Parse(before);
                using var currentKey = JsonDocument.Parse(after);
                Require(oldKey.RootElement.TryGetProperty("client_email", out var oldEmail) &&
                    currentKey.RootElement.TryGetProperty("client_email", out var currentEmail) &&
                    oldEmail.ValueKind == JsonValueKind.String && currentEmail.ValueKind == JsonValueKind.String &&
                    RotationMaterialTrial.Text(oldEmail.GetString()) &&
                    currentEmail.GetString() == oldEmail.GetString(), "effect-mismatch");
            }
            finally { CryptographicOperations.ZeroMemory(before); CryptographicOperations.ZeroMemory(after); }
        }
        Require(s.Ownership.Continues(Binding.Ownership) && s.Ownership.AccountsForRetirements(Root, s.Generation, s.QueuedBackendDeliveries) &&
            s.Ownership.Generations.Length > 0 &&
            s.Ownership.Generations[^1].Generation == s.Generation, "effect-mismatch");
        Settlement = s;
        return input.Material with { Generation = s.Generation, Fields = s.Fields };
    }

    internal async ValueTask AuthenticateAsync(RotationMaterialPacket actual, CancellationToken token)
    {
        Require(!closed && settled && !authenticated);
        authenticated = true;
        using var expected = new RotationMaterialPacket(Root.Material.Profile, Root.Material.Kind,
            Settlement.Generation, Settlement.Fields);
        Require(actual.Matches(expected), "effect-mismatch");
        using var wrong = actual.Wrong();
        using var deadline = Deadline(token);
        var f = await source.AuthenticateAsync(Arm, actual, wrong, deadline.Token);
        Stamp(f.Stamp, Arm.Stamp.RegistrationId);
        Require(f.Arm == Arm && f.Generation == Settlement.Generation && f.ExactSuppliedMaterial &&
            f.CoherentGeneration && f.FreshSessions && f.IndependentBackend &&
            f.Valid == BackendAuthentication.Accepted && f.Wrong == BackendAuthentication.Rejected &&
            f.Recheck == BackendAuthentication.Accepted &&
            f.AllowedActions.SequenceEqual(input.Material.AllowedActions) &&
            f.DeniedActions.SequenceEqual(input.Material.DeniedActions), "effect-mismatch");
    }

    public async ValueTask DisposeAsync()
    {
        if (closed) return;
        closed = true;
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            RotationMutationReceipt? Current() => live is null ? null :
                RotationMutationReceipt.Capture(Root, live, returned is null ? SecretErrorCategory.Unknown : returned.Status);
            var local = Current();
            Require(returned is null || returned == local, "cleanup-incomplete");
            var recovery = await source.RecoverAsync(Root, deadline.Token);
            Stamp(recovery.Stamp, Arm?.Stamp.RegistrationId ?? (armed ? null : Binding?.Stamp.RegistrationId));
            Require((Arm is null || recovery.Registrations == 2) && (armed || recovery.Registrations == 1) &&
                Current() == local, "cleanup-incomplete");
            var release = RotationMutationRelease.Admit(Root, input, recovery, local, Settlement, Binding);
            var c = await source.ReleaseAsync(release, deadline.Token);
            Require(c.Root == Root && c.OriginalTerminal && c.ExcludesLateWork && c.CompleteInventory &&
                c.CapturedSetsRetired && c.OwnedIdentitiesAbsent && c.OwnedResourcesAbsent &&
                c.NativeSetupAbsent && c.MappedSecretsAbsent && c.BorrowedPreserved && c.PrivateDestroyed &&
                c.Registrations == 0 && c.PendingDeliveries == 0 && c.PendingWork == 0 && Current() == local, "cleanup-incomplete");
        }
        catch (Exception) { throw new NativeCaseFailureException("cleanup-incomplete"); }
        finally { baseline.Dispose(); }
    }

    private void RequireOpenOwnership(RotationMutationBinding binding)
    {
        var o = binding.Ownership;
        Require(o.Retirements.Length == 0 && o.Generations.Length == 2 && o.Generations[0].Generation == Root.Material.Generation - 1 &&
            o.Generations[1].Generation == Root.Material.Generation && o.OwnedResources.Contains(o.SetupResource) &&
            o.Generations.All(g => RotationMaterialTrial.Text(g.Identity) && RotationMaterialTrial.Text(g.Resource) &&
                o.OwnedIdentities.Contains(g.Identity) && o.OwnedResources.Contains(g.Resource)));
    }

    private void Stamp(RotationMutationStamp stamp, string? registration = null)
    {
        Require(stamp.Root == Root && RotationMaterialTrial.Text(stamp.RegistrationId) &&
            (registration is null || stamp.RegistrationId == registration) &&
            RotationMaterialTrial.Text(stamp.EventId) && events.Add(stamp.EventId) &&
            stamp.Sequence > sequence && stamp.At != default && stamp.At.Offset == TimeSpan.Zero &&
            stamp.At >= at && stamp.ClockAuthority == "provider-application-clock");
        sequence = stamp.Sequence;
        at = stamp.At;
    }
    private CancellationTokenSource Deadline(CancellationToken token)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(input.Material.TimeoutSeconds));
        return deadline;
    }
    private static void Require(bool value, string code = "observer-unavailable") => RotationMaterialTrial.Require(value, code);
    public override string ToString() => "[RotationMutationTrial]";
}
