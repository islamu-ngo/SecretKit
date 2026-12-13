namespace SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;

internal sealed partial class RoleFixtureJournal
{
    internal static Snapshot CopyStatusDeniedVaultRecoverSnapshot(Snapshot state) => state with
    {
        Selector = state.Selector with { },
        Resources = state.Resources.Select(r => r with { }).ToArray(),
        RecoverVault = state.RecoverVault is not { } slot ? null : slot with
        { Baseline = CopySettings(slot.Baseline), Selected = CopySettings(slot.Selected) }
    };
    internal static bool SameStatusDeniedVaultRecoverSnapshot(Snapshot expected, Snapshot actual) =>
        expected is not null && actual is not null && expected.Resources.SequenceEqual(actual.Resources) &&
        ((expected.RecoverVault is null && actual.RecoverVault is null) ||
            expected.RecoverVault is { } e && actual.RecoverVault is { } a &&
            VaultAdministrationEffects.SameConfiguration(e.Baseline, a.Baseline) &&
            VaultAdministrationEffects.SameConfiguration(e.Selected, a.Selected) &&
            (a with { Baseline = e.Baseline, Selected = e.Selected }) == e) &&
        (actual with { Resources = expected.Resources, RecoverVault = expected.RecoverVault }) == expected;

    internal static bool StatusDeniedVaultRecoverRoot(Snapshot state)
    {
        if (state is null || !VaultFixtureProvisioner.StatusDeniedVaultRecoverSelector(state.Selector) ||
            string.IsNullOrWhiteSpace(state.Owner) || state.Owner.Length > 128 || state.Selector.Nonce == Guid.Empty ||
            new[] { state.Selector.Scope, state.Selector.Operation, state.Selector.Variant, state.Selector.Case }
                .Any(value => string.IsNullOrWhiteSpace(value) || value.Length > 1024) ||
            state.LeaseId == Guid.Empty || state.Resources is not { Length: 3 } ||
            state.Resources.Any(r => r is null || string.IsNullOrEmpty(r.Id) || r.Borrowed) ||
            state.RecoverVault is not { Baseline: { Policies.Length: 0 } b, Selected: { Policies.Length: 0 } s } slot ||
            string.IsNullOrEmpty(slot.VaultId) || string.IsNullOrEmpty(slot.DeletedVaultId) ||
            state.PrivateEndpoint is not null || state.Settings is not null || state.DeleteVault is not null ||
            state.PurgeDeletedVault is not null || state.CreateOrUpdateVault is not null ||
            state.NotificationAbsentCreate is not null || state.StatusSucceededDeleteVault is not null ||
            state.StatusVaultRecoverCancellationBaseline is not null || state.StatusVaultUpdateCancellationBaseline is not null ||
            !b.Rbac || b.PurgeProtection || !b.PublicNetworkAccess ||
            !VaultAdministrationEffects.SameConfiguration(b, s)) return false;
        _ = b.Build(); _ = s.Build();
        string[] v = slot.VaultId.Split('/');
        if (!(v.Length == 9 && v[1] == "subscriptions" && Guid.TryParseExact(v[2], "D", out var subscription) &&
            subscription != Guid.Empty && v[3] == "resourceGroups" && !string.IsNullOrEmpty(v[4]) &&
            v[5] == "providers" && v[6] == "Microsoft.KeyVault" && v[7] == "vaults" &&
            v[8].Length == 24 && v[8].StartsWith("skv", StringComparison.Ordinal) && v[8][3..].All(char.IsAsciiHexDigit) &&
            state.Resources[0].Id == slot.VaultId && !state.Resources[0].CleanupOnly &&
            state.Resources[1] is
            {
                CleanupOnly: true, CreateAttempted: false, DeleteAttempted: false,
                SelectedAttempted: false, InvocationTerminated: false
            } secret &&
            secret.ActiveDispatch == Guid.Empty && secret.Id == slot.VaultId + "/secrets/" + VaultFixtureProvisioner.Canary &&
            state.Resources[2] is { CleanupOnly: false, SelectedAttempted: false } deleted &&
            deleted.Id == slot.DeletedVaultId &&
            deleted.Id == $"/subscriptions/{v[2]}/providers/Microsoft.KeyVault/locations/{b.Location}/deletedVaults/{v[8]}")) return false;
        return slot.InvocationDispatch == Guid.Empty
            ? slot.SettledDispatch == Guid.Empty && slot.Disposition == RecoverVaultDisposition.None &&
                slot.DeletedBaselineSha256 is null && !state.Resources[0].SelectedAttempted
            : slot.DeletedBaselineSha256 is { Length: 64 } hash && hash.All(char.IsAsciiHexDigit) &&
                state.Resources[0].SelectedAttempted && state.Resources[0].CreateAttempted && state.Resources[2].CreateAttempted &&
                (slot.SettledDispatch == Guid.Empty ? slot.Disposition == RecoverVaultDisposition.None &&
                    state.Resources[0].ActiveDispatch == slot.InvocationDispatch && !state.Resources[0].DeleteAttempted :
                    slot.SettledDispatch == slot.InvocationDispatch && slot.Disposition == RecoverVaultDisposition.Recovered);
    }

    internal static Snapshot StatusDeniedVaultRecoverSelectedImage(Snapshot state, Guid dispatch, int edge, string? baselineHash = null) => state with
    {
        Revision = state.Revision + 1,
        RecoverVault = state.RecoverVault! with
        {
            InvocationDispatch = dispatch,
            DeletedBaselineSha256 = edge == 1 ? baselineHash : state.RecoverVault!.DeletedBaselineSha256,
            SettledDispatch = edge == 4 ? dispatch : Guid.Empty,
            Disposition = edge == 4 ? RecoverVaultDisposition.Recovered : RecoverVaultDisposition.None
        },
        Resources = state.Resources.Select((r, i) => i == 0 ? r with
        { SelectedAttempted = true, InvocationTerminated = edge is 2 or 4 or 5, ActiveDispatch = edge == 4 ? Guid.Empty : dispatch } : r).ToArray()
    };
    private static bool DeniedVaultRecoverSelectedEdge(Snapshot a, Snapshot b, Guid dispatch, int edge) =>
        dispatch != Guid.Empty && (edge == 5 || !a.Closing) &&
        a.RecoverVault is { SettledDispatch: var settled, Disposition: RecoverVaultDisposition.None } slot &&
        settled == Guid.Empty && a.Resources[0] is { CreateAttempted: true, DeleteAttempted: false, Absent: false } row &&
        a.Resources[2] is { CreateAttempted: true, DeleteAttempted: false, InvocationTerminated: true, Absent: false } tombstone &&
        tombstone.ActiveDispatch == Guid.Empty &&
        (edge == 1 ? a.Idle && slot.InvocationDispatch == Guid.Empty && !row.SelectedAttempted && row.InvocationTerminated &&
            b.RecoverVault!.DeletedBaselineSha256 is { Length: 64 } hash && hash.All(char.IsAsciiHexDigit) :
            slot.InvocationDispatch == dispatch && row.SelectedAttempted && row.ActiveDispatch == dispatch &&
            row.InvocationTerminated == (edge == 3)) &&
        SameStatusDeniedVaultRecoverSnapshot(StatusDeniedVaultRecoverSelectedImage(a, dispatch, edge, b.RecoverVault!.DeletedBaselineSha256), b);

    internal static Snapshot StatusDeniedVaultRecoverFixtureImage(Snapshot a, string id, Guid dispatch,
        VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction action, bool end, bool settled) => a with
        {
            Revision = a.Revision + 1,
            Resources = a.Resources.Select(r => r.Id != id ? r : end
                ? r with { InvocationTerminated = true, ActiveDispatch = settled ? Guid.Empty : dispatch }
                : r with
                {
                    CreateAttempted = r.CreateAttempted || action is VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareVault or
                        VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareDeleted,
                    DeleteAttempted = r.DeleteAttempted || action is VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupDelete or
                        VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupPurge,
                    InvocationTerminated = false,
                    ActiveDispatch = dispatch
                }).ToArray()
        };
    private static bool DeniedVaultRecoverFixtureEdge(Snapshot a, Snapshot b, string id, Guid dispatch,
        VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction action, bool end, bool settled)
    {
        var row = a.Resources.SingleOrDefault(r => r.Id == id);
        if (row is null || dispatch == Guid.Empty || dispatch == a.RecoverVault!.InvocationDispatch || !Enum.IsDefined(action)) return false;
        if (end)
            return !row.InvocationTerminated && row.ActiveDispatch == dispatch &&
                SameStatusDeniedVaultRecoverSnapshot(StatusDeniedVaultRecoverFixtureImage(a, id, dispatch, action, true, settled), b);
        var vault = a.Resources[0]; var deleted = a.Resources[2];
        bool allowed = action switch
        {
            VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareVault => !a.Closing &&
                id == vault.Id && !vault.CreateAttempted && !deleted.CreateAttempted,
            VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareDeleted => !a.Closing &&
                id == deleted.Id && !deleted.CreateAttempted && vault is { CreateAttempted: true, InvocationTerminated: true, DeleteAttempted: false },
            VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupDelete => a.Closing &&
                id == vault.Id && vault is { CreateAttempted: true, InvocationTerminated: true, DeleteAttempted: false } &&
                (!deleted.CreateAttempted || a.RecoverVault.Disposition == RecoverVaultDisposition.Recovered),
            VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupPurge => a.Closing && id == deleted.Id &&
                vault.CreateAttempted && !deleted.DeleteAttempted &&
                (vault.DeleteAttempted && vault.InvocationTerminated || deleted.CreateAttempted && deleted.InvocationTerminated &&
                    a.RecoverVault.InvocationDispatch == Guid.Empty),
            _ => false
        };
        return a.Idle && !row.Absent && allowed &&
            SameStatusDeniedVaultRecoverSnapshot(StatusDeniedVaultRecoverFixtureImage(a, id, dispatch, action, false, false), b);
    }
    internal static Snapshot StatusDeniedVaultRecoverAbsenceImage(Snapshot a) => a with
    { Revision = a.Revision + (a.Released ? 0 : 1), Resources = a.Resources.Select(r => r with { Absent = true }).ToArray() };
    private static bool DeniedVaultRecoverAbsenceEdge(Snapshot a, Snapshot b) =>
        a.Closing && a.Idle && (!a.Resources[0].CreateAttempted ||
            a.Resources[2] is { DeleteAttempted: true, InvocationTerminated: true } &&
            (a.Resources[0] is { DeleteAttempted: true, InvocationTerminated: true } ||
                a.RecoverVault!.InvocationDispatch == Guid.Empty && a.Resources[2].CreateAttempted)) &&
        SameStatusDeniedVaultRecoverSnapshot(StatusDeniedVaultRecoverAbsenceImage(a), b);

    private static (int Stage, Guid? Dispatch) ValidateDeniedVaultRecoverTransition(
        Snapshot state, Snapshot? previous, int stage, IReadOnlySet<Guid> dispatches)
    {
        if (!VaultFixtureProvisioner.StatusDeniedVaultRecoverSelector(state.Selector)) return (stage, null);
        if (state.Resources.Length == 0)
        {
            Require(state == new Snapshot(state.Owner, state.Selector, Guid.Empty, true, state.Resources) { Revision = state.Revision } &&
                (previous is null || previous.Resources.Length == 0));
            return (stage, null);
        }
        Require(StatusDeniedVaultRecoverRoot(state));
        if (previous is null)
        {
            Require(!state.Closing && state.RecoverVault is
            {
                InvocationDispatch: var d, SettledDispatch: var s,
                Disposition: RecoverVaultDisposition.None, DeletedBaselineSha256: null
            } && d == Guid.Empty && s == Guid.Empty &&
                state.Resources.All(r => !r.CreateAttempted && !r.DeleteAttempted && !r.SelectedAttempted &&
                    !r.InvocationTerminated && !r.Absent && r.ActiveDispatch == Guid.Empty));
            return (stage, null);
        }
        Require(StatusDeniedVaultRecoverRoot(previous));
        if (SameStatusDeniedVaultRecoverSnapshot(previous, state)) return (stage, null); // Exact in-memory retry; never another frame.
        Require(state.Revision == previous.Revision + 1);
        if (!previous.Closing && SameStatusDeniedVaultRecoverSnapshot(previous with { Closing = true, Revision = state.Revision }, state)) return (stage, null);
        var old = previous.RecoverVault!;
        var row = previous.Resources[0];
        if (old.InvocationDispatch == Guid.Empty && state.RecoverVault!.InvocationDispatch != Guid.Empty)
        {
            Require(stage == 0 && !dispatches.Contains(state.RecoverVault.InvocationDispatch) &&
                DeniedVaultRecoverSelectedEdge(previous, state, state.RecoverVault.InvocationDispatch, 1));
            return (1, state.RecoverVault.InvocationDispatch);
        }
        if (old.InvocationDispatch != Guid.Empty && old.SettledDispatch == Guid.Empty)
        {
            if (DeniedVaultRecoverSelectedEdge(previous, state, old.InvocationDispatch, 5))
            { Require(stage is 1 or 3); return (stage == 1 && !previous.Closing ? 2 : -1, null); }
            if (row.InvocationTerminated && DeniedVaultRecoverSelectedEdge(previous, state, old.InvocationDispatch, 3))
            { Require(stage == 2); return (3, null); }
            Require(stage == 3 && DeniedVaultRecoverSelectedEdge(previous, state, old.InvocationDispatch, 4));
            return (4, null);
        }
        if (previous.Idle)
        {
            if (DeniedVaultRecoverAbsenceEdge(previous, state)) return (stage, null);
            var started = state.Resources.Where(r => r.ActiveDispatch != Guid.Empty).ToArray();
            Require(started is [var startedRow] && !dispatches.Contains(startedRow.ActiveDispatch) &&
                DeniedVaultRecoverFixtureEdge(previous, state, startedRow.Id, startedRow.ActiveDispatch,
                    FixtureAction(previous.Closing, startedRow.Id == previous.Resources[0].Id), false, false));
            return (stage, started[0].ActiveDispatch);
        }
        var activeRows = previous.Resources.Where(r => r.ActiveDispatch != Guid.Empty).ToArray();
        Require(activeRows is [var activeRow] &&
            DeniedVaultRecoverFixtureEdge(previous, state, activeRow.Id, activeRow.ActiveDispatch,
                FixtureAction(activeRow.DeleteAttempted, activeRow.Id == previous.Resources[0].Id),
                true, state.Resources.Single(r => r.Id == activeRow.Id).ActiveDispatch == Guid.Empty));
        return (stage, null);

        static VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction FixtureAction(bool cleanup, bool vault) => (cleanup, vault) switch
        {
            (false, true) => VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareVault,
            (false, false) => VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.PrepareDeleted,
            (true, true) => VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupDelete,
            (true, false) => VaultFixtureProvisioner.StatusDeniedVaultRecoverFixtureAction.CleanupPurge
        };
    }
}
