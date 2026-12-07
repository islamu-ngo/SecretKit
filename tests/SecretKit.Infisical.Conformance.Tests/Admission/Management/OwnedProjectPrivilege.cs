using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class OwnedProjectPrivilege
{
    private readonly ProjectFamilyContext context;
    private readonly LegacyPrivilegeSelection scope;
    private ManagementReceipt? createReceipt;

    internal OwnedProjectPrivilege(ProjectFamilyContext context, LegacyPrivilegeSelection scope, string slug)
    {
        (this.context, this.scope, Slug) = (context, scope, slug);
        context.Cleanup(CleanAsync);
    }

    internal string Slug { get; }
    internal string? AcknowledgedId { get; private set; }
    internal void Capture(ManagementReceipt receipt) => createReceipt = receipt;

    internal bool Acknowledge(IdentityPrivilegeSummary value)
    {
        if (value.Slug != Slug || string.IsNullOrWhiteSpace(value.Id) || value.IsTemporary == true)
            return false;
        AcknowledgedId = value.Id;
        return true;
    }

    internal ValueTask<SecretOutcome<ManagementPage<IdentityPrivilegeSummary>>> Inventory(CancellationToken token) =>
        context.ExecuteAsync(() => IdentityPrivilegeOperations.ListProjectPrivileges(
            scope.OrganizationId, scope.ProjectId, scope.IdentityId), NativeIdentityRole.Observer, token);

    internal ValueTask<SecretOutcome<IdentityPrivilegeSummary>> Read(string id, CancellationToken token) =>
        context.ExecuteAsync(() => IdentityPrivilegeOperations.GetProjectPrivilege(
            scope.OrganizationId, scope.ProjectId, scope.IdentityId, id), NativeIdentityRole.Observer, token);

    internal static bool Complete(SecretOutcome<ManagementPage<IdentityPrivilegeSummary>> inventory) =>
        inventory.IsSuccess && inventory.Value.IsComplete &&
        inventory.Value.Items.Select(row => row.Id).Distinct().Count() == inventory.Value.Items.Count;

    internal bool MatchesCoordinate(IdentityPrivilegeSummary row, string id) => row.Id == id && row.Slug == Slug;

    internal async ValueTask<bool> AbsentAsync(
        SecretOutcome<ManagementPage<IdentityPrivilegeSummary>> inventory, CancellationToken token) =>
        Complete(inventory) && !inventory.Value.Items.Any(row => row.Id == AcknowledgedId || row.Slug == Slug) &&
        (AcknowledgedId is { } id
            ? AbsenceWitness.Concealed(await Read(id, token))
            : createReceipt?.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched);

    private async ValueTask<bool> CleanAsync(CancellationToken token)
    {
        string? id = AcknowledgedId;
        if (id is null && createReceipt?.Evidence is not (DispatchEvidence.Rejected or DispatchEvidence.NotDispatched))
            return false;
        var inventory = await Inventory(token);
        if (!Complete(inventory)) return false;
        var candidates = inventory.Value.Items.Where(row => row.Id == id || row.Slug == Slug).ToArray();
        if (candidates.Length == 0) return await AbsentAsync(inventory, token);
        if (id is null || candidates.Length != 1 || !MatchesCoordinate(candidates[0], id)) return false;
        var exact = await Read(id, token);
        if (!exact.IsSuccess || !MatchesCoordinate(exact.Value, id)) return false;
        var removed = await context.ExecuteAsync(() => IdentityPrivilegeOperations.DeleteProjectPrivilege(
            scope.OrganizationId, scope.ProjectId, scope.IdentityId, id), NativeIdentityRole.Setup, token);
        return removed.IsSuccess && await AbsentAsync(await Inventory(token), token);
    }
}
