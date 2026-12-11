using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class OwnedIdentityCleanup
{
    private readonly ProjectFamilyContext context;
    private readonly string? project;
    private readonly string name;
    private readonly string? renamed;
    private readonly bool skipPatchWhenUnprotected;
    private readonly bool directDeleteWithUniqueInventory;
    private ManagementReceipt? createReceipt;
    internal string? AcknowledgedId { get; private set; }

    internal OwnedIdentityCleanup(ProjectFamilyContext context, string? project, string name, string? renamed = null,
        bool skipPatchWhenUnprotected = false, bool directDeleteWithUniqueInventory = false)
    {
        (this.context, this.project, this.name, this.renamed) = (context, project, name, renamed);
        this.skipPatchWhenUnprotected = skipPatchWhenUnprotected;
        this.directDeleteWithUniqueInventory = directDeleteWithUniqueInventory;
        context.Cleanup(CleanAsync);
    }

    internal void Capture(ManagementReceipt receipt) => createReceipt = receipt;

    internal bool Acknowledge(IdentitySummary identity)
    {
        if (createReceipt?.Evidence != DispatchEvidence.Applied || identity.Name != name ||
            !InScope(identity) || string.IsNullOrWhiteSpace(identity.Id)) return false;
        AcknowledgedId = identity.Id;
        return true;
    }

    private bool InScope(IdentitySummary identity) => IdentitiesEffects.MatchesProject(identity.ProjectId, project) &&
        (identity.OrganizationId is not { IsPresent: true, IsNull: false } org ||
            org.Value == context.OrganizationId);

    private bool IsAlias(string value) => value == name || value == renamed;

    private bool CompleteInventory(SecretOutcome<ManagementPage<IdentitySummary>> inventory) =>
        inventory.IsSuccess && inventory.Value.IsComplete &&
        (!directDeleteWithUniqueInventory ||
            inventory.Value.Items.Select(row => row.Id).Distinct(StringComparer.Ordinal).Count() == inventory.Value.Items.Count);

    private ValueTask<SecretOutcome<ManagementPage<IdentitySummary>>> Inventory(CancellationToken token) =>
        context.ExecuteAsync(() => project is null
            ? IdentityOperations.ListOrganizationIdentities(context.OrganizationId)
            : IdentityOperations.ListProjectIdentities(context.OrganizationId, project), NativeIdentityRole.Observer, token);

    private ValueTask<SecretOutcome<IdentitySummary>> Read(string id, CancellationToken token) =>
        context.ExecuteAsync(() => project is null
            ? IdentityOperations.GetOrganizationIdentity(context.OrganizationId, id)
            : IdentityOperations.GetProjectIdentity(context.OrganizationId, project, id), NativeIdentityRole.Observer, token);

    private async ValueTask<bool> CleanAsync(CancellationToken token)
    {
        string? id = AcknowledgedId;
        // A possibly dispatched create without a valid acknowledgement has no cleanup authority.
        if (id is null && createReceipt?.Evidence is not (DispatchEvidence.NotDispatched or DispatchEvidence.Rejected))
            return false;
        var inventory = await Inventory(token);
        if (!CompleteInventory(inventory)) return false;
        var candidates = inventory.Value.Items.Where(row => row.Id == id || IsAlias(row.Name)).ToArray();
        if (id is null) return candidates.Length == 0;

        var exact = await Read(id, token);
        if (candidates.Length == 0) return AbsenceWitness.Concealed(exact);
        if (candidates.Length != 1 || candidates[0].Id != id || !IsAlias(candidates[0].Name) ||
            !InScope(candidates[0]) || !exact.IsSuccess || exact.Value.Id != id ||
            exact.Value.Name != candidates[0].Name || !InScope(exact.Value))
            return false;

        if (!directDeleteWithUniqueInventory &&
            (!skipPatchWhenUnprotected || exact.Value.HasDeleteProtection is not { IsPresent: true, Value: false }))
        {
            var cleared = await context.ExecuteAsync(() => project is null
                ? IdentityOperations.UpdateOrganizationIdentity(context.OrganizationId, id, deleteProtection: false)
                : IdentityOperations.UpdateProjectIdentity(context.OrganizationId, project, id, deleteProtection: false),
                NativeIdentityRole.Setup, token);
            if (!cleared.IsSuccess || cleared.Value.Id != id || !IsAlias(cleared.Value.Name) || !InScope(cleared.Value))
                return false;
        }
        var deleted = await context.ExecuteAsync(() => project is null
            ? IdentityOperations.DeleteOrganizationIdentity(context.OrganizationId, id)
            : IdentityOperations.DeleteProjectIdentity(context.OrganizationId, project, id), NativeIdentityRole.Setup, token);
        exact = await Read(id, token);
        inventory = await Inventory(token);
        return deleted.IsSuccess && AbsenceWitness.Concealed(exact) &&
            CompleteInventory(inventory) &&
            !inventory.Value.Items.Any(row => row.Id == id || IsAlias(row.Name));
    }
}
