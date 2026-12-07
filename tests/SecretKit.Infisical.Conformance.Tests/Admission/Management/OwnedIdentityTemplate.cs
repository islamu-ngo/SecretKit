using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class OwnedIdentityTemplate
{
    internal enum DeletionReadiness { Unverified, Absent, Ready }

    private readonly ProjectFamilyContext context;
    private readonly IdentityTemplateAuthMethod method;
    private readonly string name;
    private readonly string? renamed;
    private ManagementReceipt? receipt;
    private bool rejectedLocally;

    internal OwnedIdentityTemplate(ProjectFamilyContext context, IdentityTemplateAuthMethod method,
        string name, string? renamed = null)
    {
        (this.context, this.method, this.name, this.renamed) = (context, method, name, renamed);
        context.Cleanup(CleanAsync);
    }

    internal string? Id { get; private set; }
    internal void Capture(ManagementReceipt value) => receipt = value;
    internal void RejectLocally() => rejectedLocally = true;

    internal bool Acknowledge(IdentityTemplateSummary row)
    {
        // The typed create response has already checked the organization.
        if (row.Name != name || row.AuthMethod != method || string.IsNullOrWhiteSpace(row.Id)) return false;
        Id = row.Id;
        return true;
    }

    private bool Alias(string candidate) => candidate == name || candidate == renamed;
    private bool Identifies(IdentityTemplateSummary row) => row.Id == Id || Alias(row.Name);

    internal ValueTask<SecretOutcome<ManagementPage<IdentityTemplateSummary>>> Inventory(CancellationToken token) =>
        context.ExecuteAsync(() => IdentityTemplateOperations.ListIdentityTemplates(context.OrganizationId, method),
            NativeIdentityRole.Observer, token);

    private ValueTask<SecretOutcome<IdentityTemplateSummary>> Read(string id, CancellationToken token) =>
        context.ExecuteAsync(() => IdentityTemplateOperations.GetIdentityTemplate(context.OrganizationId, id),
            NativeIdentityRole.Observer, token);

    private static bool Complete(SecretOutcome<ManagementPage<IdentityTemplateSummary>> inventory) =>
        inventory.IsSuccess && inventory.Value.IsComplete &&
        inventory.Value.Items.Select(row => row.Id).Distinct(StringComparer.Ordinal).Count() == inventory.Value.Items.Count;

    internal bool Omits(SecretOutcome<ManagementPage<IdentityTemplateSummary>> inventory) =>
        Complete(inventory) && !inventory.Value.Items.Any(Identifies);

    internal async ValueTask<DeletionReadiness> CheckDeletionAsync(CancellationToken token)
    {
        if (Id is not { } id) return DeletionReadiness.Unverified;
        var inventory = await Inventory(token);
        if (!Complete(inventory)) return DeletionReadiness.Unverified;
        var rows = inventory.Value.Items.Where(Identifies).ToArray();
        var exact = await Read(id, token);
        if (rows.Length == 0)
            return AbsenceWitness.Concealed(exact) ? DeletionReadiness.Absent : DeletionReadiness.Unverified;
        if (rows.Length != 1 || rows[0].Id != id || !Alias(rows[0].Name) ||
            rows[0].AuthMethod != method || !exact.IsSuccess || exact.Value.Id != id ||
            exact.Value.AuthMethod != method || exact.Value.Name != rows[0].Name)
            return DeletionReadiness.Unverified;
        var usage = await context.ExecuteAsync(() => IdentityTemplateOperations.GetIdentityTemplateUsage(
            context.OrganizationId, id), NativeIdentityRole.Observer, token);
        return usage.IsSuccess && usage.Value.IsComplete && usage.Value.Items.Count == 0
            ? DeletionReadiness.Ready : DeletionReadiness.Unverified;
    }

    private async ValueTask<bool> CleanAsync(CancellationToken token)
    {
        if (Id is not { } id)
            return (rejectedLocally || receipt?.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched) &&
                Omits(await Inventory(token));
        switch (await CheckDeletionAsync(token))
        {
            case DeletionReadiness.Absent: return true;
            case DeletionReadiness.Ready: break;
            default: return false;
        }
        var deleted = await context.ExecuteAsync(() => IdentityTemplateOperations.DeleteIdentityTemplate(
            context.OrganizationId, id), NativeIdentityRole.Setup, token);
        return deleted.IsSuccess && AbsenceWitness.Concealed(await Read(id, token)) && Omits(await Inventory(token));
    }
}
