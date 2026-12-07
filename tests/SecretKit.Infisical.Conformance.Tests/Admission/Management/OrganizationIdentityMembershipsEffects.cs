using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class OrganizationIdentityMembershipsEffects
{
    internal static string? UnavailableReason(NativeCaseDefinition d) => null;

    internal static async ValueTask ExecuteAsync(IdentityAuthContext c, bool controlledOrdering, CancellationToken token)
    {
        // The synthetic comparator and role labels are not a native collation or authority contract.
        if (!controlledOrdering || !c.Environment.Origin.IsLoopback || !c.Environment.AllowLoopbackDevelopmentHttp)
        {
            c.Probe.Effect(NativeObservation.Unavailable);
            return;
        }
        string org = c.OrganizationId;
        string prefix = ProjectFamilyContext.FreshName();
        (string Name, string Role)[] intended =
            [(prefix + "a", "member"), (prefix + "b", "fixture-z"), (prefix + "c", "fixture-a")];
        var baseline = await c.NeedAsync(() => IdentityOperations.ListOrganizationIdentities(org),
            NativeIdentityRole.Observer, token);
        c.Probe.Contract(baseline.IsComplete && baseline.Items.All(row =>
            !row.Name.Contains(prefix, StringComparison.Ordinal)), NativeFailure.MissingPrerequisite);
        var witnesses = new List<(IdentitySummary Identity, string Role)>();
        foreach (var (name, role) in intended)
        {
            var owned = new OwnedIdentityCleanup(c.Core, null, name);
            var created = await c.Core.NeedAsync(() => IdentityOperations.CreateOrganizationIdentity(org, name, role),
                NativeIdentityRole.Setup, token, owned.Capture);
            c.Probe.Contract(baseline.Items.All(row => row.Id != created.Id) &&
                witnesses.All(w => w.Identity.Id != created.Id) && owned.Acknowledge(created),
                NativeFailure.MissingPrerequisite);
            var prepared = await c.NeedAsync(() => IdentityOperations.GetOrganizationIdentity(org, created.Id),
                NativeIdentityRole.Observer, token);
            c.Probe.Contract(prepared.Name == name && prepared.HasDeleteProtection is { IsPresent: true, Value: false } &&
                prepared.Id == created.Id && prepared.AuthMethods.IsPresent && prepared.AuthMethods.Value.Count == 0,
                NativeFailure.MissingPrerequisite);
            c.Probe.Contract(prepared.Membership is { IsPresent: true, IsNull: false } &&
                prepared.Membership.Value.IdentityId == prepared.Id &&
                prepared.Membership.Value.Role is { IsPresent: true, IsNull: false } observedRole &&
                !string.IsNullOrWhiteSpace(observedRole.Value) && observedRole.Value == role,
                NativeFailure.MissingPrerequisite);
            witnesses.Add((prepared, prepared.Membership.Value.Role.Value));
        }
        OrganizationIdentityOrder orderBy = c.Variant == "orderBy.Role" ? OrganizationIdentityOrder.Role : OrganizationIdentityOrder.Name;
        ManagementListOrder order = c.Variant == "order.Descending" ? ManagementListOrder.Descending : ManagementListOrder.Ascending;
        string? search = c.Variant == "search.value" ? prefix : null;
        var ordered = witnesses.OrderBy(w => orderBy == OrganizationIdentityOrder.Role ? w.Role : w.Identity.Name,
            StringComparer.Ordinal);
        string[] expected = (order == ManagementListOrder.Descending ? ordered.Reverse() : ordered)
            .Select(w => w.Identity.Id).ToArray();
        var ownedIds = expected.ToHashSet(StringComparer.Ordinal);
        Func<ManagementRequest<ManagementPage<OrganizationIdentityMembershipSummary>>> request = () =>
            OrganizationIdentityMembershipOperations.ListOrganizationIdentityMemberships(org, 0, 100, orderBy, order, search);
        bool Match(ManagementPage<OrganizationIdentityMembershipSummary> page) => page.IsComplete &&
            page.Items.Where(i => ownedIds.Contains(i.IdentityId)).Select(i => i.IdentityId).SequenceEqual(expected) &&
            witnesses.All(w => page.Items.Any(i => i.IdentityId == w.Identity.Id && i.Identity.Name == w.Identity.Name &&
                i.Role == w.Role)) &&
            page.Items.All(i => i.Identity.OrganizationIdField is { IsPresent: true, IsNull: false } field ?
                field.Value == org : true) &&
            (search is null || page.Items.All(i => i.Identity.Name.Contains(search, StringComparison.Ordinal)));
        await c.CaseAsync(request, Match, async (_, ct) =>
        {
            ManagementPage<OrganizationIdentityMembershipSummary> independent = await c.NeedAsync(request,
                NativeIdentityRole.Observer, ct);
            return Match(independent) && witnesses.All(w =>
            {
                var owned = independent.Items.Single(i => i.IdentityId == w.Identity.Id);
                return owned.Identity.AuthMethods.IsPresent &&
                    owned.Identity.AuthMethods.Value.SequenceEqual(w.Identity.AuthMethods.Value);
            });
        }, token);
    }
}
