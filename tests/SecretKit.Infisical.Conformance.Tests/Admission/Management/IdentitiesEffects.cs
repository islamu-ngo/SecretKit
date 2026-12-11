using System.Globalization;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class IdentitiesEffects
{
    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        bool project = c.Operation.Contains("Project", StringComparison.Ordinal);
        if (project) await c.EnsureProjectAsync(token);
        if (c.Operation == "GetSelectedIdentityOrganization")
        {
            IdentityOrganization expected = await c.NeedAsync(
                () => IdentityOperations.GetSelectedIdentityOrganization(c.OrganizationId), NativeIdentityRole.Observer, token);
            await c.CaseAsync(() => IdentityOperations.GetSelectedIdentityOrganization(c.OrganizationId),
                value => value.Id == expected.Id && value.Name == expected.Name && value.Slug == expected.Slug,
                async (_, t) =>
                {
                    var observed = await c.NeedAsync(() => IdentityOperations.GetSelectedIdentityOrganization(c.OrganizationId),
                        NativeIdentityRole.Observer, t);
                    return observed.Id == expected.Id && observed.Name == expected.Name && observed.Slug == expected.Slug;
                }, token);
            return;
        }

        string name = ProjectFamilyContext.FreshName();
        string changed = ProjectFamilyContext.FreshName();
        string role = c.Required("identityRole");
        bool create = c.Operation.StartsWith("Create", StringComparison.Ordinal);
        bool update = c.Operation.StartsWith("Update", StringComparison.Ordinal);
        bool delete = c.Operation.StartsWith("Delete", StringComparison.Ordinal);
        IdentityAttribute[] baseline = [new("owned", name)];
        IdentityAttribute[]? metadata = c.Variant switch
        {
            "name.omitted" when update => [new("owned", changed)],
            "metadata.empty" => [],
            "metadata.value" => [new("owned", changed)],
            "metadata.values" => [new("owned", changed), new("second", name)],
            _ => null
        };
        bool? protection = c.Variant switch
        {
            "deleteProtection.true" => true,
            "deleteProtection.false" => false,
            _ => null
        };
        MembershipRole[]? roles = !project ? null : c.Variant switch
        {
            "roles.omitted" => null,
            "roles.empty" => [],
            "roles.relative-time" => [new(c.Required("projectIdentityRole"),
                DateTimeOffset.Parse(c.Required("roleStartsAt"), CultureInfo.InvariantCulture),
                c.Required("roleDuration"))],
            _ => [new(c.Required("projectIdentityRole"))]
        };
        string? newName = update && c.Variant != "name.omitted" ? changed : null;
        var owned = new OwnedIdentityCleanup(c, project ? c.ProjectId : null, name, newName);
        string id = "";
        bool baselineProtection = update && protection != true;
        if (!create)
        {
            IdentitySummary prepared = await c.NeedAsync(() => project
                ? IdentityOperations.CreateProjectIdentity(c.OrganizationId, c.ProjectId, name,
                    deleteProtection: baselineProtection, metadata: baseline)
                : IdentityOperations.CreateOrganizationIdentity(c.OrganizationId, name, role,
                    deleteProtection: baselineProtection, metadata: baseline),
                NativeIdentityRole.Setup, token, owned.Capture);
            c.Probe.Contract(owned.Acknowledge(prepared), NativeFailure.MissingPrerequisite);
            id = prepared.Id;
        }
        string? newRole = update && !project && c.Variant == "role.value" ? c.Required("updatedIdentityRole") : null;
        Func<ManagementRequest<IdentitySummary>> read = () => project
            ? IdentityOperations.GetProjectIdentity(c.OrganizationId, c.ProjectId, id)
            : IdentityOperations.GetOrganizationIdentity(c.OrganizationId, id);
        if (update)
        {
            var observedBaseline = await c.NeedAsync(read, NativeIdentityRole.Observer, token);
            c.Probe.Contract(Matches(observedBaseline, id, name, project ? c.ProjectId : null,
                baselineProtection, baseline), NativeFailure.MissingPrerequisite);
        }

        async ValueTask<bool> Observe(bool applied, CancellationToken t)
        {
            if (create)
            {
                var page = await c.NeedAsync(() => project
                    ? IdentityOperations.ListProjectIdentities(c.OrganizationId, c.ProjectId, limit: 100, search: name)
                    : IdentityOperations.ListOrganizationIdentities(c.OrganizationId), NativeIdentityRole.Observer, t);
                if (!page.IsComplete) throw new NativeCaseFailureException("observer-unavailable");
                IdentitySummary[] found = page.Items.Where(x => x.Name == name).ToArray();
                if (!applied) return found.Length == 0;
                if (found.Length != 1) return false;
                if (owned.AcknowledgedId is { } acknowledgedId && found[0].Id != acknowledgedId) return false;
                id = found[0].Id;
            }
            SecretOutcome<IdentitySummary> result = await c.ExecuteAsync(read, NativeIdentityRole.Observer, t);
            if (delete && applied)
                return await c.AbsentAsync(result, () => project
                    ? IdentityOperations.ListProjectIdentities(c.OrganizationId, c.ProjectId, search: name)
                    : IdentityOperations.ListOrganizationIdentities(c.OrganizationId),
                    new AbsenceTarget<IdentitySummary>(id, name, x => x.Id, x => x.Name), t);
            if (!result.IsSuccess) return false;
            IdentitySummary observed = result.Value;
            IdentityAttribute[] expectedMetadata = applied && (create || update) ? metadata ?? (create ? [] : baseline) : baseline;
            string expectedName = applied && update ? newName ?? name : name;
            bool expectedProtection = applied && (create || update)
                ? protection ?? baselineProtection : baselineProtection;
            if (!Matches(observed, id, expectedName, project ? c.ProjectId : null, expectedProtection, expectedMetadata))
                return false;
            if (!project)
            {
                return observed.Membership.IsPresent && observed.Membership.Value.IdentityId == id &&
                    observed.Membership.Value.Role.Value == (applied && update ? newRole ?? role : role);
            }
            if (!create || !applied || roles is null) return true;
            var membership = await c.NeedAsync(() => MembershipOperations.GetProjectIdentityMembership(
                c.OrganizationId, c.ProjectId, id), NativeIdentityRole.Observer, t);
            return membership.IdentityId == id && membership.Roles.Count == roles.Length &&
                roles.All(r => membership.Roles.Any(actual => actual.Role == r.Role &&
                    actual.IsTemporary == r.IsTemporary && (r.StartsAt is null ||
                        actual.Range is { IsPresent: true, IsNull: false } range && range.Value == r.RelativeDuration &&
                        actual.StartsAt is { IsPresent: true, IsNull: false } start &&
                        DateTimeOffset.Parse(start.Value, CultureInfo.InvariantCulture) == r.StartsAt)));
        }

        if (c.Operation.StartsWith("List", StringComparison.Ordinal))
        {
            bool search = project && c.Variant == "search.value";
            var fixtures = new List<(string Id, string Name)> { (id, name) };
            foreach (string fixtureName in search ? new[] { name + "b", changed } : [name + "b"])
            {
                var fixture = new OwnedIdentityCleanup(c, project ? c.ProjectId : null, fixtureName);
                var prepared = await c.NeedAsync(() => project
                    ? IdentityOperations.CreateProjectIdentity(c.OrganizationId, c.ProjectId, fixtureName)
                    : IdentityOperations.CreateOrganizationIdentity(c.OrganizationId, fixtureName, role),
                    NativeIdentityRole.Setup, token, fixture.Capture);
                c.Probe.Contract(fixture.Acknowledge(prepared), NativeFailure.MissingPrerequisite);
                fixtures.Add((prepared.Id, fixtureName));
            }
            bool MatchesInventory(ManagementPage<IdentitySummary> page) =>
                page.IsComplete && page.Items.Select(x => x.Id).Distinct().Count() == page.Items.Count &&
                fixtures.All(fixture => page.Items.Count(x => x.Id == fixture.Id && x.Name == fixture.Name) ==
                    (search && !fixture.Name.Contains(name, StringComparison.Ordinal) ? 0 : 1)) &&
                (!search || page.Items.All(x => x.Name.Contains(name, StringComparison.Ordinal)));
            Func<ManagementRequest<ManagementPage<IdentitySummary>>> list = () => project
                ? IdentityOperations.ListProjectIdentities(c.OrganizationId, c.ProjectId,
                    search: search ? name : null)
                : IdentityOperations.ListOrganizationIdentities(c.OrganizationId);
            var independentlyExpected = await c.NeedAsync(list, NativeIdentityRole.Observer, token);
            c.Probe.Contract(MatchesInventory(independentlyExpected), NativeFailure.EffectMismatch);
            static IEnumerable<(string Id, string Name, IdentityField<string> ProjectId)> Coordinates(ManagementPage<IdentitySummary> page) =>
                page.Items.OrderBy(x => x.Id, StringComparer.Ordinal).Select(x => (x.Id, x.Name, x.ProjectId));
            var baselineCoordinates = Coordinates(independentlyExpected).ToArray();
            bool MatchesBaseline(ManagementPage<IdentitySummary> page) =>
                MatchesInventory(page) && Coordinates(page).SequenceEqual(baselineCoordinates);
            await c.CaseAsync(list, MatchesBaseline, async (_, t) =>
            {
                var observed = await c.ExecuteAsync(list, NativeIdentityRole.Observer, t);
                return observed.IsSuccess && MatchesBaseline(observed.Value) && await Observe(false, t);
            }, token);
        }
        else
        {
            Func<ManagementRequest<IdentitySummary>> request = create
                ? () => project ? IdentityOperations.CreateProjectIdentity(c.OrganizationId, c.ProjectId, name,
                    roles, protection ?? false, metadata) : IdentityOperations.CreateOrganizationIdentity(
                        c.OrganizationId, name, role, protection ?? false, metadata)
                : update ? () => project ? IdentityOperations.UpdateProjectIdentity(c.OrganizationId, c.ProjectId,
                    id, newName, protection, metadata) : IdentityOperations.UpdateOrganizationIdentity(c.OrganizationId,
                        id, newName, newRole, protection, metadata)
                : delete ? () => project ? IdentityOperations.DeleteProjectIdentity(c.OrganizationId, c.ProjectId, id)
                    : IdentityOperations.DeleteOrganizationIdentity(c.OrganizationId, id)
                : read;
            await c.CaseAsync(request, value =>
            {
                if (!create) return value.Name == (update ? newName ?? name : name) && value.Id == id;
                return owned.Acknowledge(value);
            }, Observe, token, captureReceipt: create ? owned.Capture : null);
        }
    }

    internal static bool Matches(IdentitySummary value, string id, string name, string? project,
        bool protection, IReadOnlyList<IdentityAttribute> metadata) =>
        value.Id == id && value.Name == name && MatchesProject(value.ProjectId, project) &&
        value.HasDeleteProtection.IsPresent && value.HasDeleteProtection.Value == protection &&
        value.Metadata.IsPresent && value.Metadata.Value.Count == metadata.Count &&
        metadata.All(m => value.Metadata.Value.Any(actual => actual.Key == m.Key && actual.Value == m.Value));

    internal static bool MatchesProject(IdentityField<string> field, string? project) =>
        field is { IsPresent: true, IsNull: false } ? field.Value == project : project is null;

    internal static async ValueTask<IdentitySummary> PrepareOrganizationAsync(ProjectFamilyContext c,
        string name, CancellationToken token)
    {
        var owned = new OwnedIdentityCleanup(c, null, name);
        var prepared = await c.NeedAsync(() => IdentityOperations.CreateOrganizationIdentity(c.OrganizationId,
            name, c.Required("identityRole")), NativeIdentityRole.Setup, token, owned.Capture);
        c.Probe.Contract(owned.Acknowledge(prepared), NativeFailure.MissingPrerequisite);
        return prepared;
    }
}
