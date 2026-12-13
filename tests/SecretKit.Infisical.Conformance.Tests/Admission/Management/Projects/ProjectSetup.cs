using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed partial class ProjectFamilyContext
{
    public async ValueTask EnsureProjectAsync(CancellationToken token, bool runtimeMember = false,
        Func<bool>? mayRemove = null)
    {
        ProjectSlug = FreshName();
        ProjectId = await CreateOwnedSetupProjectAsync(ProjectSlug, token, mayRemove);
        await AddObserversAsync(ProjectId, token);
        if (runtimeMember)
            await NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(OrganizationId, ProjectId,
                Required("runtimeIdentityId"), new MembershipRoleSelection(roles: [new("viewer")])),
                NativeIdentityRole.Setup, token);
    }

    internal async ValueTask<string> CreateOwnedSetupProjectAsync(string slug, CancellationToken token,
        Func<bool>? mayRemove = null)
    {
        var owned = OwnProjectCreate(slug, NativeIdentityRole.Setup, mayRemove);
        ProjectSummary project = await NeedAsync(() => ProjectOperations.CreateProject(OrganizationId,
            new ProjectCreation(name: slug, slug) { CreateDefaultEnvironments = false }), NativeIdentityRole.Setup, token, owned.Capture);
        Probe.Contract(project.Name == slug, NativeFailure.MissingPrerequisite);
        ProjectSummary corroborated = await NeedAsync(() => ProjectOperations.GetProjectBySlug(
            OrganizationId, slug), NativeIdentityRole.Setup, token);
        Probe.Contract(corroborated.Id == project.Id && owned.Acknowledge(project), NativeFailure.MissingPrerequisite);
        return project.Id;
    }

    internal async ValueTask<bool> EnrolCreatedProjectObserversAsync(string slug, string projectId, CancellationToken token)
    {
        var creator = await ExecuteAsync(() => ProjectOperations.GetProjectBySlug(OrganizationId, slug),
            NativeIdentityRole.Administrative, token);
        if (!creator.IsSuccess) return false;
        Probe.Contract(creator.Value.Id == projectId, NativeFailure.ContractMismatch);
        await AddObserversAsync(projectId, token, NativeIdentityRole.Administrative);
        return true;
    }

    public async ValueTask AddObserversAsync(string projectId, CancellationToken token,
        NativeIdentityRole owner = NativeIdentityRole.Setup)
    {
        string admin = Required("administrativeIdentityId");
        string observer = Required("observerIdentityId");
        Probe.Contract(admin != observer && admin != Optional("runtimeIdentityId") &&
            observer != Optional("runtimeIdentityId"), NativeFailure.MissingInput);
        if (owner != NativeIdentityRole.Administrative && !enrolledProjectIdentities.Contains((projectId, admin)))
        {
            await NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(OrganizationId, projectId,
                admin, new MembershipRoleSelection(roles: [new("admin")])), owner, token);
            enrolledProjectIdentities.Add((projectId, admin));
        }
        if (!enrolledProjectIdentities.Contains((projectId, observer)))
        {
            await NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(OrganizationId, projectId,
                observer, new MembershipRoleSelection(roles: [new("viewer")])), owner, token);
            enrolledProjectIdentities.Add((projectId, observer));
        }
    }
}
