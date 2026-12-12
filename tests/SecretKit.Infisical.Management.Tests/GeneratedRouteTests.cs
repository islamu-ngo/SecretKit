using System.Net;
using System.Net.Http.Headers;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class GeneratedRouteTests
{
    private const string Group = "22222222-2222-4222-8222-222222222222";
    private const string Role = "33333333-3333-4333-8333-333333333333";
    private const string AuditProject = "44444444-4444-4444-8444-444444444444";

    [Test]
    public async Task EveryCallableFactoryBuildsItsNativeRequestWithoutNetworkOrCredentials()
    {
        using var transport = new ManagementTransport(new Uri("https://management.test"), 1024, null, allowLoopbackDevelopmentHttp: false, new NoNetwork());
        await Verify(transport, ScopedAccessOperations.ListGroups("org"), method: "GET", path: "/api/v1/groups");
        await Verify(transport, ScopedAccessOperations.GetGroup(organizationId: "org", groupId: "group"), method: "GET", path: "/api/v1/groups/group");
        await Verify(transport, ScopedAccessOperations.CreateGroup(organizationId: "org", name: "Group", slug: "group"), method: "POST", path: "/api/v1/groups");
        await Verify(transport, ScopedAccessOperations.UpdateGroup(organizationId: "org", groupId: "group", name: "New"), method: "PATCH", path: "/api/v1/groups/group");
        await Verify(transport, ScopedAccessOperations.DeleteGroup(organizationId: "org", groupId: "group"), method: "DELETE", path: "/api/v1/groups/group");
        await Verify(transport, ScopedAccessOperations.ListGroupIdentities(organizationId: "org", groupId: "group"), method: "GET", path: "/api/v1/groups/group/machine-identities");
        await Verify(transport, ScopedAccessOperations.AddGroupIdentity(organizationId: "org", groupId: "group", identityId: "identity"), method: "POST", path: "/api/v1/groups/group/machine-identities/identity");
        await Verify(transport, ScopedAccessOperations.RemoveGroupIdentity(organizationId: "org", groupId: "group", identityId: "identity"), method: "DELETE", path: "/api/v1/groups/group/machine-identities/identity");
        await Verify(transport, ScopedAccessOperations.ListGroupUsers(organizationId: "org", groupId: "group"), method: "GET", path: "/api/v1/groups/group/users");
        await Verify(transport, ScopedAccessOperations.AddGroupUser(organizationId: "org", groupId: "group", username: "username"), method: "POST", path: "/api/v1/groups/group/users/username");
        await Verify(transport, ScopedAccessOperations.RemoveGroupUser(organizationId: "org", groupId: "group", username: "username"), method: "DELETE", path: "/api/v1/groups/group/users/username");
        await Verify(transport, ScopedAccessOperations.AvailableGroups("org"), method: "GET", path: "/api/v1/organization/available-groups");
        await Verify(transport, ScopedAccessOperations.AvailableIdentities("org"), method: "GET", path: "/api/v1/organization/available-identities");
        await Verify(transport, ScopedAccessOperations.ListOrganizationRoles("org"), method: "GET", path: "/api/v1/organization/roles");
        await Verify(transport, ScopedAccessOperations.GetOrganizationRole(organizationId: "org", roleId: "role"), method: "GET", path: "/api/v1/organization/roles/role");
        await Verify(transport, ScopedAccessOperations.GetOrganizationRoleBySlug(organizationId: "org", roleSlug: "role-slug"), method: "GET", path: "/api/v1/organization/roles/slug/role-slug");
        await Verify(transport, ScopedAccessOperations.DeleteOrganizationRole(organizationId: "org", roleId: "role"), method: "DELETE", path: "/api/v1/organization/roles/role");

        await Verify(transport, ProjectOperations.ListProjects("org"), method: "GET", path: "/api/v1/projects");
        await Verify(transport, ProjectOperations.GetProject(organizationId: "org", projectId: "project"), method: "GET", path: "/api/v1/projects/project");
        await Verify(transport, ProjectOperations.GetProjectBySlug(organizationId: "org", projectSlug: "project-slug"), method: "GET", path: "/api/v1/projects/slug/project-slug");
        await Verify(transport, ProjectOperations.CreateProject(organizationId: "org",
            new ProjectCreation(name: "Project", slug: "project-slug")), method: "POST", path: "/api/v1/projects");
        await Verify(transport, ProjectOperations.UpdateProject(organizationId: "org", projectId: "project",
            new ProjectUpdate { Name = "New" }), method: "PATCH", path: "/api/v1/projects/project");
        await Verify(transport, ProjectOperations.DeleteProject(organizationId: "org", projectId: "project"), method: "DELETE", path: "/api/v1/projects/project");
        await Verify(transport, ProjectOperations.CreateEnvironment(organizationId: "org", projectId: "project", name: "Production", slug: "prod"), method: "POST", path: "/api/v1/projects/project/environments");
        await Verify(transport, ProjectOperations.GetEnvironment(organizationId: "org", projectId: "project", environmentId: "environment"), method: "GET", path: "/api/v1/projects/project/environments/environment");
        await Verify(transport, ProjectOperations.GetEnvironmentBySlug(organizationId: "org", projectId: "project", slug: "prod"), method: "GET", path: "/api/v1/projects/project/environments/slug/prod");
        await Verify(transport, ProjectOperations.UpdateEnvironment(organizationId: "org", projectId: "project", environmentId: "environment", name: "New"), method: "PATCH", path: "/api/v1/projects/project/environments/environment");
        await Verify(transport, ProjectOperations.DeleteEnvironment(organizationId: "org", projectId: "project", environmentId: "environment"), method: "DELETE", path: "/api/v1/projects/project/environments/environment");
        await Verify(transport, ProjectOperations.RestoreEnvironment(organizationId: "org", projectId: "project", environmentId: "environment"), method: "POST", path: "/api/v1/projects/project/environments/environment/restore");
        await Verify(transport, ProjectOperations.ListTags(organizationId: "org", projectId: "project"), method: "GET", path: "/api/v1/projects/project/tags");
        await Verify(transport, ProjectOperations.GetTag(organizationId: "org", projectId: "project", tagId: "tag"), method: "GET", path: "/api/v1/projects/project/tags/tag");
        await Verify(transport, ProjectOperations.GetTagBySlug(organizationId: "org", projectId: "project", slug: "slug"), method: "GET", path: "/api/v1/projects/project/tags/slug/slug");
        await Verify(transport, ProjectOperations.CreateTag(organizationId: "org", projectId: "project", slug: "slug", color: "blue"), method: "POST", path: "/api/v1/projects/project/tags");
        await Verify(transport, ProjectOperations.UpdateTag(organizationId: "org", projectId: "project", tagId: "tag", slug: "slug", color: "blue"), method: "PATCH", path: "/api/v1/projects/project/tags/tag");
        await Verify(transport, ProjectOperations.DeleteTag(organizationId: "org", projectId: "project", tagId: "tag"), method: "DELETE", path: "/api/v1/projects/project/tags/tag");
        await Verify(transport, ProjectOperations.ListProjectRoles(organizationId: "org", projectId: "project"), method: "GET", path: "/api/v1/projects/project/roles");
        await Verify(transport, ProjectOperations.GetProjectRole(organizationId: "org", projectId: "project", roleId: Role), method: "GET", path: "/api/v1/projects/roles/" + Role);
        await Verify(transport, ProjectOperations.GetProjectRoleBySlug(organizationId: "org", projectId: "project", roleSlug: "role-slug"), method: "GET", path: "/api/v1/projects/project/roles/slug/role-slug");
        await Verify(transport, ProjectOperations.DeleteProjectRole(organizationId: "org", projectId: "project", roleId: "role"), method: "DELETE", path: "/api/v1/projects/project/roles/role");

        MembershipRole[] roles = [new("member")];
        await Verify(transport, IdentityOperations.ListOrganizationIdentities("org"), method: "GET", path: "/api/v1/identities");
        await Verify(transport, IdentityOperations.GetOrganizationIdentity(organizationId: "org", identityId: "identity"), method: "GET", path: "/api/v1/identities/identity");
        await Verify(transport, IdentityOperations.CreateOrganizationIdentity(organizationId: "org", name: "Identity", role: "member"), method: "POST", path: "/api/v1/identities");
        await Verify(transport, IdentityOperations.UpdateOrganizationIdentity(organizationId: "org", identityId: "identity", name: "New"), method: "PATCH", path: "/api/v1/identities/identity");
        await Verify(transport, IdentityOperations.DeleteOrganizationIdentity(organizationId: "org", identityId: "identity"), method: "DELETE", path: "/api/v1/identities/identity");
        await Verify(transport, IdentityOperations.GetSelectedIdentityOrganization("org"), method: "GET", path: "/api/v1/identities/details");
        await Verify(transport, IdentityOperations.ListProjectIdentities(organizationId: "org", projectId: "project"), method: "GET", path: "/api/v1/projects/project/identities");
        await Verify(transport, IdentityOperations.GetProjectIdentity(organizationId: "org", projectId: "project", identityId: "identity"), method: "GET", path: "/api/v1/projects/project/identities/identity");
        await Verify(transport, IdentityOperations.CreateProjectIdentity(organizationId: "org", projectId: "project", name: "Identity", roles), method: "POST", path: "/api/v1/projects/project/identities");
        await Verify(transport, IdentityOperations.UpdateProjectIdentity(organizationId: "org", projectId: "project", identityId: "identity", name: "New"), method: "PATCH", path: "/api/v1/projects/project/identities/identity");
        await Verify(transport, IdentityOperations.DeleteProjectIdentity(organizationId: "org", projectId: "project", identityId: "identity"), method: "DELETE", path: "/api/v1/projects/project/identities/identity");
        await Verify(transport, MembershipOperations.AddProjectIdentity(organizationId: "org", projectId: "project", identityId: "identity", roles), method: "POST", path: "/api/v1/projects/project/memberships/identities/identity");
        await Verify(transport, MembershipOperations.UpdateProjectIdentityRoles(organizationId: "org", projectId: "project", identityId: "identity", roles), method: "PATCH", path: "/api/v1/projects/project/memberships/identities/identity");
        await Verify(transport, MembershipOperations.RemoveProjectIdentity(organizationId: "org", projectId: "project", identityId: "identity"), method: "DELETE", path: "/api/v1/projects/project/memberships/identities/identity");
        await Verify(transport, MembershipOperations.GetProjectIdentityMembership(organizationId: "org", projectId: "project", identityId: "identity"), method: "GET", path: "/api/v1/projects/project/memberships/identities/identity");
        await Verify(transport, MembershipOperations.RemoveProjectGroup(organizationId: "org", projectId: "project", groupId: Group), method: "DELETE", path: "/api/v1/projects/project/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.GetProjectGroup(organizationId: "org", projectId: "project", groupId: Group), method: "GET", path: "/api/v1/projects/project/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.AddProjectGroup(organizationId: "org", projectId: "project", groupId: Group, roles), method: "POST", path: "/api/v1/projects/project/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.ListProjectGroups(organizationId: "org", projectId: "project"), method: "GET", path: "/api/v1/projects/project/memberships/groups");
        await Verify(transport, MembershipOperations.RemoveOrganizationGroup(organizationId: "org", groupId: Group), method: "DELETE", path: "/api/v1/organizations/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.GetOrganizationGroup(organizationId: "org", groupId: Group), method: "GET", path: "/api/v1/organizations/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.AddOrganizationGroup(organizationId: "org", groupId: Group, roles), method: "POST", path: "/api/v1/organizations/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.UpdateOrganizationGroupRoles(organizationId: "org", groupId: Group, roles), method: "PATCH", path: "/api/v1/organizations/memberships/groups/" + Group);
        await Verify(transport, MembershipOperations.ListOrganizationGroups("org"), method: "GET", path: "/api/v1/organizations/memberships/groups");

        AuditClassSetting[] settings = [new(AuditEventClass.Authentication, isEnabled: true), new(AuditEventClass.Authorization, isEnabled: false)];
        await Verify(transport, GovernanceOperations.GetOrganizationAuditSettings("org"), method: "GET", path: "/api/v1/organization/audit-log-settings");
        await Verify(transport, GovernanceOperations.SetOrganizationAuditSettings("org", settings), method: "PUT", path: "/api/v1/organization/audit-log-settings");
        await Verify(transport, GovernanceOperations.GetProjectAuditSettings(organizationId: "org", projectId: AuditProject), method: "GET", path: "/api/v1/projects/" + AuditProject + "/audit-log-settings");
        await Verify(transport, GovernanceOperations.SetProjectAuditSettings(organizationId: "org", projectId: AuditProject, settings), method: "PUT", path: "/api/v1/projects/" + AuditProject + "/audit-log-settings");
        await Verify(transport, GovernanceOperations.ReadAudit("org", from: DateTimeOffset.UnixEpoch, until: DateTimeOffset.UnixEpoch.AddDays(1)), method: "GET", path: "/api/v1/organization/audit-logs");
        await Verify(transport, SharingOperations.ListShares("org"), method: "GET", path: "/api/v1/shared-secrets");
        await Verify(transport, SharingOperations.GetShare(organizationId: "org", shareId: "share"), method: "GET", path: "/api/v1/shared-secrets/share");
        await Verify(transport, SharingOperations.DeleteShare(organizationId: "org", shareId: "share"), method: "DELETE", path: "/api/v1/shared-secrets/share");
        using SecretMaterial value = SecretMaterial.FromText(Guid.NewGuid().ToString());
        await Verify(transport, SharingOperations.CreateShare(organizationId: "org", name: "Share", value, 5, ShareAudience.Organization), method: "POST", path: "/api/v1/shared-secrets");
        await Verify(transport, SharingOperations.AccessShare(organizationId: "org", shareId: "share"), method: "POST", path: "/api/v1/shared-secrets/share/access");
        await Verify(transport, IdentityPrivilegeOperations.ListProjectPrivileges(organizationId: "org", projectId: "project", identityId: "identity"), method: "GET", path: "/api/v2/identity-project-additional-privilege");
        await Verify(transport, IdentityPrivilegeOperations.GetProjectPrivilege(organizationId: "org", projectId: "project", identityId: "identity", privilegeId: "privilege"), method: "GET", path: "/api/v2/identity-project-additional-privilege/privilege");
        await Verify(transport, IdentityPrivilegeOperations.DeleteProjectPrivilege(organizationId: "org", projectId: "project", identityId: "identity", privilegeId: "privilege"), method: "DELETE", path: "/api/v2/identity-project-additional-privilege/privilege");
    }

    private static async Task Verify<T>(ManagementTransport transport, ManagementRequest<T> request,
        string method, string path) where T : notnull
    {
        using (request)
        {
            byte[]? bytes = request.CopyBody();
            try
            {
                using var body = bytes is null ? null : new ByteArrayContent(bytes);
                if (body is not null) body.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                using HttpRequestMessage wire = await transport.BuildAsync(request, body, CancellationToken.None);
                await Assert.That(wire.Method.Method).IsEqualTo(method);
                await Assert.That(wire.RequestUri!.AbsolutePath).IsEqualTo(path);
                await Assert.That(wire.RequestUri.Authority).IsEqualTo("management.test");
                await Assert.That(wire.Headers.Authorization is null).IsTrue();
                if (bytes is not null)
                {
                    byte[] actual = await wire.Content!.ReadAsByteArrayAsync();
                    await Assert.That(actual.SequenceEqual(bytes)).IsTrue();
                    Array.Clear(actual);
                }
            }
            finally { if (bytes is not null) Array.Clear(bytes); }
        }
    }

    private sealed class NoNetwork : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Generated request construction must not perform I/O.");
    }
}
