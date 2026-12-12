namespace SecretKit.Infisical.Management.Tests;

public sealed class IdentityScopeValidationTests
{
    private const string Org = "11111111-1111-4111-8111-111111111111";
    private const string Project = "22222222-2222-4222-8222-222222222222";
    private const string Identity = "33333333-3333-4333-8333-333333333333";
    private const string Privilege = "44444444-4444-4444-8444-444444444444";

    [Test]
    [Arguments(null, Project, Identity)]
    [Arguments("", Project, Identity)]
    [Arguments(Org, null, Identity)]
    [Arguments(Org, "", Identity)]
    [Arguments(Org, Project, null)]
    [Arguments(Org, Project, "")]
    public async Task ProjectPrivilegesRequireCompleteHostScope(string? organizationId, string? projectId, string? identityId)
    {
        Action lookup = () => IdentityPrivilegeOperations.GetProjectPrivilege(
            organizationId: organizationId!, projectId: projectId!, identityId: identityId!, privilegeId: Privilege).Dispose();
        Action delete = () => IdentityPrivilegeOperations.DeleteProjectPrivilege(
            organizationId: organizationId!, projectId: projectId!, identityId: identityId!, privilegeId: Privilege).Dispose();
        Action list = () => IdentityPrivilegeOperations.ListProjectPrivileges(
            organizationId: organizationId!, projectId: projectId!, identityId: identityId!).Dispose();

        await Assert.That(lookup).Throws<ArgumentException>();
        await Assert.That(delete).Throws<ArgumentException>();
        await Assert.That(list).Throws<ArgumentException>();
    }

    [Test]
    public async Task PrivilegeLookupAndDeletionBindAllHostCoordinates()
    {
        using var lookup = IdentityPrivilegeOperations.GetProjectPrivilege(
            organizationId: Org, projectId: Project, identityId: Identity, privilegeId: Privilege);
        using var delete = IdentityPrivilegeOperations.DeleteProjectPrivilege(
            organizationId: Org, projectId: Project, identityId: Identity, privilegeId: Privilege);
        var target = new ManagementTarget(organizationId: Org, projectId: Project, resourceId: Identity, secondaryId: Privilege);

        await Assert.That(lookup.Target.SameTarget(target)).IsTrue();
        await Assert.That(delete.Target.SameTarget(target)).IsTrue();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task OrganizationCreationAndApprovalRequireExplicitRole(string? role)
    {
        Action create = () => IdentityOperations.CreateOrganizationIdentity(
            organizationId: Org, name: "new-name", role: role!).Dispose();
        Action approve = () => IdentityOperations.OrganizationIdentityCreateTarget(
            organizationId: Org, name: "new-name", role: role!);

        await Assert.That(create).Throws<ArgumentException>();
        await Assert.That(approve).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("organization-update-id")]
    [Arguments("project-update-id")]
    [Arguments("project-update-project")]
    [Arguments("organization-target-id")]
    [Arguments("project-target-id")]
    [Arguments("project-target-project")]
    [Arguments("project-list-target")]
    [Arguments("project-create-target")]
    public async Task MissingRequiredCoordinatesCannotSelectAnotherScopeOrAction(string operation)
    {
        Action create = operation switch
        {
            "organization-update-id" => () =>
                IdentityOperations.UpdateOrganizationIdentity(Org, null!, name: "changed-name").Dispose(),
            "project-update-id" => () =>
                IdentityOperations.UpdateProjectIdentity(organizationId: Org, projectId: Project, null!, name: "changed-name").Dispose(),
            "project-update-project" => () =>
                IdentityOperations.UpdateProjectIdentity(Org, null!, identityId: Identity, name: "changed-name").Dispose(),
            "organization-target-id" => () =>
                IdentityOperations.OrganizationIdentityUpdateTarget(Org, null!, name: "changed-name"),
            "project-target-id" => () =>
                IdentityOperations.ProjectIdentityUpdateTarget(organizationId: Org, projectId: Project, null!, name: "changed-name"),
            "project-target-project" => () =>
                IdentityOperations.ProjectIdentityUpdateTarget(Org, null!, identityId: Identity, name: "changed-name"),
            "project-list-target" => () => IdentityOperations.ProjectIdentityListTarget(Org, null!),
            _ => () => IdentityOperations.ProjectIdentityCreateTarget(Org, null!, "new-name")
        };

        await Assert.That(create).Throws<ArgumentException>();
    }

    [Test]
    public async Task ExplicitCreationAndValidUpdatesRetainTheirDeclaredActionsAndScopes()
    {
        using var create = IdentityOperations.CreateOrganizationIdentity(organizationId: Org, name: "new-name", role: "member");
        using var organization = IdentityOperations.UpdateOrganizationIdentity(organizationId: Org, identityId: Identity, name: "changed-name");
        using var project = IdentityOperations.UpdateProjectIdentity(organizationId: Org, projectId: Project, identityId: Identity, name: "changed-name");

        await Assert.That(create.OperationId).IsEqualTo("infisical.post.v1.identities");
        await Assert.That(organization.OperationId).IsEqualTo("infisical.patch.v1.identities.by.identityId");
        await Assert.That(project.OperationId).IsEqualTo("infisical.patch.v1.projects.by.projectId.identities.by.identityId");
        await Assert.That(organization.Target.ProjectId).IsNull();
        await Assert.That(project.Target.ProjectId).IsEqualTo(Project);
        await Assert.That(organization.Target.ResourceId).IsEqualTo(Identity);
        await Assert.That(project.Target.ResourceId).IsEqualTo(Identity);
        await Assert.That(IdentityOperations.OrganizationIdentityUpdateTarget(organizationId: Org, identityId: Identity, name: "changed-name")
            .SameTarget(organization.Target)).IsTrue();
        await Assert.That(IdentityOperations.ProjectIdentityUpdateTarget(organizationId: Org, projectId: Project, identityId: Identity, name: "changed-name")
            .SameTarget(project.Target)).IsTrue();
    }
}
