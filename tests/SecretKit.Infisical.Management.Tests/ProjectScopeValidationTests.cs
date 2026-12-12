namespace SecretKit.Infisical.Management.Tests;

public sealed class ProjectScopeValidationTests
{
    private const string Org = "org";
    private const string Project = "project";
    private const string Role = "33333333-3333-4333-8333-333333333333";
    private const string PaddedId = " 44444444-4444-4444-8444-444444444444 ";

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task RoleLookupAndIdentityInventoryApprovalsRequireProjectScope(string? projectId)
    {
        await Assert.That(() =>
        {
            using var request = ProjectOperations.GetProjectRole(Org, projectId!, roleId: Role);
        }).Throws<ArgumentException>();
        await Assert.That(() => ProjectMembershipOperations.AvailableProjectIdentityListTarget(Org, projectId!))
            .Throws<ArgumentException>();
        await Assert.That(() => ProjectMembershipOperations.ProjectIdentityMembershipListTarget(Org, projectId!))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null, "dev")]
    [Arguments("Development", null)]
    public async Task EnvironmentCreationRequiresNameAndSlugForRequestAndApproval(string? name, string? slug)
    {
        await Assert.That(() =>
        {
            using var request = ProjectOperations.CreateEnvironment(organizationId: Org, projectId: Project, name!, slug!);
        }).Throws<ArgumentException>();
        await Assert.That(() => ProjectOperations.EnvironmentCreateTarget(organizationId: Org, projectId: Project, name!, slug!))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task RequiredProjectAndOptionalEnvironmentChangesRetainExactTargets()
    {
        using var role = ProjectOperations.GetProjectRole(organizationId: Org, projectId: Project, roleId: Role);
        using var available = ProjectMembershipOperations.ListAvailableProjectIdentities(organizationId: Org, projectId: Project);
        using var memberships = ProjectMembershipOperations.ListProjectIdentityMemberships(organizationId: Org, projectId: Project);
        using var update = ProjectOperations.UpdateEnvironment(organizationId: Org, projectId: Project, environmentId: "development", position: 2);
        await Assert.That(role.Target.ProjectId).IsEqualTo(Project);
        await Assert.That(role.Target.ResourceId).IsEqualTo(Role);
        await Assert.That(ProjectMembershipOperations.AvailableProjectIdentityListTarget(organizationId: Org, projectId: Project)
            .SameTarget(available.Target)).IsTrue();
        await Assert.That(ProjectMembershipOperations.ProjectIdentityMembershipListTarget(organizationId: Org, projectId: Project)
            .SameTarget(memberships.Target)).IsTrue();
        await Assert.That(ProjectOperations.EnvironmentUpdateTarget(organizationId: Org, projectId: Project, environmentId: "development", position: 2)
            .SameTarget(update.Target)).IsTrue();
    }

    [Test]
    [Arguments("read")]
    [Arguments("update")]
    [Arguments("approval")]
    [Arguments("delete")]
    [Arguments("identity")]
    public async Task TemplateCoordinatesRejectPaddedUuids(string operation)
    {
        Action create = operation switch
        {
            "read" => () => ProjectTemplateOperations.GetProjectTemplate(organizationId: Org, templateId: PaddedId).Dispose(),
            "update" => () => ProjectTemplateOperations.UpdateProjectTemplate(organizationId: Org, templateId: PaddedId, name: "next").Dispose(),
            "approval" => () => ProjectTemplateOperations.ProjectTemplateUpdateTarget(organizationId: Org, templateId: PaddedId, name: "next"),
            "delete" => () => ProjectTemplateOperations.DeleteProjectTemplate(organizationId: Org, templateId: PaddedId).Dispose(),
            _ => () => new ProjectTemplateIdentity(PaddedId, ["reader"])
        };

        await Assert.That(create).Throws<ArgumentException>();
    }

    [Test]
    public async Task TemplateComparisonRejectsInvalidGlobBeforeApproval()
    {
        foreach (string invalid in new[] { "", "dev\n*", new string('*', 16_385) })
            await Assert.That(() => ProjectTemplateStringClause.Compare(glob: invalid)).Throws<ArgumentException>();
    }
}
