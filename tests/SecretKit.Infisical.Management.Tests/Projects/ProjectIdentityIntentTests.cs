namespace SecretKit.Infisical.Management.Tests;

public sealed class ProjectIdentityIntentTests
{
    [Test]
    [Arguments("")]
    [Arguments(" ")]
    [Arguments(".")]
    [Arguments("..")]
    public async Task RequiredProjectCoordinateHasTheSamePolicyForRequestsAndIndependentApproval(string project)
    {
        await Assert.That(() => IdentityOperations.ProjectIdentityListTarget(organizationId: "org", projectId: project)).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.ProjectIdentityCreateTarget(organizationId: "org", projectId: project, name: "worker")).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.ProjectIdentityUpdateTarget(organizationId: "org", projectId: project, identityId: "worker", name: "new")).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.ListProjectIdentities(organizationId: "org", projectId: project).Dispose()).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.CreateProjectIdentity(organizationId: "org", projectId: project, name: "worker").Dispose()).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.UpdateProjectIdentity(organizationId: "org", projectId: project, identityId: "worker", name: "new").Dispose()).Throws<ArgumentException>();
    }
}
