namespace SecretKit.Infisical.Management.Tests;

public sealed class OrganizationIdentityIntentTests
{
    [Test]
    [Arguments(null)]
    [Arguments("")]
    [Arguments(" ")]
    [Arguments(".")]
    [Arguments("..")]
    [Arguments("org\nother")]
    public async Task InvalidOrganizationCannotAuthorizeOrRequestIdentityChanges(string? organization)
    {
        await Assert.That(() => IdentityOperations.CreateOrganizationIdentity(
            organizationId: organization!, name: "worker", role: "member").Dispose()).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.OrganizationIdentityCreateTarget(
            organizationId: organization!, name: "worker", role: "member")).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.UpdateOrganizationIdentity(
            organizationId: organization!, identityId: "worker", name: "renamed").Dispose()).Throws<ArgumentException>();
        await Assert.That(() => IdentityOperations.OrganizationIdentityUpdateTarget(
            organizationId: organization!, identityId: "worker", name: "renamed")).Throws<ArgumentException>();
    }
}
