namespace SecretKit.Infisical.Management.Tests;

public sealed class GatewayScopeValidationTests
{
    private const string Org = "org";
    private const string Service = "33333333-3333-4333-8333-333333333333";
    private const string Gateway = "44444444-4444-4444-8444-444444444444";
    private const string Connection = "55555555-5555-4555-8555-555555555555";

    [Test]
    [Arguments(null, "share")]
    [Arguments("", "share")]
    [Arguments(Org, null)]
    [Arguments(Org, "")]
    public async Task ShareMetadataRequiresOrganizationAndShare(string? organizationId, string? shareId)
    {
        await Assert.That(() =>
        {
            using var request = SharingOperations.GetShare(organizationId: organizationId!, shareId: shareId!);
        }).Throws<ArgumentException>();
        await Assert.That(() =>
        {
            using var request = SharingOperations.DeleteShare(organizationId: organizationId!, shareId: shareId!);
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task GatewayLookupAndUpdateApprovalRequireOrganization(string? organizationId)
    {
        await Assert.That(() =>
        {
            using var request = GatewayAdministrationOperations.Get(organizationId!, gatewayId: Gateway);
        }).Throws<ArgumentException>();
        await Assert.That(() => GatewayAdministrationOperations.UpdateTarget(organizationId!, gatewayId: Gateway, new()))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null, "project")]
    [Arguments("", "project")]
    [Arguments(Org, null)]
    [Arguments(Org, "")]
    public async Task ProxiedServiceInventoryRequiresOrganizationAndProject(string? organizationId, string? projectId)
    {
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.List(organizationId!, projectId!, environment: "dev");
        }).Throws<ArgumentException>();
        await Assert.That(() => ProxiedServiceAdministrationOperations.ListTarget(organizationId!, projectId!, environment: "dev"))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments(0)]
    [Arguments(65)]
    public async Task ProxiedServiceLookupAndApprovalRejectInvalidNameLength(int length)
    {
        string name = new('n', length);
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.GetByName(
                organizationId: Org, projectId: "project", environment: "dev", name);
        }).Throws<ArgumentException>();
        await Assert.That(() => ProxiedServiceAdministrationOperations.NameTarget(
            organizationId: Org, projectId: "project", environment: "dev", name)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null, "dev", "/")]
    [Arguments("", "dev", "/")]
    [Arguments("project", null, "/")]
    [Arguments("project", "", "/")]
    [Arguments("project", "dev", null)]
    [Arguments("project", "dev", "")]
    public async Task SqlRotationCreationRequiresCompleteScope(string? projectId, string? environment, string? secretPath)
    {
        using var parameters = new SqlRotationParameters(username1: "first", username2: "second");
        await Assert.That(() => new SqlSecretRotationCreation(
            name: "rotation", projectId: projectId!, environment: environment!, secretPath: secretPath!,
            connectionId: Connection, rotationInterval: 1, parameters, new(username: "USERNAME", password: "PASSWORD")))
            .Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null, "/")]
    [Arguments("", "/")]
    [Arguments("dev", null)]
    [Arguments("dev", "")]
    public async Task SqlRotationMoveRequiresCompleteDestination(string? environment, string? secretPath)
    {
        await Assert.That(() => new SqlSecretRotationMove(
            destinationEnvironment: environment!, destinationSecretPath: secretPath!)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(" " + Service)]
    [Arguments(Service + " ")]
    public async Task PaddedProxiedServiceUuidCannotSelectLookup(string serviceId)
    {
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: "project", serviceId);
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(" " + Service)]
    [Arguments(Service + " ")]
    public async Task PaddedProxiedServiceUuidCannotAuthorizeUpdate(string serviceId)
    {
        using var update = new ProxiedServiceUpdate();
        await Assert.That(() => ProxiedServiceAdministrationOperations.UpdateTarget(
            organizationId: Org, projectId: "project", serviceId, update)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task ProxiedServiceLookupRequiresProjectScope(string? projectId)
    {
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.Get(Org, projectId!, serviceId: Service);
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task ProxiedServiceDeletionRequiresProjectScope(string? projectId)
    {
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.Delete(Org, projectId!, serviceId: Service);
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task ProxiedServiceUpdateRequiresProjectScope(string? projectId)
    {
        using var update = new ProxiedServiceUpdate();
        await Assert.That(() =>
        {
            using var request = ProxiedServiceAdministrationOperations.Update(Org, projectId!, serviceId: Service, update);
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(null)]
    [Arguments("")]
    public async Task ProxiedServiceUpdateApprovalRequiresProjectScope(string? projectId)
    {
        using var update = new ProxiedServiceUpdate();
        await Assert.That(() => ProxiedServiceAdministrationOperations.UpdateTarget(Org, projectId!, serviceId: Service, update))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task ProxiedServiceRequestsRetainExactProjectAndServiceScope()
    {
        const string Project = "project";
        using var update = new ProxiedServiceUpdate();
        using var read = ProxiedServiceAdministrationOperations.Get(organizationId: Org, projectId: Project, serviceId: Service);
        using var delete = ProxiedServiceAdministrationOperations.Delete(organizationId: Org, projectId: Project, serviceId: Service);
        using var patch = ProxiedServiceAdministrationOperations.Update(organizationId: Org, projectId: Project, serviceId: Service, update);
        var selected = new ManagementTarget(organizationId: Org, projectId: Project, resourceId: Service);
        await Assert.That(read.Target.SameTarget(selected)).IsTrue();
        await Assert.That(delete.Target.SameTarget(selected)).IsTrue();
        await Assert.That(patch.Target.SameScope(selected)).IsTrue();
        await Assert.That(patch.Target.ResourceId).IsEqualTo(Service);
        await Assert.That(ProxiedServiceAdministrationOperations.UpdateTarget(organizationId: Org, projectId: Project, serviceId: Service, update)
            .SameTarget(patch.Target)).IsTrue();
    }
}
