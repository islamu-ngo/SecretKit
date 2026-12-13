using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class OrganizationWireTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task EnvironmentMutationRequiresAnAcknowledgementForItsProject(bool wrongProject)
    {
        string body = """
            {"environment":{"id":"00000000-0000-4000-8000-000000000003","projectId":"project",
            "name":"Development","slug":"dev","position":1,
            "createdAt":"2026-10-09T10:00:00Z","updatedAt":"2026-10-09T10:00:00Z"}}
            """;
        if (wrongProject)
        {
            body = body.Insert(1, """ "message":"Created","projectId":"other-project", """);
        }
        await using InfisicalConnection client = Phase5TestSupport.Client(new Reply(body));
        var target = new SecretReference(client.Authority,
            new InfisicalEnvironmentAddress(projectId: "project", selector: "dev", InfisicalOrganizationSelector.Slug));
        var receipt = client.CreateReceipt(target);

        var result = await new InfisicalPolicyClient(client).CreateEnvironmentAsync(target, "Development", Phase5TestSupport.Admin(client), receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task TagReadRequiresTheDisplayNameThatMutationsMayOmit()
    {
        var backend = new Reply("""
            {"tag":{"id":"00000000-0000-4000-8000-000000000001","projectId":"project","slug":"tag",
            "createdAt":"2026-10-09T10:00:00Z","updatedAt":"2026-10-09T10:00:00Z"}}
            """);
        await using InfisicalConnection client = Phase5TestSupport.Client(backend);
        var target = new SecretReference(client.Authority, new InfisicalTagAddress(projectId: "project", selector: Phase5TestSupport.Id));

        var result = await new InfisicalInventoryClient(client).GetTagAsync(target);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    public async Task FolderReadRejectsContradictoryNestedEnvironmentIdentity()
    {
        var backend = new Reply("""
            {"folder":{"id":"00000000-0000-4000-8000-000000000001","name":"child","projectId":"project",
            "envId":"00000000-0000-4000-8000-000000000003","path":"/child",
            "environment":{"envId":"00000000-0000-4000-8000-000000000004","envName":"Development","envSlug":"dev"},
            "createdAt":"2026-10-09T10:00:00Z","updatedAt":"2026-10-09T10:00:00Z"}}
            """);
        await using InfisicalConnection client = Phase5TestSupport.Client(backend);
        var target = new SecretReference(client.Authority, new InfisicalFolderAddress(projectId: "project", environment: "dev",
            Phase5TestSupport.EnvironmentId, parentPath: "/", Phase5TestSupport.Id));

        var result = await new InfisicalInventoryClient(client).GetFolderAsync(target);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    private sealed class Reply(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
    }
}
