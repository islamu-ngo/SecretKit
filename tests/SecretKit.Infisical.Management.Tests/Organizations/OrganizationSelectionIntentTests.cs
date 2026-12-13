using System.Net;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class OrganizationSelectionIntentTests
{
    private const string Org = "10000000-0000-4000-8000-000000000001";
    private const string Membership = "30000000-0000-4000-8000-000000000003";

    [Test]
    [Arguments("available", "same")]
    [Arguments("available", "name")]
    [Arguments("available", "offset")]
    [Arguments("available", "limit")]
    [Arguments("members", "same")]
    [Arguments("members", "name")]
    [Arguments("members", "offset")]
    [Arguments("members", "limit")]
    [Arguments("members", "roles")]
    [Arguments("update", "same")]
    [Arguments("update", "role")]
    [Arguments("update", "active")]
    [Arguments("update", "metadata")]
    public async Task WholeIndependentMembershipSelectionCannotBeBorrowed(string operation, string changed)
    {
        var tokens = new Tokens();
        using var transport = new ManagementTransport(new Uri("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, new Wire());
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: Org, projectId: operation == "update" ? null : "project");
        if (operation == "update")
        {
            IdentityAttribute[] metadata = [new(key: "key", value: changed == "metadata" ? "other" : "value")];
            using var request = OrganizationMembershipOperations.UpdateOrganizationMembership(organizationId: Org, membershipId: Membership,
                role: changed == "role" ? "member" : "admin", changed == "active" ? true : false, metadata);
            metadata[0] = new(key: "mutated", value: "after-copy");
            await Verify(request, OrganizationMembershipOperations.OrganizationMembershipUpdateTarget(organizationId: Org, membershipId: Membership,
                role: "admin", isActive: false, [new(key: "key", value: "value")]));
        }
        else
        {
            int offset = changed == "offset" ? 1 : 0;
            int limit = changed == "limit" ? 3 : 2;
            string name = changed == "name" ? "other" : "chosen";
            if (operation == "available")
            {
                using var request = ProjectMembershipOperations.ListAvailableProjectIdentities(organizationId: Org, projectId: "project", offset, limit, name);
                await Verify(request, ProjectMembershipOperations.AvailableProjectIdentityListTarget(organizationId: Org, projectId: "project", offset: 0, limit: 2, "chosen"));
            }
            else
            {
                using var request = ProjectMembershipOperations.ListProjectIdentityMemberships(organizationId: Org, projectId: "project", offset, limit,
                    identityName: name, roles: changed == "roles" ? "member" : "");
                await Verify(request, ProjectMembershipOperations.ProjectIdentityMembershipListTarget(organizationId: Org, projectId: "project", offset: 0, limit: 2, identityName: "chosen", roles: ""));
            }
        }
        await Assert.That(tokens.Acquired).IsEqualTo(changed == "same");
        async Task Verify<T>(ManagementRequest<T> request, ManagementTarget target) where T : notnull
        {
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
            await Assert.That(result.Error?.Category).IsEqualTo(changed == "same" ? null : SecretErrorCategory.Denied);
            if (receipt is not null)
                await Assert.That(receipt.Evidence).IsEqualTo(changed == "same" ? DispatchEvidence.Applied : DispatchEvidence.NotDispatched);
        }
    }

    [Test]
    [Arguments("available")]
    [Arguments("members")]
    [Arguments("update")]
    public async Task CoordinateApprovalCannotAuthorizeMembershipSelections(string operation)
    {
        var tokens = new Tokens();
        using var transport = new ManagementTransport(new Uri("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, new Wire());
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: Org, projectId: operation == "update" ? null : "project");
        switch (operation)
        {
            case "available":
                await Denied(ProjectMembershipOperations.ListAvailableProjectIdentities(organizationId: Org, projectId: "project", identityName: "chosen"),
                    new(organizationId: Org, projectId: "project"));
                break;
            case "members":
                await Denied(ProjectMembershipOperations.ListProjectIdentityMemberships(organizationId: Org, projectId: "project", identityName: "chosen", roles: "admin"),
                    new(organizationId: Org, projectId: "project"));
                break;
            default:
                await Denied(OrganizationMembershipOperations.UpdateOrganizationMembership(organizationId: Org, membershipId: Membership, role: "admin"),
                    new(organizationId: Org, resourceId: Membership));
                break;
        }
        await Assert.That(tokens.Acquired).IsFalse();
        async Task Denied<T>(ManagementRequest<T> request, ManagementTarget target) where T : notnull
        {
            using (request)
            {
                var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
                var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
                await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
                if (receipt is not null) await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
            }
        }
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public bool Acquired { get; private set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            Acquired = true;
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("offline-token"))));
        }
    }
    private sealed class Wire : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.Method == HttpMethod.Patch
                ? $$$$$"""{"membership":{"id":"{{{{{Membership}}}}}","orgId":"{{{{{Org}}}}}","role":"admin","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}}"""
                : request.RequestUri!.AbsolutePath.EndsWith("/available-identities", StringComparison.Ordinal)
                    ? """{"identities":[]}"""
                    : """{"identityMemberships":[],"totalCount":0}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
