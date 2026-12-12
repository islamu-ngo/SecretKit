using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Management.Tests;

public sealed class CloudIdentityAuthenticationTests
{
    private const string IdentityId = "11111111-1111-4111-8111-111111111111";
    private const string ConfigurationId = "22222222-2222-4222-8222-222222222222";
    private const string ForeignIdentityId = "33333333-3333-4333-8333-333333333333";

    [Test]
    [Arguments("aws", "GET")]
    [Arguments("aws", "POST")]
    [Arguments("aws", "PATCH")]
    [Arguments("aws", "DELETE")]
    [Arguments("azure", "GET")]
    [Arguments("azure", "POST")]
    [Arguments("azure", "PATCH")]
    [Arguments("azure", "DELETE")]
    [Arguments("gcp", "GET")]
    [Arguments("gcp", "POST")]
    [Arguments("gcp", "PATCH")]
    [Arguments("gcp", "DELETE")]
    [Arguments("alicloud", "GET")]
    [Arguments("alicloud", "POST")]
    [Arguments("alicloud", "PATCH")]
    [Arguments("alicloud", "DELETE")]
    public async Task ConfigurationBindingUsesControlledManagementSeam(string strategy, string method)
    {
        switch (strategy)
        {
            case "aws":
                using (var request = Aws(method)) await Binding(request, strategy, method, Approved(strategy, method));
                break;
            case "azure":
                using (var request = Azure(method)) await Binding(request, strategy, method, Approved(strategy, method));
                break;
            case "gcp":
                using (var request = Gcp(method)) await Binding(request, strategy, method, Approved(strategy, method));
                break;
            default:
                using (var request = AliCloud(method)) await Binding(request, strategy, method, Approved(strategy, method));
                break;
        }
    }

    private static async Task Binding<T>(ManagementRequest<T> request, string strategy, string method,
        ManagementTarget target) where T : notnull
    {
        var wire = new Wire(Response(strategy));
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, target), receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(wire.Observed).IsTrue();
        await Assert.That(wire.Method).IsEqualTo(method);
        await Assert.That(wire.Path).IsEqualTo($"/api/v1/auth/{strategy}-auth/identities/{IdentityId}");
        if (receipt is not null) await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        foreach (bool nested in new[] { false, true })
        {
            var response = JsonNode.Parse(Response(strategy))!.AsObject();
            var selected = nested ? response.First().Value!.AsObject() : response;
            selected["notDeclared"] = "private-extra";
            using var malformedTransport = new ManagementTransport(new("https://management.test"), 1024 * 1024,
                null, allowLoopbackDevelopmentHttp: false, new Wire(response.ToJsonString()));
            var malformedClient = new ManagementClient(malformedTransport);
            var malformedAuthority = new ManagementAuthority(malformedClient.Authority, new Tokens(), "org");
            var malformedReceipt = request.IsMutation ? malformedClient.CreateReceipt(request) : null;
            var malformed = await malformedClient.ExecuteAsync(request, malformedAuthority,
                malformedAuthority.IssueGrant(request.OperationId, target), malformedReceipt);
            await Assert.That(malformed.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            if (malformedReceipt is not null)
                await Assert.That(malformedReceipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        var invalidUuid = JsonNode.Parse(Response(strategy))!.AsObject();
        invalidUuid.First().Value!["id"] = "not-a-uuid";
        using var uuidTransport = new ManagementTransport(new("https://management.test"), 1024 * 1024,
            null, allowLoopbackDevelopmentHttp: false, new Wire(invalidUuid.ToJsonString()));
        var uuidClient = new ManagementClient(uuidTransport);
        var uuidAuthority = new ManagementAuthority(uuidClient.Authority, new Tokens(), "org");
        var uuidReceipt = request.IsMutation ? uuidClient.CreateReceipt(request) : null;
        var uuidResult = await uuidClient.ExecuteAsync(request, uuidAuthority,
            uuidAuthority.IssueGrant(request.OperationId, target), uuidReceipt);
        await Assert.That(uuidResult.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        if (uuidReceipt is not null)
            await Assert.That(uuidReceipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    [Arguments("aws", "GET")]
    [Arguments("aws", "POST")]
    [Arguments("aws", "PATCH")]
    [Arguments("aws", "DELETE")]
    [Arguments("azure", "GET")]
    [Arguments("azure", "POST")]
    [Arguments("azure", "PATCH")]
    [Arguments("azure", "DELETE")]
    [Arguments("gcp", "GET")]
    [Arguments("gcp", "POST")]
    [Arguments("gcp", "PATCH")]
    [Arguments("gcp", "DELETE")]
    [Arguments("alicloud", "GET")]
    [Arguments("alicloud", "POST")]
    [Arguments("alicloud", "PATCH")]
    [Arguments("alicloud", "DELETE")]
    public async Task MalformedForeignIdentityEchoIsInvalidBeforeUuidValidation(string strategy, string method)
    {
        var root = JsonNode.Parse(Response(strategy))!.AsObject();
        root.First().Value!["identityId"] = "not-a-uuid";
        var wire = new Wire(root.ToJsonString());
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var target = Approved(strategy, method);

        switch (strategy)
        {
            case "aws":
                using (var request = Aws(method)) await AssertInvalid(request);
                break;
            case "azure":
                using (var request = Azure(method)) await AssertInvalid(request);
                break;
            case "gcp":
                using (var request = Gcp(method)) await AssertInvalid(request);
                break;
            default:
                using (var request = AliCloud(method)) await AssertInvalid(request);
                break;
        }

        async Task AssertInvalid<T>(ManagementRequest<T> request) where T : notnull
        {
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, target), receipt);
            await Assert.That(wire.Observed).IsTrue();
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            if (receipt is not null)
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
    }

    [Test]
    [Arguments("root-extra", SecretErrorCategory.Unknown)]
    [Arguments("row-extra", SecretErrorCategory.Unknown)]
    [Arguments("createdAt-kind", SecretErrorCategory.Unknown)]
    [Arguments("updatedAt-missing", SecretErrorCategory.Unknown)]
    [Arguments("createdAt-format", SecretErrorCategory.Invalid)]
    [Arguments("number-kind", SecretErrorCategory.Invalid)]
    public async Task ForeignCloudIdentityOnlyWinsAfterClosureAndTimestampStringPresence(string defect, SecretErrorCategory? expected)
    {
        var root = JsonNode.Parse(Response("aws"))!.AsObject();
        var row = root["identityAwsAuth"]!.AsObject();
        row["identityId"] = ForeignIdentityId;
        switch (defect)
        {
            case "root-extra": root["extra"] = true; break;
            case "row-extra": row["extra"] = true; break;
            case "createdAt-kind": row["createdAt"] = false; break;
            case "updatedAt-missing": row.Remove("updatedAt"); break;
            case "createdAt-format": row["createdAt"] = "not-a-date"; break;
            case "number-kind": row["accessTokenTTL"] = false; break;
        }
        using var request = Aws("GET");
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false,
            new Wire(root.ToJsonString()));
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, Approved(strategy: "aws", method: "GET")));
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
    }

    [Test]
    [Arguments(30, true)]
    [Arguments(31, false)]
    public async Task GeneratedCloudReaderEnforcesDepth32InsideOpaqueTrustedIps(int arrayDepth, bool accepted)
    {
        // The envelope and configuration objects contribute two levels before the opaque arrays.
        string ips = new string('[', arrayDepth) + "false" + new string(']', arrayDepth);
        string json = Response("aws").Replace(oldValue: "\"accessTokenTrustedIps\":false",
            newValue: "\"accessTokenTrustedIps\":" + ips, StringComparison.Ordinal);
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        using var request = CloudIdentityAuthenticationOperations.GetAwsAuth(organizationId: "org", IdentityId);

        if (!accepted)
        {
            await Assert.That(async () => await request.ReadAsync(response, 1024 * 1024, CancellationToken.None))
                .Throws<StructuralJsonException>();
            return;
        }

        var result = await request.ReadAsync(response, 1024 * 1024, CancellationToken.None);
        await Assert.That(result.AccessTokenTrustedIps.Value.GetRawText()).IsEqualTo(ips);
    }

    [Test]
    [Arguments("identity")]
    [Arguments("{11111111-1111-4111-8111-111111111111}")]
    [Arguments("11111111111141118111111111111111")]
    public async Task MatchingHostIdentityDoesNotReplaceDeclaredUuidValidation(string identity)
    {
        var root = JsonNode.Parse(Response("aws"))!.AsObject();
        root.First().Value!["identityId"] = identity;
        using var request = CloudIdentityAuthenticationOperations.GetAwsAuth(organizationId: "org", identityId: identity);
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false,
            new Wire(root.ToJsonString()));
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId,
            new(organizationId: "org", resourceId: identity)));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    [Arguments("GET")]
    [Arguments("POST")]
    [Arguments("PATCH")]
    [Arguments("DELETE")]
    public async Task EveryKnownResultFieldIsProjectedWithoutRequestInference(string method)
    {
        using var aws = Aws(method);
        using var azure = Azure(method);
        using var gcp = Gcp(method);
        using var ali = AliCloud(method);
        using var awsDocument = JsonDocument.Parse(Response("aws"));
        using var azureDocument = JsonDocument.Parse(Response("azure"));
        using var gcpDocument = JsonDocument.Parse(Response("gcp"));
        using var aliDocument = JsonDocument.Parse(Response("alicloud"));
        var awsResult = await aws.ReadFixtureAsync(awsDocument.RootElement);
        var azureResult = await azure.ReadFixtureAsync(azureDocument.RootElement);
        var gcpResult = await gcp.ReadFixtureAsync(gcpDocument.RootElement);
        var aliResult = await ali.ReadFixtureAsync(aliDocument.RootElement);
        await Assert.That(awsResult.Type).IsEqualTo("returned-aws");
        await Assert.That(awsResult.AllowedAccountIds).IsEqualTo("");
        await Assert.That(awsResult.AllowedPrincipalArns).IsEqualTo("returned-principals");
        await Assert.That(awsResult.StsEndpoint).IsEqualTo("");
        await Assert.That(awsResult.AccessTokenPeriod?.GetDecimal()).IsEqualTo(1.25m);
        await Assert.That(azureResult.TenantId).IsEqualTo("");
        await Assert.That(azureResult.Resource).IsEqualTo("returned-resource");
        await Assert.That(azureResult.AllowedServicePrincipalIds).IsEqualTo("");
        await Assert.That(azureResult.AccessTokenPeriod?.GetDecimal()).IsEqualTo(1.25m);
        await Assert.That(gcpResult.Type).IsEqualTo("returned-gcp"); // No response enum is declared.
        await Assert.That(gcpResult.AllowedProjects.IsNull).IsTrue();
        await Assert.That(gcpResult.AllowedServiceAccounts.Value).IsEqualTo("");
        await Assert.That(gcpResult.AllowedZones.IsPresent).IsFalse();
        await Assert.That(gcpResult.AccessTokenPeriod?.GetDecimal()).IsEqualTo(1.25m);
        await Assert.That(aliResult.Type).IsEqualTo("returned-ali");
        await Assert.That(aliResult.AllowedArns).IsEqualTo("");
        foreach (var result in new WorkloadAuthConfiguration[] { awsResult, azureResult, gcpResult, aliResult })
        {
            await Assert.That(result.Id).IsEqualTo(ConfigurationId);
            await Assert.That(result.IdentityId).IsEqualTo(IdentityId);
            await Assert.That(result.CreatedAt).IsEqualTo(DateTimeOffset.Parse("2026-10-10T00:00:00Z"));
            await Assert.That(result.UpdatedAt).IsEqualTo(DateTimeOffset.Parse("2026-10-11T00:00:00Z"));
            await Assert.That(result.AccessTokenTTL?.GetDecimal()).IsEqualTo(0.5m);
            await Assert.That(result.AccessTokenMaxTTL?.GetDecimal()).IsEqualTo(1.5m);
            await Assert.That(result.AccessTokenNumUsesLimit?.GetDecimal()).IsEqualTo(0m);
            await Assert.That(result.AccessTokenTrustedIps.IsPresent).IsTrue();
            await Assert.That(JsonSerializer.Serialize(result, result.GetType())).IsEqualTo("{}");
            await Assert.That(result.ToString()!.Contains("returned", StringComparison.Ordinal)).IsFalse();
        }
        await Descriptor(aws, strategy: "aws", method);
        await Descriptor(azure, strategy: "azure", method);
        await Descriptor(gcp, strategy: "gcp", method);
        await Descriptor(ali, strategy: "alicloud", method);
    }

    private static async Task Descriptor<T>(ManagementRequest<T> request, string strategy, string method) where T : notnull
    {
        await Assert.That(request.OperationId).IsEqualTo($"infisical.{method.ToLowerInvariant()}.v1.auth.{strategy}.auth.identities.by.identityId");
        await Assert.That(request.IsMutation).IsEqualTo(method != "GET");
        var bytes = request.CopyBody();
        await Assert.That(bytes is null).IsEqualTo(method is "GET" or "DELETE");
        if (bytes is not null) Array.Clear(bytes);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task EveryRequestFieldAndCopiedPolicyRetainsExplicitValues(bool update)
    {
        var ips = new List<IdentityTrustedIp> { new("127.0.0.1/32") };
        var policy = new WorkloadAuthTokenPolicy(accessTokenTTL: 0, accessTokenMaxTTL: update ? 0 : 1, 0, ips);
        var awsInput = new AwsAuthConfigurationInput(allowedPrincipalArns: "", allowedAccountIds: "", stsEndpoint: "endpoint-canary", policy);
        var azureInput = new AzureAuthConfigurationInput(tenantId: "", resource: "", allowedServicePrincipalIds: "", policy);
        var gcpInput = new GcpAuthConfigurationInput(GcpAuthConfigurationType.Gce, allowedServiceAccounts: "", allowedProjects: "", allowedZones: "", policy);
        var aliInput = new AliCloudAuthConfigurationInput("arn-canary", policy);
        using var aws = update ? CloudIdentityAuthenticationOperations.UpdateAwsAuth(organizationId: "org", IdentityId, awsInput)
            : CloudIdentityAuthenticationOperations.AttachAwsAuth(organizationId: "org", IdentityId, awsInput);
        using var azure = update ? CloudIdentityAuthenticationOperations.UpdateAzureAuth(organizationId: "org", IdentityId, azureInput)
            : CloudIdentityAuthenticationOperations.AttachAzureAuth(organizationId: "org", IdentityId, azureInput);
        using var gcp = update ? CloudIdentityAuthenticationOperations.UpdateGcpAuth(organizationId: "org", IdentityId, gcpInput)
            : CloudIdentityAuthenticationOperations.AttachGcpAuth(organizationId: "org", IdentityId, gcpInput);
        using var ali = update ? CloudIdentityAuthenticationOperations.UpdateAliCloudAuth(organizationId: "org", IdentityId, aliInput)
            : CloudIdentityAuthenticationOperations.AttachAliCloudAuth(organizationId: "org", IdentityId, aliInput);
        ips.Clear();
        using var a = Body(aws);
        using var z = Body(azure);
        using var g = Body(gcp);
        using var c = Body(ali);
        await Assert.That(a.RootElement.EnumerateObject().Count()).IsEqualTo(7);
        await Assert.That(z.RootElement.EnumerateObject().Count()).IsEqualTo(7);
        await Assert.That(g.RootElement.EnumerateObject().Count()).IsEqualTo(8);
        await Assert.That(c.RootElement.EnumerateObject().Count()).IsEqualTo(5);
        foreach (var body in new[] { a.RootElement, z.RootElement, g.RootElement, c.RootElement })
        {
            await Assert.That(body.GetProperty("accessTokenTTL").GetInt32()).IsEqualTo(0);
            await Assert.That(body.GetProperty("accessTokenMaxTTL").GetInt32()).IsEqualTo(update ? 0 : 1);
            await Assert.That(body.GetProperty("accessTokenNumUsesLimit").GetInt64()).IsEqualTo(0L);
            await Assert.That(body.GetProperty("accessTokenTrustedIps")[0].GetProperty("ipAddress").GetString()).IsEqualTo("127.0.0.1/32");
        }
        await Assert.That(a.RootElement.GetProperty("allowedPrincipalArns").GetString()).IsEqualTo("");
        await Assert.That(a.RootElement.GetProperty("allowedAccountIds").GetString()).IsEqualTo("");
        await Assert.That(a.RootElement.GetProperty("stsEndpoint").GetString()).IsEqualTo("endpoint-canary");
        foreach (string field in new[] { "tenantId", "resource", "allowedServicePrincipalIds" })
            await Assert.That(z.RootElement.GetProperty(field).GetString()).IsEqualTo("");
        foreach (string field in new[] { "allowedProjects", "allowedServiceAccounts", "allowedZones" })
            await Assert.That(g.RootElement.GetProperty(field).GetString()).IsEqualTo("");
        await Assert.That(g.RootElement.GetProperty("type").GetString()).IsEqualTo("gce");
        await Assert.That(c.RootElement.GetProperty("allowedArns").GetString()).IsEqualTo("arn-canary");
        await Assert.That(aws.Target.SecondaryId).IsEqualTo(CloudIdentityAuthenticationOperations.AwsAuthConfigurationTarget(organizationId: "org", IdentityId, awsInput, update).SecondaryId);
        await Assert.That(azure.Target.SecondaryId).IsEqualTo(CloudIdentityAuthenticationOperations.AzureAuthConfigurationTarget(organizationId: "org", IdentityId, azureInput, update).SecondaryId);
        await Assert.That(gcp.Target.SecondaryId).IsEqualTo(CloudIdentityAuthenticationOperations.GcpAuthConfigurationTarget(organizationId: "org", IdentityId, gcpInput, update).SecondaryId);
        await Assert.That(ali.Target.SecondaryId).IsEqualTo(CloudIdentityAuthenticationOperations.AliCloudAuthConfigurationTarget(organizationId: "org", IdentityId, aliInput, update).SecondaryId);
        foreach (var input in new object[] { awsInput, azureInput, gcpInput, aliInput, policy })
        {
            await Assert.That(JsonSerializer.Serialize(input)).IsEqualTo("{}");
            await Assert.That(input.ToString()!.Contains("canary", StringComparison.Ordinal)).IsFalse();
        }
        var copy = aws.CopyBody()!;
        Array.Clear(copy);
        using var intact = Body(aws);
        await Assert.That(intact.RootElement.GetProperty("stsEndpoint").GetString()).IsEqualTo("endpoint-canary");
    }

    [Test]
    [Arguments(GcpAuthConfigurationType.Iam)]
    [Arguments(GcpAuthConfigurationType.Gce)]
    public async Task GcpDiscriminatorsAllowAllEstablishedFieldsOnBothMethods(GcpAuthConfigurationType type)
    {
        var input = new GcpAuthConfigurationInput(type, allowedServiceAccounts: "accounts", allowedProjects: "projects", allowedZones: "zones");
        using var attach = CloudIdentityAuthenticationOperations.AttachGcpAuth(organizationId: "org", IdentityId, input);
        using var update = CloudIdentityAuthenticationOperations.UpdateGcpAuth(organizationId: "org", IdentityId, input);
        foreach (var request in new[] { attach, update })
        {
            using var body = Body(request);
            await Assert.That(body.RootElement.GetProperty("type").GetString()).IsEqualTo(type == GcpAuthConfigurationType.Iam ? "iam" : "gce");
            await Assert.That(body.RootElement.GetProperty("allowedProjects").GetString()).IsEqualTo("projects");
            await Assert.That(body.RootElement.GetProperty("allowedZones").GetString()).IsEqualTo("zones");
            await Assert.That(body.RootElement.GetProperty("allowedServiceAccounts").GetString()).IsEqualTo("accounts");
        }
        await Assert.That(attach.Target.SecondaryId == update.Target.SecondaryId).IsFalse();
    }

    [Test]
    public async Task OmittedPatchAndEmptyPolicyHaveDistinctWholeIntentWithoutDefaults()
    {
        using var aws = CloudIdentityAuthenticationOperations.UpdateAwsAuth(organizationId: "org", IdentityId, new());
        using var azure = CloudIdentityAuthenticationOperations.UpdateAzureAuth(organizationId: "org", IdentityId, new());
        using var gcp = CloudIdentityAuthenticationOperations.UpdateGcpAuth(organizationId: "org", IdentityId, new());
        using var a = Body(aws);
        using var z = Body(azure);
        using var g = Body(gcp);
        foreach (var document in new[] { a, z, g }) await Assert.That(document.RootElement.EnumerateObject().Count()).IsEqualTo(0);
        // Current packet permits []; frozen registry's older minItems=1 is not inferred into current contracts.
        using var explicitEmpty = CloudIdentityAuthenticationOperations.UpdateAwsAuth(organizationId: "org", IdentityId,
            new(allowedAccountIds: "", policy: new(accessTokenTrustedIps: [])));
        using var body = Body(explicitEmpty);
        await Assert.That(body.RootElement.GetProperty("accessTokenTrustedIps").GetArrayLength()).IsEqualTo(0);
        await Assert.That(body.RootElement.GetProperty("allowedAccountIds").GetString()).IsEqualTo("");
        await Assert.That(aws.Target.SecondaryId == explicitEmpty.Target.SecondaryId).IsFalse();
        using var ali = CloudIdentityAuthenticationOperations.UpdateAliCloudAuth(organizationId: "org", IdentityId, new("arns"));
        using var aliBody = Body(ali);
        await Assert.That(aliBody.RootElement.EnumerateObject().Count()).IsEqualTo(1);
    }

    [Test]
    public async Task InvalidBranchesAndNativeBoundsFailBeforeDispatch()
    {
        await Assert.That(() => new AwsAuthConfigurationInput(stsEndpoint: "")).Throws<ArgumentException>();
        await Assert.That(() => new AwsAuthConfigurationInput(allowedAccountIds: new string('a', 4097))).Throws<ArgumentException>();
        await Assert.That(() => new AwsAuthConfigurationInput(allowedPrincipalArns: new string('a', 4097))).Throws<ArgumentException>();
        await Assert.That(() => new AliCloudAuthConfigurationInput("")).Throws<ArgumentException>();
        await Assert.That(() => new AliCloudAuthConfigurationInput(new string('a', 501))).Throws<ArgumentException>();
        await Assert.That(() => new AliCloudAuthConfigurationInput(null!)).Throws<ArgumentNullException>();
        await Assert.That(() => new GcpAuthConfigurationInput((GcpAuthConfigurationType)9)).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AttachGcpAuth(organizationId: "org", IdentityId, new())).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AttachAzureAuth(organizationId: "org", IdentityId, new())).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AttachAzureAuth(organizationId: "org", IdentityId, new(tenantId: ""))).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AttachAwsAuth(organizationId: "org", IdentityId, new(policy: new(accessTokenMaxTTL: 0)))).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AttachAliCloudAuth(organizationId: "org", IdentityId, new("arns", new(accessTokenMaxTTL: 0)))).Throws<ArgumentException>();
        await Assert.That(() => new WorkloadAuthTokenPolicy(-1)).Throws<ArgumentException>();
        await Assert.That(() => new WorkloadAuthTokenPolicy(accessTokenMaxTTL: 315360001)).Throws<ArgumentException>();
        await Assert.That(() => new WorkloadAuthTokenPolicy(accessTokenNumUsesLimit: -1)).Throws<ArgumentException>();
        await Assert.That(() => new WorkloadAuthTokenPolicy(accessTokenTrustedIps: [null!])).Throws<ArgumentException>();
        await Assert.That(() => CloudIdentityAuthenticationOperations.AwsAuthConfigurationTarget(organizationId: "org", IdentityId, null!)).Throws<ArgumentNullException>();
        using var maximum = CloudIdentityAuthenticationOperations.AttachAliCloudAuth(organizationId: "org", IdentityId,
            new(new string('a', 500), new(accessTokenTTL: 315360000, accessTokenMaxTTL: 315360000, long.MaxValue)));
        using var body = Body(maximum);
        await Assert.That(body.RootElement.GetProperty("accessTokenNumUsesLimit").GetInt64()).IsEqualTo(long.MaxValue);
        await Assert.That(body.RootElement.GetProperty("accessTokenTTL").GetInt32()).IsEqualTo(315360000);
    }

    [Test]
    [Arguments("aws")]
    [Arguments("azure")]
    [Arguments("gcp")]
    [Arguments("alicloud")]
    public async Task ChangedWholeIntentIsDeniedBeforeTokenAcquisition(string strategy)
    {
        var tokens = new Tokens();
        var wire = new Wire("{}");
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, tokens, "org");
        switch (strategy)
        {
            case "aws":
                using (var request = CloudIdentityAuthenticationOperations.UpdateAwsAuth(organizationId: "org", IdentityId, new(allowedAccountIds: "")))
                    await Denied(client, authority, request, Approved(strategy, method: "PATCH"));
                break;
            case "azure":
                using (var request = CloudIdentityAuthenticationOperations.UpdateAzureAuth(organizationId: "org", IdentityId, new(resource: "")))
                    await Denied(client, authority, request, Approved(strategy, method: "PATCH"));
                break;
            case "gcp":
                using (var request = CloudIdentityAuthenticationOperations.UpdateGcpAuth(organizationId: "org", IdentityId, new(allowedZones: "")))
                    await Denied(client, authority, request, Approved(strategy, method: "PATCH"));
                break;
            default:
                using (var request = CloudIdentityAuthenticationOperations.UpdateAliCloudAuth(organizationId: "org", IdentityId, new("other")))
                    await Denied(client, authority, request, Approved(strategy, method: "PATCH"));
                break;
        }
        await Assert.That(() => authority.IssueGrant("operation", new(organizationId: "foreign", resourceId: IdentityId))).Throws<ArgumentException>();
        await Assert.That(tokens.Acquired).IsFalse();
        await Assert.That(wire.Observed).IsFalse();
    }

    private static async Task Denied<T>(ManagementClient client, ManagementAuthority authority,
        ManagementRequest<T> request, ManagementTarget target) where T : notnull
    {
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    [Arguments("aws")]
    [Arguments("azure")]
    [Arguments("gcp")]
    [Arguments("alicloud")]
    public async Task KnownMalformedFieldsFailWhileUnknownNodesRemainFlags(string strategy)
    {
        foreach (string response in new[]
        {
            Response(strategy).Replace(oldValue: $"\"identityId\":\"{IdentityId}\"", newValue: $"\"identityId\":\"{ForeignIdentityId}\"", StringComparison.Ordinal),
            Response(strategy).Replace(oldValue: "\"accessTokenTTL\":0.5", newValue: "\"accessTokenTTL\":null", StringComparison.Ordinal),
            Response(strategy).Replace(oldValue: "\"createdAt\":\"2026-10-10T00:00:00Z\",", newValue: "", StringComparison.Ordinal),
            Response(strategy).Replace(oldValue: "\"updatedAt\":\"2026-10-11T00:00:00Z\"", newValue: "\"updatedAt\":false", StringComparison.Ordinal)
        })
        {
            using var document = JsonDocument.Parse(response);
            await Assert.That(async () => await ReadConfigurationAsync(strategy, document.RootElement)).Throws<ManagementContractException>();
        }
        string valid = Response(strategy);
        using var absent = JsonDocument.Parse(valid.Replace(oldValue: "\"accessTokenTrustedIps\":false,", newValue: "", StringComparison.Ordinal)
            .Replace(oldValue: "\"accessTokenTTL\":0.5,", newValue: "", StringComparison.Ordinal)
            .Replace(oldValue: "\"accessTokenMaxTTL\":1.5,", newValue: "", StringComparison.Ordinal)
            .Replace(oldValue: "\"accessTokenNumUsesLimit\":0,", newValue: "", StringComparison.Ordinal));
        var result = await ReadConfigurationAsync(strategy, absent.RootElement);
        await Assert.That(result.AccessTokenTrustedIps.IsPresent).IsFalse();
        await Assert.That(result.AccessTokenTTL is null).IsTrue();
        await Assert.That(result.AccessTokenMaxTTL is null).IsTrue();
        await Assert.That(result.AccessTokenNumUsesLimit is null).IsTrue();
        foreach (string unknown in new[] { "null", "[]", "{}", "\"opaque\"", "42" })
        {
            using var document = JsonDocument.Parse(valid.Replace(oldValue: "\"accessTokenTrustedIps\":false", newValue: "\"accessTokenTrustedIps\":" + unknown, StringComparison.Ordinal));
            await Assert.That((await ReadConfigurationAsync(strategy, document.RootElement)).AccessTokenTrustedIps.IsPresent).IsTrue();
        }
    }

    [Test]
    public async Task NullableGcpFieldsRetainAbsenceNullAndEmptyIndependently()
    {
        using var request = Gcp("GET");
        foreach (string field in new[] { "allowedProjects", "allowedServiceAccounts", "allowedZones" })
            foreach (string node in new[] { "", ",\"" + field + "\":null", ",\"" + field + "\":\"\"" })
            {
                using var document = JsonDocument.Parse("{\"identityGcpAuth\":{" + Common + ",\"type\":\"gce\"" + node + "}}");
                var result = await request.ReadFixtureAsync(document.RootElement);
                var value = field == "allowedProjects" ? result.AllowedProjects : field == "allowedServiceAccounts" ? result.AllowedServiceAccounts : result.AllowedZones;
                await Assert.That(value.IsPresent).IsEqualTo(node.Length != 0);
                if (node.EndsWith("null", StringComparison.Ordinal)) await Assert.That(value.IsNull).IsTrue();
                if (node.EndsWith("\"\"", StringComparison.Ordinal)) await Assert.That(value.Value).IsEqualTo("");
            }
    }

    [Test]
    [Arguments("aws")]
    [Arguments("azure")]
    [Arguments("gcp")]
    [Arguments("alicloud")]
    public async Task EveryStrategySpecificKnownPrimitiveIsValidated(string strategy)
    {
        using var original = JsonDocument.Parse(Response(strategy));
        var inner = original.RootElement.EnumerateObject().Single().Value;
        string[] fields = strategy switch
        {
            "aws" => ["type", "allowedPrincipalArns", "allowedAccountIds", "stsEndpoint", "accessTokenPeriod"],
            "azure" => ["tenantId", "resource", "allowedServicePrincipalIds", "accessTokenPeriod"],
            "gcp" => ["type", "allowedProjects", "allowedServiceAccounts", "accessTokenPeriod"],
            _ => ["type", "allowedArns"]
        };
        foreach (string field in fields)
        {
            string old = "\"" + field + "\":" + inner.GetProperty(field).GetRawText();
            using var malformed = JsonDocument.Parse(Response(strategy).Replace(oldValue: old, newValue: "\"" + field + "\":false", StringComparison.Ordinal));
            await Assert.That(async () => await ReadConfigurationAsync(strategy, malformed.RootElement)).Throws<ManagementContractException>();
        }
        if (strategy != "alicloud")
        {
            using var absent = JsonDocument.Parse(Response(strategy).Replace(oldValue: ",\"accessTokenPeriod\":1.25", newValue: "", StringComparison.Ordinal));
            var result = await ReadConfigurationAsync(strategy, absent.RootElement);
            ManagementNumber? period = result switch
            {
                AwsAuthConfiguration aws => aws.AccessTokenPeriod,
                AzureAuthConfiguration azure => azure.AccessTokenPeriod,
                GcpAuthConfiguration gcp => gcp.AccessTokenPeriod,
                _ => throw new InvalidOperationException()
            };
            await Assert.That(period is null).IsTrue();
        }
    }

    [Test]
    [Arguments("aws", "GET")]
    [Arguments("aws", "POST")]
    [Arguments("aws", "PATCH")]
    [Arguments("aws", "DELETE")]
    [Arguments("azure", "GET")]
    [Arguments("azure", "POST")]
    [Arguments("azure", "PATCH")]
    [Arguments("azure", "DELETE")]
    [Arguments("gcp", "GET")]
    [Arguments("gcp", "POST")]
    [Arguments("gcp", "PATCH")]
    [Arguments("gcp", "DELETE")]
    [Arguments("alicloud", "GET")]
    [Arguments("alicloud", "POST")]
    [Arguments("alicloud", "PATCH")]
    [Arguments("alicloud", "DELETE")]
    public async Task GeneratedRoutesConstructWithoutDispatch(string strategy, string method)
    {
        var wire = new Wire("{}");
        var origin = new Uri("https://management.test");
        using var transport = new ManagementTransport(origin, 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        using var body = new StringContent("""{"canary":false}""", Encoding.UTF8, "application/json");
        using var request = await (strategy switch
        {
            "aws" => Build(Aws(method)),
            "azure" => Build(Azure(method)),
            "gcp" => Build(Gcp(method)),
            _ => Build(AliCloud(method))
        });
        await Assert.That(request.Method.Method).IsEqualTo(method);
        await Assert.That(new Uri(origin, request.RequestUri!).AbsolutePath).IsEqualTo($"/api/v1/auth/{strategy}-auth/identities/{IdentityId}");
        if (method is "POST" or "PATCH")
            await Assert.That(await request.Content!.ReadAsStringAsync()).IsEqualTo("""{"canary":false}""");
        else await Assert.That(request.Content is null).IsTrue();
        await Assert.That(wire.Observed).IsFalse();

        async Task<HttpRequestMessage> Build<T>(ManagementRequest<T> operation) where T : notnull
        {
            using (operation)
                return await transport.BuildAsync(operation, body, CancellationToken.None);
        }
    }

    private static ManagementRequest<AwsAuthConfiguration> Aws(string method) => method switch
    {
        "POST" => CloudIdentityAuthenticationOperations.AttachAwsAuth(organizationId: "org", IdentityId, new()),
        "PATCH" => CloudIdentityAuthenticationOperations.UpdateAwsAuth(organizationId: "org", IdentityId, new()),
        "GET" => CloudIdentityAuthenticationOperations.GetAwsAuth(organizationId: "org", IdentityId),
        _ => CloudIdentityAuthenticationOperations.DeleteAwsAuth(organizationId: "org", IdentityId)
    };
    private static ManagementRequest<AzureAuthConfiguration> Azure(string method) => method switch
    {
        "POST" => CloudIdentityAuthenticationOperations.AttachAzureAuth(organizationId: "org", IdentityId, new(tenantId: "", resource: "")),
        "PATCH" => CloudIdentityAuthenticationOperations.UpdateAzureAuth(organizationId: "org", IdentityId, new(tenantId: "", resource: "")),
        "GET" => CloudIdentityAuthenticationOperations.GetAzureAuth(organizationId: "org", IdentityId),
        _ => CloudIdentityAuthenticationOperations.DeleteAzureAuth(organizationId: "org", IdentityId)
    };
    private static ManagementRequest<GcpAuthConfiguration> Gcp(string method) => method switch
    {
        "POST" => CloudIdentityAuthenticationOperations.AttachGcpAuth(organizationId: "org", IdentityId, new(GcpAuthConfigurationType.Iam)),
        "PATCH" => CloudIdentityAuthenticationOperations.UpdateGcpAuth(organizationId: "org", IdentityId, new(GcpAuthConfigurationType.Iam)),
        "GET" => CloudIdentityAuthenticationOperations.GetGcpAuth(organizationId: "org", IdentityId),
        _ => CloudIdentityAuthenticationOperations.DeleteGcpAuth(organizationId: "org", IdentityId)
    };
    private static ManagementRequest<AliCloudAuthConfiguration> AliCloud(string method) => method switch
    {
        "POST" => CloudIdentityAuthenticationOperations.AttachAliCloudAuth(organizationId: "org", IdentityId, new("arns")),
        "PATCH" => CloudIdentityAuthenticationOperations.UpdateAliCloudAuth(organizationId: "org", IdentityId, new("arns")),
        "GET" => CloudIdentityAuthenticationOperations.GetAliCloudAuth(organizationId: "org", IdentityId),
        _ => CloudIdentityAuthenticationOperations.DeleteAliCloudAuth(organizationId: "org", IdentityId)
    };
    private static ManagementTarget Approved(string strategy, string method) => method is "GET" or "DELETE"
        ? new(organizationId: "org", resourceId: IdentityId) : strategy switch
        {
            "aws" => CloudIdentityAuthenticationOperations.AwsAuthConfigurationTarget(organizationId: "org", IdentityId, new(), method == "PATCH"),
            "azure" => CloudIdentityAuthenticationOperations.AzureAuthConfigurationTarget(organizationId: "org", IdentityId, new(tenantId: "", resource: ""), method == "PATCH"),
            "gcp" => CloudIdentityAuthenticationOperations.GcpAuthConfigurationTarget(organizationId: "org", IdentityId, new(GcpAuthConfigurationType.Iam), method == "PATCH"),
            _ => CloudIdentityAuthenticationOperations.AliCloudAuthConfigurationTarget(organizationId: "org", IdentityId, new("arns"), method == "PATCH")
        };
    private static async ValueTask<WorkloadAuthConfiguration> ReadConfigurationAsync(string strategy, JsonElement root)
    {
        switch (strategy)
        {
            case "aws": using (var request = Aws("GET")) return await request.ReadFixtureAsync(root);
            case "azure": using (var request = Azure("GET")) return await request.ReadFixtureAsync(root);
            case "gcp": using (var request = Gcp("GET")) return await request.ReadFixtureAsync(root);
            default: using (var request = AliCloud("GET")) return await request.ReadFixtureAsync(root);
        }
    }
    private static JsonDocument Body<T>(ManagementRequest<T> request) where T : notnull
    {
        byte[] bytes = request.CopyBody()!;
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            return JsonDocument.Parse(stream);
        }
        finally { Array.Clear(bytes); }
    }
    private const string Common = $$"""
        "id":"{{ConfigurationId}}","identityId":"{{IdentityId}}","createdAt":"2026-10-10T00:00:00Z","updatedAt":"2026-10-11T00:00:00Z",
        "accessTokenTTL":0.5,"accessTokenMaxTTL":1.5,"accessTokenNumUsesLimit":0,"accessTokenTrustedIps":false
        """;
    private static string Response(string strategy) => "{\"" + (strategy switch
    {
        "aws" => "identityAwsAuth",
        "azure" => "identityAzureAuth",
        "gcp" => "identityGcpAuth",
        _ => "identityAliCloudAuth"
    }) + "\":{" + Common + "," + (strategy switch
    {
        "aws" => "\"type\":\"returned-aws\",\"allowedPrincipalArns\":\"returned-principals\",\"allowedAccountIds\":\"\",\"stsEndpoint\":\"\",\"accessTokenPeriod\":1.25",
        "azure" => "\"tenantId\":\"\",\"resource\":\"returned-resource\",\"allowedServicePrincipalIds\":\"\",\"accessTokenPeriod\":1.25",
        "gcp" => "\"type\":\"returned-gcp\",\"allowedProjects\":null,\"allowedServiceAccounts\":\"\",\"accessTokenPeriod\":1.25",
        _ => "\"type\":\"returned-ali\",\"allowedArns\":\"\""
    }) + "}}";

    private sealed class Tokens : IInfisicalTokenSource
    {
        internal bool Acquired { get; private set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            Acquired = true;
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("admin-canary"))));
        }
    }

    private sealed class Wire(string response) : HttpMessageHandler
    {
        internal bool Observed { get; private set; }
        internal string? Method { get; private set; }
        internal string? Path { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Observed = true;
            Method = request.Method.Method;
            Path = request.RequestUri!.AbsolutePath;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(response, Encoding.UTF8, "application/json")
            });
        }
    }
}
