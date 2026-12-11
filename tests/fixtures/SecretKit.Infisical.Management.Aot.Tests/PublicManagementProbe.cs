using System.Net;
using System.Text;
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Infisical.Management;

internal static class PublicManagementProbe
{
    private const string Org = "10000000-0000-0000-0000-000000000002";
    private const string Id = "10000000-0000-0000-0000-000000000003";
    private const string Project = "opaque-project";
    private const string Stamp = "2026-11-28T02:30:00.120+02:30";

    internal static async Task RunAsync()
    {
        await MetadataAsync();
        await AccessAsync();
        await MaterialAsync();
    }

    private static async Task MetadataAsync()
    {
        var auth = await Execute(IdentityAuthenticationOperations.GetTokenAuth(Org, Id),
            "infisical.get.v1.auth.token.auth.identities.by.identityId", new(Org, resourceId: Id),
            "/api/v1/auth/token-auth/identities/" + Id, $$$"""
            {"identityTokenAuth":{"id":"{{{Org}}}","identityId":"{{{Id}}}","createdAt":"{{{Stamp}}}",
             "updatedAt":"{{{Stamp}}}","accessTokenNumUsesLimit":9007199254740993}}
            """);
        Check(auth.Value.AccessTokenNumUsesLimit?.Export() == "9007199254740993", "public-auth-number");

        var group = await Execute(ScopedAccessOperations.GetGroup(Org, Id), "infisical.get.v1.groups.by.id",
            new(Org, resourceId: Id), "/api/v1/groups/" + Id, $$$"""
            {"id":"{{{Id}}}","orgId":"{{{Org}}}","name":"fixture","slug":"fixture","role":"member",
             "createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}","customRoleSlug":null}
            """);
        Check(group.Value.CustomRoleSlug.IsNull && group.Value.CreatedAt == Stamp, "public-group-null-date");

        var project = await Execute(ProjectOperations.GetProject(Org, Project), "infisical.get.v1.projects.by.projectId",
            new(Org, Project), "/api/v1/projects/" + Project, $$$"""
            {"project":{"id":"{{{Project}}}","_id":"{{{Project}}}","orgId":"{{{Org}}}","name":"fixture","slug":"fixture",
             "type":"secret-manager","createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}","environments":[],"deletedEnvironments":[]}}
            """);
        Check(project.Value.NativeId.Value == Project && !project.Value.Description.IsPresent, "public-project-presence");

        var template = await Execute(ProjectTemplateOperations.GetProjectTemplate(Org, Id),
            "infisical.get.v1.project.templates.by.templateId", new(Org, resourceId: Id), "/api/v1/project-templates/" + Id, $$$"""
            {"projectTemplate":{"id":"{{{Id}}}","orgId":"{{{Org}}}","name":"fixture","createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}",
             "roles":[],"environments":[],"groups":null,"users":[],"identities":[],"projectManagedIdentities":null}}
            """);
        Check(template.Value.Groups is null && template.Value.Users is { Count: 0 }, "public-template-null-empty");
    }

    private static async Task AccessAsync()
    {
        const string members = $$$"""
            {"memberships":[{"id":"{{{Org}}}","userId":"{{{Id}}}","projectId":"{{{Project}}}","createdAt":"{{{Stamp}}}",
             "user":{"username":"fixture","id":"{{{Id}}}"},"roles":[]}]}
            """;
        Task<SecretOutcome<ManagementPage<ProjectMembershipSummary>>> Membership(string json) =>
            Execute(ProjectMembershipOperations.ListProjectMemberships(Org, Project), "infisical.get.v1.projects.by.projectId.memberships",
                new(Org, Project), "/api/v1/projects/" + Project + "/memberships", json);
        var membership = (await Membership(members)).Value.Items.Single();
        Check(membership.UserId == Id && membership.CreatedAt == Stamp, "public-membership");
        Check((await Membership(members.Replace(Project, "foreign-project", StringComparison.Ordinal))).Error?.Code == SecretErrorCode.Invalid,
            "public-membership-foreign");

        var privileges = await Execute(IdentityPrivilegeOperations.ListProjectPrivileges(Org, Project, Id),
            "infisical.get.v2.identity.project.additional.privilege", new(Org, Project, Id),
            "/api/v2/identity-project-additional-privilege?projectId=" + Project + "&identityId=" + Id, $$$"""
            {"privileges":[{"id":"{{{Id}}}","slug":"fixture","createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}"}]}
            """);
        var privilege = privileges.Value.Items.Single();
        Check(privilege.Slug == "fixture" && privilege.Permissions is null, "public-privilege-omission");

        var from = DateTimeOffset.UnixEpoch;
        var until = from.AddDays(1);
        var audit = await Execute(GovernanceOperations.ReadAudit(Org, from, until, offset: 7, limit: 2),
            "infisical.get.v1.organization.audit.logs", GovernanceOperations.AuditReadTarget(Org, from, until, offset: 7, limit: 2),
            "/api/v1/organization/audit-logs?offset=7&limit=2&startDate=1970-01-01T00%3A00%3A00.0000000%2B00%3A00" +
            "&endDate=1970-01-02T00%3A00%3A00.0000000%2B00%3A00", $$$"""
            {"auditLogs":[false,{"id":"{{{Id}}}","orgId":"{{{Org}}}","createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}",
             "actor":{"type":"identity"},"event":{"type":"get-secret","class":"data-access"}}]}
            """);
        var page = audit.Value;
        Check(page.Items[0].Ordinal == 7 && page.Items[0].Outcome.Error?.Code == SecretErrorCode.Unknown &&
            page.Items[1].Ordinal == 8 && page.Items[1].Outcome.Value.CreatedAt == Stamp && page.NextOffset == 9, "public-audit-isolation");
    }

    private static async Task MaterialAsync()
    {
        const string accessId = "infisical.post.v1.shared.secrets.by.id.access";
        const string share = $$$"""
            {"id":"fixture","secretValue":"synthetic-value","createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}","expiresAt":"{{{Stamp}}}"}
            """;
        Task<SecretOutcome<SharedValue>> Access(string json, DispatchEvidence evidence) =>
            Execute(SharingOperations.AccessShare(Org, "fixture"), accessId, SharingOperations.AccessShareTarget(Org, "fixture"),
                "/api/v1/shared-secrets/fixture/access", json, evidence);
        var value = (await Access(share, DispatchEvidence.Applied)).Value;
        Owned(value, value.Material, "synthetic-value");
        var rejected = await Access(share.Replace(Stamp, "bad-date", StringComparison.Ordinal), DispatchEvidence.PossiblyDispatched);
        Check(rejected.Error?.Code == SecretErrorCode.Unknown, "public-share-rejected");

        var gateway = await Execute(GatewayAdministrationOperations.GenerateEnrollmentToken(Org, Id),
            "infisical.post.v3.gateways.by.gatewayId.token.auth.generate.enrollment.token", new(Org, resourceId: Id),
            "/api/v3/gateways/" + Id + "/token-auth/generate-enrollment-token",
            $$$"""{"token":"synthetic-enrollment","expiresAt":"{{{Stamp}}}"}""", DispatchEvidence.Applied);
        Check(gateway.Value.ExpiresAt == Stamp, "public-gateway-date");
        Owned(gateway.Value, gateway.Value.Material, "synthetic-enrollment");

        var proxy = await Execute(ProxiedServiceAdministrationOperations.Get(Org, Project, Id),
            "infisical.get.v1.proxied.services.by.serviceId", new(Org, Project, Id), "/api/v1/proxied-services/" + Id, $$$"""
            {"service":{"id":"{{{Id}}}","name":"fixture","folderId":"{{{Org}}}","hostPattern":"fixture.invalid",
             "createdAt":"{{{Stamp}}}","updatedAt":"{{{Stamp}}}","canProxy":true,
             "credentials":[{"id":"{{{Org}}}","serviceId":"{{{Id}}}","role":"header-rewrite","placeholderValue":"synthetic-placeholder"}]}}
            """);
        SecretMaterial placeholderMaterial;
        using (var service = proxy.Value)
        {
            Check(service.Credentials.IsPresent && !service.Credentials.IsNull, "public-proxy-credentials");
            var placeholder = service.Credentials.Value.Single().PlaceholderValue;
            Check(placeholder.IsPresent && !placeholder.IsNull, "public-proxy-placeholder");
            placeholderMaterial = placeholder.Value;
            Check(placeholderMaterial.Use(static chars => chars.SequenceEqual("synthetic-placeholder")), "public-owned-value");
        }
        Disposed(placeholderMaterial);

        foreach (var (dialect, profile) in new[]
        {
            ("postgres", InfisicalRotationProfile.PostgresCredentials), ("mysql", InfisicalRotationProfile.MysqlCredentials),
            ("mssql", InfisicalRotationProfile.MssqlCredentials)
        })
        {
            var address = new InfisicalRotationAddress(Project, "dev", "/", profile, Id);
            var request = profile switch
            {
                InfisicalRotationProfile.PostgresCredentials => PostgresSecretRotationOperations.GetGeneratedCredentials(Org, address),
                InfisicalRotationProfile.MysqlCredentials => MySqlSecretRotationOperations.GetGeneratedCredentials(Org, address),
                InfisicalRotationProfile.MssqlCredentials => MsSqlSecretRotationOperations.GetGeneratedCredentials(Org, address),
                _ => throw new ProbeFailure("unexpected-sql-profile")
            };
            var sql = await Execute(request, $"infisical.get.v2.secret.rotations.{dialect}.credentials.by.rotationId.generated.credentials",
                new(Org, Project, Id, "environment=dev&secretPath=%2F"), $"/api/v2/secret-rotations/{dialect}-credentials/{Id}/generated-credentials",
                $$$"""{"type":"{{{dialect}}}-credentials","rotationId":"{{{Id}}}","activeIndex":0,"generatedCredentials":[{"username":"synthetic-user","password":"synthetic-password"}]}""");
            var credential = sql.Value.Items.Single();
            Check(credential.Username.Use(static s => s.SequenceEqual("synthetic-user")), "public-sql-username");
            Owned(sql.Value, credential.Password, "synthetic-password");
            Disposed(credential.Username);
        }
    }

    private static async Task<SecretOutcome<T>> Execute<T>(ManagementRequest<T> request, string operation, ManagementTarget approved,
        string path, string json, DispatchEvidence? evidence = null) where T : notnull
    {
        using (request)
        using (var wire = new OfflineResponse(evidence.HasValue ? HttpMethod.Post : HttpMethod.Get, path, json))
        using (var transport = new ManagementTransport(new Uri("https://management.test"),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) }))
        {
            var client = new ManagementClient(transport);
            var authority = new ManagementAuthority(client.Authority, new FixtureTokens(), Org, approved.ProjectId);
            var receipt = evidence.HasValue ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(operation, approved), receipt);
            Check(wire.Sent && wire.ResponseDisposed, operation + ":dispatch-or-disposal");
            Check(receipt?.Evidence == evidence, operation + ":receipt");
            return result;
        }
    }

    private static void Owned(IDisposable result, SecretMaterial material, string expected)
    {
        using (result) Check(material.Use(expected, static (chars, text) => chars.SequenceEqual(text)), "public-owned-value");
        Disposed(material);
    }

    private static void Disposed(SecretMaterial material)
    {
        try { material.Use(static _ => { }); }
        catch (ObjectDisposedException) { return; }
        throw new ProbeFailure("public-owner-not-disposed");
    }

    private static void Check(bool ok, string label)
    {
        if (!ok) throw new ProbeFailure(label);
    }

    private sealed class FixtureTokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("synthetic-admin"))));
    }

    private sealed class OfflineResponse(HttpMethod method, string path, string json) : HttpMessageHandler
    {
        internal bool Sent { get; private set; }
        internal bool ResponseDisposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(!Sent && request.Method == method && request.RequestUri?.AbsoluteUri == "https://management.test" + path &&
                request.Headers.Authorization?.Scheme == "Bearer", "public-outgoing-request");
            Sent = true;
            return Task.FromResult<HttpResponseMessage>(new TrackedResponse(() => ResponseDisposed = true)
            { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class TrackedResponse(Action disposed) : HttpResponseMessage(HttpStatusCode.OK)
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) disposed();
        }
    }
}
