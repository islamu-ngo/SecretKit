using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicProfileWireTests
{
    private static async Task<JsonElement> CreateAsync(InfisicalDynamicProfile profile)
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        var target = client.Definition("profile-fields");
        var result = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)), null,
            new(target, InfisicalDynamicOperation.CreateDefinition));
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
        return wire.Inputs(target.Name).Clone();
    }

    private static async Task CheckFieldsAsync(JsonElement input, params (string Field, string Expected)[] fields)
    {
        foreach (var (field, expected) in fields)
            await Assert.That(input.GetProperty(field).GetString()).IsEqualTo(expected);
    }

    private static async Task RejectAsync(Func<IDisposable> construct)
    {
        await Assert.That(() =>
        {
            using var invalid = construct();
        }).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("azure")]
    [Arguments("cassandra")]
    [Arguments("clickhouse")]
    [Arguments("redis")]
    [Arguments("ase")]
    [Arguments("hana")]
    [Arguments("vertica")]
    [Arguments("sql")]
    public async Task DatabaseProfilesKeepConnectionAndLifecycleFieldsDistinct(string provider)
    {
        using var profile = Database(provider, 65535);
        var inputs = await CreateAsync(profile);
        await CheckFieldsAsync(inputs, ("host", "database.test"), ("username", "owner"),
            ("creationStatement", "create\n"), ("revocationStatement", "revoke\n"));
        await Assert.That(inputs.GetProperty("port").GetInt32()).IsEqualTo(65535);
        if (provider is "azure" or "clickhouse" or "ase" or "vertica" or "sql")
            await CheckFieldsAsync(inputs, ("database", "application"));
        if (provider is not ("ase" or "vertica"))
            await CheckFieldsAsync(inputs, ("renewStatement", "renew\n"));
        if (provider == "azure")
            await CheckFieldsAsync(inputs, ("masterDatabase", "control"), ("masterCreationStatement", "master\n"));
        if (provider == "cassandra")
            await CheckFieldsAsync(inputs, ("localDataCenter", "east"), ("keyspace", "records"));

        await RejectAsync(() => Database(provider, 0));
        await RejectAsync(() => Database(provider, 65536));
    }

    private static InfisicalDynamicProfile Database(string provider, int port)
    {
        string password = DynamicWireFixture.Material();
        return provider switch
        {
            "azure" => new NativeAzureSqlDefinitionProfile("database.test", port, username: "owner", password,
                database: "application", creation: "create\n", masterCreation: "master\n", revocation: "revoke\n",
                masterDatabase: "control", renewal: "renew\n"),
            "cassandra" => new NativeCassandraDefinitionProfile("database.test", port, username: "owner", password,
                localDataCenter: "east", creation: "create\n", revocation: "revoke\n", keyspace: "records", renewal: "renew\n"),
            "clickhouse" => new NativeClickhouseDefinitionProfile("database.test", port, username: "owner", password,
                database: "application", creation: "create\n", revocation: "revoke\n", renewal: "renew\n"),
            "redis" => new NativeRedisDefinitionProfile("database.test", port, username: "owner", creation: "create\n",
                revocation: "revoke\n", renewal: "renew\n"),
            "ase" => new NativeSapAseDefinitionProfile("database.test", port, username: "owner", password,
                database: "application", creation: "create\n", revocation: "revoke\n"),
            "hana" => new NativeSapHanaDefinitionProfile("database.test", port, username: "owner", password,
                creation: "create\n", revocation: "revoke\n", renewal: "renew\n"),
            "vertica" => new NativeVerticaDefinitionProfile("database.test", port, username: "owner", password,
                database: "application", creation: "create\n", revocation: "revoke\n"),
            "sql" => new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "database.test", port, username: "owner",
                password, database: "application", creationStatement: "create\n",
                revocationStatement: "revoke\n", renewalStatement: "renew\n"),
            _ => throw new ArgumentOutOfRangeException(nameof(provider))
        };
    }

    [Test]
    [Arguments("mongo")]
    [Arguments("milvus")]
    [Arguments("rabbit")]
    [Arguments("elastic-key")]
    [Arguments("elastic-user")]
    public async Task ServiceProfilesKeepPortsAndCredentialSelectorsDistinct(string provider)
    {
        using var profile = Service(provider, 1);
        var inputs = await CreateAsync(profile);
        await CheckFieldsAsync(inputs, ("host", "service.test"));
        await Assert.That(inputs.GetProperty("port").GetInt32()).IsEqualTo(1);
        if (provider == "elastic-key") await CheckFieldsAsync(inputs.GetProperty("auth"), ("apiKeyId", "key-id"));
        else if (provider == "elastic-user") await CheckFieldsAsync(inputs.GetProperty("auth"), ("username", "owner"));
        else await CheckFieldsAsync(inputs, ("username", "owner"));
        if (provider is "mongo" or "milvus") await CheckFieldsAsync(inputs, ("database", "application"));
        if (provider == "rabbit")
        {
            var vhost = inputs.GetProperty("virtualHost");
            await CheckFieldsAsync(vhost, ("name", "tenant"));
            await CheckFieldsAsync(vhost.GetProperty("permissions"), ("configure", "^cfg"), ("write", "^pub"), ("read", "^sub"));
        }

        await RejectAsync(() => Service(provider, 0));
        await RejectAsync(() => Service(provider, 65536));
    }

    private static InfisicalDynamicProfile Service(string provider, int port)
    {
        string material = DynamicWireFixture.Material();
        return provider switch
        {
            "mongo" => new NativeMongoDefinitionProfile(host: "service.test", username: "owner", password: material,
                database: "application", ["reader"], port),
            "milvus" => new NativeMilvusDefinitionProfile("service.test", port, username: "owner", password: material, database: "application"),
            "rabbit" => new NativeRabbitDefinitionProfile("service.test", port, username: "owner", password: material,
                virtualHost: "tenant", configurePermission: "^cfg", writePermission: "^pub", readPermission: "^sub"),
            "elastic-key" => NativeElasticsearchDefinitionProfile.ForApiKey("service.test", port, apiKeyId: "key-id", apiKey: material, ["reader"]),
            "elastic-user" => new NativeElasticsearchDefinitionProfile("service.test", port, username: "owner", password: material, ["reader"]),
            _ => throw new ArgumentOutOfRangeException(nameof(provider))
        };
    }

    [Test]
    public async Task SnowflakeKeepsAccountAndStatementsDistinct()
    {
        using var profile = new NativeSnowflakeDefinitionProfile(accountId: "account", organizationId: "organization",
            username: "owner", password: DynamicWireFixture.Material(), creation: "create", revocation: "revoke", renewal: "renew");
        await CheckFieldsAsync(await CreateAsync(profile), ("accountId", "account"), ("orgId", "organization"),
            ("username", "owner"), ("creationStatement", "create"), ("revocationStatement", "revoke"), ("renewStatement", "renew"));
    }

    [Test]
    public async Task AtlasKeepsGroupRolesAndScopesDistinct()
    {
        using var profile = new NativeAtlasDefinitionProfile(adminPublicKey: DynamicWireFixture.Material(),
            adminPrivateKey: DynamicWireFixture.Material(), groupId: "team",
            [new(databaseName: "database", roleName: "reader", collectionName: "reports")], [new(name: "east", type: "cluster")]);
        var inputs = await CreateAsync(profile);
        await CheckFieldsAsync(inputs, ("groupId", "team"));
        await CheckFieldsAsync(inputs.GetProperty("roles")[0], ("databaseName", "database"), ("roleName", "reader"), ("collectionName", "reports"));
        await CheckFieldsAsync(inputs.GetProperty("scopes")[0], ("name", "east"), ("type", "cluster"));
    }

    [Test]
    [Arguments("assume-role")]
    [Arguments("irsa")]
    [Arguments("access-key")]
    public async Task IamKeepsRoleArnExclusiveToAssumedRole(string method)
    {
        using NativeAwsIamDefinitionProfile profile = method switch
        {
            "assume-role" => NativeAwsIamDefinitionProfile.ForAssumeRole(roleArn: "role", region: "east"),
            "irsa" => NativeAwsIamDefinitionProfile.ForIrsa("east"),
            _ => new(accessKey: DynamicWireFixture.Material(), secretAccessKey: DynamicWireFixture.Material(), region: "east")
        };
        var inputs = await CreateAsync(profile);
        await CheckFieldsAsync(inputs, ("region", "east"), ("method", method));
        if (method == "assume-role") await CheckFieldsAsync(inputs, ("roleArn", "role"));
        else await Assert.That(inputs.TryGetProperty("roleArn", out _)).IsFalse();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task CacheProfilesPlaceIamCredentialsAtTheirNativeDepth(bool memoryDb)
    {
        string key = DynamicWireFixture.Material();
        using InfisicalDynamicProfile profile = memoryDb
            ? new NativeAwsMemorydbDefinitionProfile(accessKeyId: "key-id", secretAccessKey: key, region: "east",
                clusterName: "cache", creation: "create", revocation: "revoke")
            : new NativeAwsElasticacheDefinitionProfile(accessKeyId: "key-id", secretAccessKey: key, region: "east",
                clusterName: "cache", creation: "create", revocation: "revoke");
        var inputs = await CreateAsync(profile);
        await CheckFieldsAsync(inputs, ("region", "east"), ("clusterName", "cache"),
            ("creationStatement", "create"), ("revocationStatement", "revoke"));
        var credentials = memoryDb ? inputs.GetProperty("auth") : inputs;
        await CheckFieldsAsync(credentials, ("accessKeyId", "key-id"));
        await Assert.That(credentials.GetProperty("secretAccessKey").GetString() == key).IsTrue();
    }

    [Test]
    public async Task CloudProfilesKeepPrincipalAndOrganizationSelectorsDistinct()
    {
        string material = DynamicWireFixture.Material();
        using var entra = new NativeAzureEntraDefinitionProfile(tenantId: "tenant", applicationId: "application",
            clientSecret: material, userId: "subject", email: "owner@example.test");
        await CheckFieldsAsync(await CreateAsync(entra), ("tenantId", "tenant"), ("applicationId", "application"),
            ("userId", "subject"), ("email", "owner@example.test"));
        using var gcp = new NativeGcpIamDefinitionProfile("service@example.test");
        await CheckFieldsAsync(await CreateAsync(gcp), ("serviceAccountEmail", "service@example.test"));
        using var couch = new NativeCouchbaseDefinitionProfile(url: "https://couch.test", apiKey: material,
            organizationId: "organization", projectId: "project", clusterId: "cluster", ["reader"]);
        await CheckFieldsAsync(await CreateAsync(couch), ("orgId", "organization"), ("projectId", "project"), ("clusterId", "cluster"));
        using var ibm = new NativeIbmApiDefinitionProfile(apiKey: material, applicationId: "application", clientId: "client",
            clientSecret: material, organizationId: "organization", catalogId: "catalog", consumerOrganizationId: "consumer",
            instanceUrl: "https://ibm.test");
        await CheckFieldsAsync(await CreateAsync(ibm), ("appId", "application"), ("clientId", "client"),
            ("orgId", "organization"), ("catalogId", "catalog"), ("consumerOrgId", "consumer"));
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task DirectoryProfilesKeepRotationAndAccountLifecycleSeparate(bool staticAccount)
    {
        string material = DynamicWireFixture.Material();
        using var ldap = staticAccount
            ? NativeLdapDefinitionProfile.ForStaticAccount(url: "ldaps://directory.test", bindDn: "cn=owner",
                bindPassword: material, rotationLdif: "rotate\n")
            : new NativeLdapDefinitionProfile(url: "ldaps://directory.test", bindDn: "cn=owner", bindPassword: material,
                creationLdif: "create\n", revocationLdif: "revoke\n", rollbackLdif: "rollback\n");
        var inputs = await CreateAsync(ldap);
        await CheckFieldsAsync(inputs, ("url", "ldaps://directory.test"), ("binddn", "cn=owner"));
        if (staticAccount) await CheckFieldsAsync(inputs, ("rotationLdif", "rotate\n"));
        else await CheckFieldsAsync(inputs, ("creationLdif", "create\n"), ("revocationLdif", "revoke\n"), ("rollbackLdif", "rollback\n"));
        await Assert.That(inputs.TryGetProperty("rotationLdif", out _)).IsEqualTo(staticAccount);
        await Assert.That(inputs.TryGetProperty("creationLdif", out _)).IsEqualTo(!staticAccount);

        using var kube = staticAccount
            ? NativeKubernetesDefinitionProfile.ForStaticAccount(nameSpace: "workloads", serviceAccountName: "service", [])
            : new NativeKubernetesDefinitionProfile(nameSpace: "workloads", role: "reader", NativeKubernetesRoleScope.Namespace, []);
        var cluster = await CreateAsync(kube);
        await CheckFieldsAsync(cluster, ("namespace", "workloads"));
        if (staticAccount) await CheckFieldsAsync(cluster, ("serviceAccountName", "service"));
        else await CheckFieldsAsync(cluster, ("role", "reader"));
        await Assert.That(cluster.TryGetProperty("serviceAccountName", out _)).IsEqualTo(staticAccount);
        await Assert.That(cluster.TryGetProperty("role", out _)).IsEqualTo(!staticAccount);
    }

    [Test]
    [Arguments("auth")]
    [Arguments("federated-api")]
    [Arguments("federated-oauth")]
    [Arguments("oauth")]
    [Arguments("tailnet")]
    public async Task TailscaleKeepsClientAndFederationSelectorsOnTheirOwnBranches(string branch)
    {
        string material = DynamicWireFixture.Material();
        using NativeTailscaleDefinitionProfile profile = branch switch
        {
            "auth" => NativeTailscaleDefinitionProfile.ForOAuthAuthority(clientId: "client", clientSecret: material),
            "federated-api" => NativeTailscaleDefinitionProfile.ForFederatedApiKey(apiKey: material, issuer: "issuer", subject: "subject", ["read"]),
            "federated-oauth" => NativeTailscaleDefinitionProfile.ForFederatedOAuth(clientId: "client", clientSecret: material,
                issuer: "issuer", subject: "subject", ["read"]),
            "oauth" => NativeTailscaleDefinitionProfile.ForOAuthKeyOAuth(clientId: "client", clientSecret: material, ["read"]),
            _ => new(apiKey: material, tailnet: "team")
        };
        var inputs = await CreateAsync(profile);
        if (branch == "tailnet") await CheckFieldsAsync(inputs, ("tailnet", "team"));
        if (branch is "federated-api" or "federated-oauth") await CheckFieldsAsync(inputs, ("issuer", "issuer"), ("subject", "subject"));
        else await Assert.That(inputs.TryGetProperty("issuer", out _)).IsFalse();
        var auth = inputs.GetProperty("auth");
        if (branch is "auth" or "oauth" or "federated-oauth") await CheckFieldsAsync(auth, ("clientId", "client"));
        else await Assert.That(auth.TryGetProperty("clientId", out _)).IsFalse();
    }

    [Test]
    public async Task ManualTotpKeepsDigitCountAndPeriodDistinct()
    {
        string material = DynamicWireFixture.Material();
        using var profile = NativeTotpDefinitionProfile.ForManualSecret(material, digits: 8, period: 45);
        var inputs = await CreateAsync(profile);
        await Assert.That(inputs.GetProperty("digits").GetInt32()).IsEqualTo(8);
        await Assert.That(inputs.GetProperty("period").GetInt32()).IsEqualTo(45);
        await RejectAsync(() => NativeTotpDefinitionProfile.ForManualSecret(material, digits: 0));
        await RejectAsync(() => NativeTotpDefinitionProfile.ForManualSecret(material, period: -1));
    }

    [Test]
    public async Task OAuthClientAndScopePreserveProviderTextWithinBounds()
    {
        string material = DynamicWireFixture.Material();
        using var profile = OAuth(clientId: "client", scope: "read  write");
        await CheckFieldsAsync(await CreateAsync(profile), ("clientId", "client"), ("scope", "read  write"));
        await RejectAsync(() => OAuth(clientId: new string('x', 1025), scope: "read"));
        await RejectAsync(() => OAuth(clientId: "client", scope: new string('x', 2049)));

        NativeOauthDefinitionProfile OAuth(string clientId, string scope) =>
            new(clientId, clientSecret: material, NativeOauthClientAuthentication.Basic,
                tokenUrl: "https://oauth.test/token", revocationUrl: "https://oauth.test/revoke", scope);
    }

    [Test]
    public async Task DefinitionOptionsAndExactScopeAreWrittenOutsideProviderInputs()
    {
        using var wire = new DynamicWireFixture();
        using var capture = new CaptureDefinition(wire);
        using var material = SecretMaterial.FromText(DynamicWireFixture.Material());
        using var tokens = new InfisicalSuppliedTokenSource(material);
        await using var connection = new InfisicalConnection(new Uri("https://dynamic.test"), tokens,
            new() { Transport = InfisicalTransportOptions.HostControlled(capture) }, wire.Time);
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        using var profile = new NativeGcpIamDefinitionProfile("service@example.test");
        var target = client.Definition("options");
        var options = new NativeDynamicDefinitionOptions(usernameTemplate: "{{name}}-{{random}}",
            metadata: [new(key: "team", value: "finance"), new("unset")]);
        var result = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)), null,
            new(target, InfisicalDynamicOperation.CreateDefinition), options);
        await Assert.That(result.IsSuccess).IsTrue();
        await CheckFieldsAsync(capture.Body, ("projectSlug", wire.Project), ("environmentSlug", wire.Environment),
            ("path", wire.FolderPath), ("usernameTemplate", "{{name}}-{{random}}"));
        var metadata = capture.Body.GetProperty("metadata");
        await CheckFieldsAsync(metadata[0], ("key", "team"), ("value", "finance"));
        await CheckFieldsAsync(metadata[1], ("key", "unset"));
        await Assert.That(metadata[1].TryGetProperty("value", out _)).IsFalse();
        await Assert.That(wire.Inputs(target.Name).TryGetProperty("metadata", out _)).IsFalse();
    }

    private sealed class CaptureDefinition(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal JsonElement Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var document = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
            Body = document.RootElement.Clone();
            return await base.SendAsync(request, cancellationToken);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task DefinitionStatusPreservesProviderTextButRejectsNonTextEvidence(bool malformed)
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        var definition = await wire.CreateDatabaseAsync(client);
        var response = JsonNode.Parse(wire.DefinitionResponse(definition.Target.Name))!;
        const string status = "future-provider-state";
        response["dynamicSecret"]!["status"] = malformed ? JsonValue.Create(42) : JsonValue.Create(status);
        wire.RawNextResponse = response.ToJsonString();
        var read = await client.InspectDefinitionAsync(definition.Target);
        wire.RawNextResponse = response.ToJsonString();
        var receipt = new InfisicalDynamicMutationReceipt(definition.Target, InfisicalDynamicOperation.DeleteDefinition);
        var deleted = await client.DeleteDefinitionAsync(definition, receipt);
        if (malformed)
        {
            await Assert.That(read.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            await Assert.That(deleted.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
            return;
        }
        await Assert.That(read.Value.Status).IsEqualTo(status);
        await Assert.That(deleted.Value.NativeStatus).IsEqualTo(status);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(JsonSerializer.Serialize(read.Value).Contains(status, StringComparison.Ordinal)).IsFalse();
        await Assert.That(JsonSerializer.Serialize(deleted.Value).Contains(status, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task UnrecognizedLeaseStatusSurvivesInspectionAndBlocksCredentialCopies()
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        var definition = await wire.CreateDatabaseAsync(client);
        using var lease = (await client.AcquireDatabaseAsync(definition,
            new(definition.Target, InfisicalDynamicOperation.Acquire))).Value;
        const string status = "future-provider-state";
        wire.ObserveLease(lease.Reference.Id, lease.Observation.ExpiresAt, status);
        var observed = (await client.InspectLeaseAsync(lease.Reference)).Value;
        await Assert.That(observed.NativeStatus).IsEqualTo(status);
        await Assert.That(JsonSerializer.Serialize(observed).Contains(status, StringComparison.Ordinal)).IsFalse();
        await Assert.That(lease.State).IsEqualTo(InfisicalLeaseLocalState.EffectUnknown);
        var copy = lease.CopyCredentials();
        using var unexpected = copy.IsSuccess ? copy.Value : null;
        await Assert.That(copy.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    public async Task MalformedScopeAndDefinitionOptionsRejectAtConstruction()
    {
        var folder = Guid.NewGuid();
        await Assert.That(() => new InfisicalDynamicScope(projectSlug: " ", environmentSlug: "env", path: "/", folder)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalDynamicScope(projectSlug: "project", environmentSlug: ".", path: "/", folder)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalDynamicScope(projectSlug: "project", environmentSlug: "env", path: "/../", folder)).Throws<ArgumentException>();
        await Assert.That(() => new NativeDynamicMetadata("")).Throws<ArgumentException>();
        await Assert.That(() => new NativeDynamicMetadata(new string('x', 256))).Throws<ArgumentException>();
        await Assert.That(() => new NativeDynamicDefinitionOptions(new string('x', 256))).Throws<ArgumentException>();
        await Assert.That(() => new NativeDynamicDefinitionPatch(options: new(usernameTemplate: "selected"),
            clear: new() { UsernameTemplate = true })).Throws<ArgumentException>();
    }
}
