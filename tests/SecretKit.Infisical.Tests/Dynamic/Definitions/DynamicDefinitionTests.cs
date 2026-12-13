using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Transport;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicDefinitionTests
{
    [Test]
    public async Task SharedConnectionAndEqualNamesDoNotAuthorizeAnotherFacadeOrTarget()
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        var scope = wire.Scope;
        await using var owner = new InfisicalDynamicClient(connection, scope);
        await using var sibling = new InfisicalDynamicClient(connection, scope);
        var target = owner.Definition("selected");
        var sameName = owner.Definition(target.Name);
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: DynamicWireFixture.Material(), password: DynamicWireFixture.Material(), database: "db", creationStatement: "create", revocationStatement: "revoke");
        var ttl = new InfisicalLeaseDuration(TimeSpan.FromMinutes(1));

        var foreign = await sibling.CreateDefinitionAsync(target, profile, defaultTtl: ttl, null, receipt);
        var differentTarget = await owner.CreateDefinitionAsync(sameName, profile, defaultTtl: ttl, null, receipt);

        await Assert.That(foreign.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(foreign.Error?.Code).IsEqualTo(SecretErrorCode.AuthorityMismatch);
        await Assert.That(differentTarget.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(differentTarget.Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.TokenCalls).IsEqualTo(0);
        await Assert.That(wire.SendCount).IsEqualTo(0);

        var accepted = await owner.CreateDefinitionAsync(target, profile, defaultTtl: ttl, null, receipt);
        await Assert.That(accepted.Value.Target).IsSameReferenceAs(target);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task SingleItemBudgetAdmitsNestedDefinitionThroughReadMutationAndAcquisition()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope, maximumItems: 1);
        using var requirements = new NativePasswordRequirements(length: 24, lowercase: 4, uppercase: 4, digits: 4, symbols: 4, "!?");
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: DynamicWireFixture.Material(), password: DynamicWireFixture.Material(), database: "db", creationStatement: "create", revocationStatement: "revoke",
            passwordRequirements: requirements);
        InfisicalDynamicTarget target = client.Definition("single");
        var create = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var created = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)), null, create);
        await Assert.That(created.IsSuccess).IsTrue();
        await Assert.That(create.Evidence).IsEqualTo(DispatchEvidence.Applied);
        InfisicalDynamicDefinition definition = created.Value;
        await Assert.That((await client.InspectDefinitionAsync(target)).Value.Id).IsEqualTo(definition.Id);
        await Assert.That((await client.ListDefinitionsAsync()).Value.Items.Count).IsEqualTo(1);
        var update = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.UpdateDefinition);
        var updated = await client.UpdateDefinitionAsync(definition, new(inputs: profile), update);
        await Assert.That(updated.IsSuccess).IsTrue();
        await Assert.That(update.Evidence).IsEqualTo(DispatchEvidence.Applied);
        var acquire = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.Acquire);
        using InfisicalDatabaseLease first = (await client.AcquireDatabaseAsync(updated.Value, acquire)).Value;
        await Assert.That(acquire.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That((await client.InspectLeaseAsync(first.Reference)).IsSuccess).IsTrue();
        await Assert.That((await client.ListLeasesAsync(definition)).Value.Items.Count).IsEqualTo(1);
        using InfisicalDatabaseLease second = (await client.AcquireDatabaseAsync(updated.Value,
            new(target, InfisicalDynamicOperation.Acquire))).Value;
        await Assert.That((await client.ListLeasesAsync(definition)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task SingleItemBudgetRejectsTwoOtherwiseValidDefinitions()
    {
        using var wire = new DynamicWireFixture();
        await using var seedConnection = wire.Connection();
        await using InfisicalDynamicClient seed = new InfisicalDynamicClient(seedConnection, wire.Scope);
        await wire.CreateDatabaseAsync(seed);
        using var profile = new NativeSshDefinitionProfile(["first", "second"]);
        InfisicalDynamicTarget target = seed.Definition("second");
        await Assert.That((await seed.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)), null,
            new(target, InfisicalDynamicOperation.CreateDefinition))).IsSuccess).IsTrue();
        await Assert.That((await seed.ListDefinitionsAsync()).Value.Items.Count).IsEqualTo(2);
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope, maximumItems: 1);
        await Assert.That((await client.InspectDefinitionAsync(client.Definition("second"))).IsSuccess).IsTrue();
        await Assert.That((await client.ListDefinitionsAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments("depth")]
    [Arguments("properties")]
    [Arguments("array")]
    [Arguments("string")]
    [Arguments("duplicate")]
    [Arguments("bytes")]
    [Arguments("valid")]
    public async Task IndependentSchemaBudgetsValidateReadsAndMutationResponses(string limit)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope, maximumItems: 1024);
        InfisicalDynamicDefinition definition = await wire.CreateDatabaseAsync(client);
        string schema = limit switch
        {
            "depth" => new string('[', 33) + "0" + new string(']', 33),
            "properties" => "{" + string.Join(',', Enumerable.Range(start: 0, count: 1025).Select(i => $"\"p{i}\":0")) + "}",
            "array" => "[" + string.Join(',', Enumerable.Repeat("0", 1025)) + "]",
            "string" => JsonSerializer.Serialize(new string('x', 65537)),
            "duplicate" => "{\"value\":0,\"value\":1}",
            "valid" => "{\"nested\":[{\"first\":1,\"second\":2}]}",
            _ => JsonSerializer.Serialize(new string('x', 1024 * 1024))
        };
        wire.RawNextResponse = "{\"dynamicSecrets\":[],\"schema\":" + schema + "}";
        var read = await client.ListDefinitionsAsync();
        await Assert.That(read.IsSuccess).IsEqualTo(limit == "valid");
        if (limit != "valid")
            await Assert.That(read.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        string returned = JsonSerializer.Serialize(new
        {
            id = definition.Id,
            name = definition.Target.Name,
            folderId = wire.FolderId,
            type = "sql-database",
            defaultTTL = "60s",
            maxTTL = "120s",
            version = 1,
            createdAt = wire.Time.GetUtcNow(),
            updatedAt = wire.Time.GetUtcNow()
        });
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: DynamicWireFixture.Material(), password: DynamicWireFixture.Material(), database: "db", creationStatement: "create", revocationStatement: "revoke");
        foreach (InfisicalDynamicOperation operation in new[]
            { InfisicalDynamicOperation.CreateDefinition, InfisicalDynamicOperation.UpdateDefinition })
        {
            wire.RawNextResponse = "{\"dynamicSecret\":" + returned + ",\"schema\":" + schema + "}";
            var receipt = new InfisicalDynamicMutationReceipt(definition.Target, operation);
            var result = operation == InfisicalDynamicOperation.CreateDefinition
                ? await client.CreateDefinitionAsync(definition.Target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)),
                    maximumTtl: new(TimeSpan.FromMinutes(2)), receipt)
                : await client.UpdateDefinitionAsync(definition, new(inputs: profile), receipt);
            await Assert.That(result.IsSuccess).IsEqualTo(limit == "valid");
            if (limit != "valid")
                await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(receipt.Evidence).IsEqualTo(limit == "valid"
                ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        }
    }

    [Test]
    public async Task ExplicitHostControlledTransportAdmitsFixedHttpOriginWithoutCredentials()
    {
        using var wire = new DynamicWireFixture();
        await using var selectedConnection = wire.Connection();
        await using var selected = new InfisicalDynamicClient(selectedConnection, wire.Scope);
        await using var dynamicConnection = new InfisicalConnection(new Uri("http://dynamic.test"), new FailingSource(), new() { Transport = InfisicalTransportOptions.HostControlled(wire) });
        await using var client = new InfisicalDynamicClient(dynamicConnection, selected.Scope);
        await Assert.That(ReferenceEquals(client.Scope, selected.Scope)).IsTrue();
    }

    [Test]
    [Arguments("omitted")]
    [Arguments("selected")]
    [Arguments("cleared")]
    public async Task SqlOptionalAuthorityTlsAndPasswordFieldsRetainNativeInputSemantics(string mode)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        string material = DynamicWireFixture.Material();
        using var requirements = mode == "selected" ? new NativePasswordRequirements(length: 24, lowercase: 4, uppercase: 4, digits: 4, symbols: 4, material) : null;
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: material, password: material, database: "db", creationStatement: "create", revocationStatement: "revoke",
            ca: mode == "selected" ? material : null,
            sslEnabled: mode == "selected" ? false : null,
            gatewayId: mode == "selected" ? "gateway" : null,
            gatewayPoolId: mode == "selected" ? "pool" : null,
            passwordRequirements: requirements,
            clear: new() { GatewayId = mode == "cleared", GatewayPoolId = mode == "cleared" });
        InfisicalDynamicTarget target = client.Definition("sql-options");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var result = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)), null, receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        JsonElement inputs = wire.Inputs(target.Name);
        if (mode == "selected")
        {
            await Assert.That(inputs.GetProperty("ca").GetString()).IsEqualTo(material);
            await Assert.That(inputs.GetProperty("sslEnabled").GetBoolean()).IsFalse();
            await Assert.That(inputs.GetProperty("gatewayId").GetString()).IsEqualTo("gateway");
            await Assert.That(inputs.GetProperty("gatewayPoolId").GetString()).IsEqualTo("pool");
            JsonElement policy = inputs.GetProperty("passwordRequirements");
            await Assert.That(policy.GetProperty("length").GetInt32()).IsEqualTo(24);
            foreach (string kind in new[] { "lowercase", "uppercase", "digits", "symbols" })
                await Assert.That(policy.GetProperty("required").GetProperty(kind).GetInt32()).IsEqualTo(4);
            await Assert.That(policy.GetProperty("allowedSymbols").GetString()).IsEqualTo(material);
            await Assert.That(JsonSerializer.Serialize(requirements)).IsEqualTo("{}");
        }
        else
        {
            await Assert.That(inputs.TryGetProperty("ca", out _)).IsFalse();
            await Assert.That(inputs.TryGetProperty("sslEnabled", out _)).IsFalse();
            await Assert.That(inputs.TryGetProperty("passwordRequirements", out _)).IsFalse();
            if (mode == "cleared")
            {
                await Assert.That(inputs.GetProperty("gatewayId").ValueKind).IsEqualTo(JsonValueKind.Null);
                await Assert.That(inputs.GetProperty("gatewayPoolId").ValueKind).IsEqualTo(JsonValueKind.Null);
            }
            else
            {
                await Assert.That(inputs.TryGetProperty("gatewayId", out _)).IsFalse();
                await Assert.That(inputs.TryGetProperty("gatewayPoolId", out _)).IsFalse();
            }
        }
        await Assert.That(inputs.TryGetProperty("sslRejectUnauthorized", out _)).IsFalse();
        await Assert.That(JsonSerializer.Serialize(profile).Contains(material, StringComparison.Ordinal)).IsFalse();
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }

    [Test]
    public async Task InvalidSqlOptionalPoliciesRejectBeforeConstructingDispatch()
    {
        await Assert.That(() => new NativePasswordRequirements(length: 251, lowercase: 0, uppercase: 0, digits: 0, symbols: 0)).Throws<ArgumentException>();
        await Assert.That(() => new NativePasswordRequirements(length: 10, lowercase: 11, uppercase: 0, digits: 0, symbols: 0)).Throws<ArgumentException>();
        await Assert.That(() => new NativePasswordRequirements(length: 10, lowercase: -1, uppercase: 0, digits: 0, symbols: 0)).Throws<ArgumentException>();
        await Assert.That(() => new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: "user", password: "password", database: "db", creationStatement: "create", revocationStatement: "revoke", gatewayId: "gateway", clear: new() { GatewayId = true }))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task EveryAdmittedProfileCreatesTypedProtectedNativeDefinitionWithoutIssuance()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        string material = DynamicWireFixture.Material();
        InfisicalDynamicProfile[] profiles =
        [
            new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432, username: material, password: material, database: "db", creationStatement: "create\n", revocationStatement: "revoke\n"),
            new NativeClickhouseDefinitionProfile("db.test", 8123, username: material, password: material, database: "db", creation: "create", revocation: "revoke"),
            new NativeCassandraDefinitionProfile("db.test", 9042, username: material, password: material, localDataCenter: "local", creation: "create", revocation: "revoke"),
            new NativeSapAseDefinitionProfile("db.test", 5000, username: material, password: material, database: "db", creation: "create", revocation: "revoke"),
            new NativeAwsIamDefinitionProfile(accessKey: material, secretAccessKey: material, region: "region"),
            new NativeRedisDefinitionProfile("db.test", 6379, username: material, creation: "create", revocation: "revoke", password: material),
            new NativeSapHanaDefinitionProfile("db.test", 30015, username: material, password: material, creation: "create", revocation: "revoke"),
            new NativeAwsElasticacheDefinitionProfile(accessKeyId: material, secretAccessKey: material, region: "region", clusterName: "cluster", creation: "create", revocation: "revoke"),
            new NativeAwsMemorydbDefinitionProfile(accessKeyId: material, secretAccessKey: material, region: "region", clusterName: "cluster", creation: "create", revocation: "revoke"),
            new NativeAtlasDefinitionProfile(adminPublicKey: material, adminPrivateKey: material, groupId: "group", [new(databaseName: "db", roleName: "role")], [new(name: "scope", type: "type")]),
            new NativeElasticsearchDefinitionProfile("db.test", 9200, username: material, password: material, ["role"]),
            new NativeMongoDefinitionProfile(host: "db.test", username: material, password: material, database: "db", ["role"]),
            new NativeRabbitDefinitionProfile("db.test", 5672, username: material, password: material, virtualHost: "vhost", configurePermission: "configure", writePermission: "write", readPermission: "read"),
            new NativeAzureEntraDefinitionProfile(tenantId: "tenant", applicationId: "application", clientSecret: material, userId: "user", email: "email"),
            new NativeAzureSqlDefinitionProfile("db.test", 1433, username: material, password: material, database: "db", creation: "create", masterCreation: "masterCreate", revocation: "revoke"),
            new NativeLdapDefinitionProfile(url: "ldaps://directory.test", bindDn: "bind", bindPassword: material, creationLdif: "create", revocationLdif: "revoke"),
            new NativeSnowflakeDefinitionProfile(accountId: "account", organizationId: "org", username: material, password: material, creation: "create", revocation: "revoke"),
            new NativeTotpDefinitionProfile("otpauth://totp/fixture?secret=" + material),
            new NativeKubernetesDefinitionProfile(nameSpace: "namespace", role: "role", NativeKubernetesRoleScope.Cluster, ["audience"], clusterToken: material, url: "https://cluster.test"),
            new NativeVerticaDefinitionProfile("db.test", 5433, username: material, password: material, database: "db", creation: "create", revocation: "revoke"),
            new NativeGcpIamDefinitionProfile("account@example.test"),
            new NativeGithubDefinitionProfile(applicationId: 1, installationId: 2, material),
            new NativeCouchbaseDefinitionProfile(url: "https://couchbase.test", apiKey: material, organizationId: "org", projectId: "project", clusterId: "cluster", ["role"]),
            new NativeMilvusDefinitionProfile("db.test", 19530, username: material, password: material),
            new NativeSshDefinitionProfile(["principal"]),
            new NativeIbmApiDefinitionProfile(apiKey: material, applicationId: "app", clientId: "client", clientSecret: material, organizationId: "org", catalogId: "catalog", consumerOrganizationId: "consumer", instanceUrl: "https://ibm.test"),
            new NativeTailscaleDefinitionProfile(material),
            new NativeOauthDefinitionProfile(clientId: "client", clientSecret: material, NativeOauthClientAuthentication.Basic, tokenUrl: "https://oauth.test/token", revocationUrl: "https://oauth.test/revoke")
        ];
        try
        {
            var supported = new HashSet<InfisicalDynamicProvider>();
            foreach (InfisicalDynamicProfile profile in profiles)
            {
                InfisicalDynamicTarget target = client.Definition("definition-" + supported.Count);
                var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
                InfisicalDynamicDefinition result = (await client.CreateDefinitionAsync(target, profile,
                    defaultTtl: new(TimeSpan.FromMinutes(1)), maximumTtl: new(TimeSpan.FromMinutes(2)), receipt)).Value;
                await Assert.That(result.Provider).IsEqualTo(profile.Provider);
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
                await Assert.That(supported.Add(result.Provider)).IsTrue();
                await Assert.That((await client.InspectDefinitionAsync(target)).Value.Id).IsEqualTo(result.Id);
                await Assert.That((await client.ListLeasesAsync(result)).Value.Items.Count).IsEqualTo(0);
                await Assert.That(JsonSerializer.Serialize(profile).Contains(material, StringComparison.Ordinal)).IsFalse();
                if (profile.Provider != InfisicalDynamicProvider.SqlDatabase)
                {
                    var acquire = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.Acquire);
                    await Assert.That((await client.AcquireDatabaseAsync(result, acquire)).Error?.Category).IsEqualTo(SecretErrorCategory.ContractNotEstablished);
                    await Assert.That(acquire.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
                }
            }
            await Assert.That(supported.Count).IsEqualTo(28);
            await Assert.That((await client.ListDefinitionsAsync()).Value.Items.Count).IsEqualTo(28);
            await Assert.That(wire.LeaseCount).IsEqualTo(0);
            JsonElement sql = wire.Inputs("definition-0");
            await Assert.That(sql.GetProperty("creationStatement").GetString()).IsEqualTo("create\n");
            await Assert.That(sql.GetProperty("username").GetString()).IsEqualTo(material);
            JsonElement rabbit = wire.Inputs("definition-12");
            await Assert.That(rabbit.GetProperty("virtualHost").GetProperty("permissions").GetProperty("read").GetString()).IsEqualTo("read");
            JsonElement oauth = wire.Inputs("definition-27");
            await Assert.That(oauth.GetProperty("clientAuth").GetProperty("clientSecret").GetString()).IsEqualTo(material);
        }
        finally
        {
            foreach (InfisicalDynamicProfile profile in profiles) { profile.Dispose(); }
        }
    }

    [Test]
    public async Task PolicyUpdateAndDefinitionDeletionAreDistinctScopedMutations()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        InfisicalDynamicDefinition definition = await wire.CreateDatabaseAsync(client);
        var update = new InfisicalDynamicMutationReceipt(definition.Target, InfisicalDynamicOperation.UpdateDefinition);
        InfisicalDynamicDefinition updated = (await client.UpdateDefinitionPolicyAsync(definition,
            defaultTtl: new(TimeSpan.FromSeconds(30)), maximumTtl: new(TimeSpan.FromSeconds(90)), update)).Value;
        await Assert.That(updated.DefaultTtl.Duration).IsEqualTo(TimeSpan.FromSeconds(30));
        await Assert.That(updated.MaximumTtl!.Duration).IsEqualTo(TimeSpan.FromSeconds(90));
        await Assert.That(updated.Version).IsEqualTo(2);
        using InfisicalDatabaseLease lease = (await client.AcquireDatabaseAsync(updated,
            new(updated.Target, InfisicalDynamicOperation.Acquire))).Value;
        var delete = new InfisicalDynamicMutationReceipt(updated.Target, InfisicalDynamicOperation.DeleteDefinition);
        InfisicalDynamicDeletion result = (await client.DeleteDefinitionAsync(updated, delete)).Value;
        await Assert.That(result.ForcedRecordRemoval).IsFalse();
        await Assert.That((await client.InspectDefinitionAsync(updated.Target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
        await Assert.That(wire.DefinitionCount).IsEqualTo(0);
        await Assert.That(delete.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task NativeProfileAuthenticationAlternativesPreserveDeclaredDiscriminators()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        string material = DynamicWireFixture.Material();
        (InfisicalDynamicProfile Profile, string Field, string Expected)[] alternatives =
        [
            (NativeAwsIamDefinitionProfile.ForAssumeRole(roleArn: "role", region: "region"), "method", "assume-role"),
            (NativeAwsIamDefinitionProfile.ForIrsa("region"), "method", "irsa"),
            (NativeElasticsearchDefinitionProfile.ForApiKey("db.test", 9200, apiKeyId: material, apiKey: material, ["role"]), "auth.type", "api-key"),
            (NativeKubernetesDefinitionProfile.ForStaticAccount(nameSpace: "ns", serviceAccountName: "account", ["audience"], clusterToken: material, url: "https://cluster.test"), "credentialType", "static"),
            (NativeLdapDefinitionProfile.ForStaticAccount(url: "ldaps://directory.test", bindDn: "bind", bindPassword: material, rotationLdif: "rotate"), "credentialType", "static"),
            (NativeTotpDefinitionProfile.ForManualSecret(material, NativeTotpAlgorithm.Sha512, digits: 6, period: 30), "algorithm", "sha512"),
            (NativeTailscaleDefinitionProfile.ForOAuthAuthority(clientId: "client", clientSecret: material), "auth.method", "oauth"),
            (NativeTailscaleDefinitionProfile.ForFederatedApiKey(apiKey: material, issuer: "issuer", subject: "subject", ["scope"]), "authType", "federated_keys"),
            (NativeTailscaleDefinitionProfile.ForFederatedOAuth(clientId: "client", clientSecret: material, issuer: "issuer", subject: "subject", ["scope"]), "auth.method", "oauth"),
            (NativeTailscaleDefinitionProfile.ForOAuthKeyApiKey(material, ["scope"]), "authType", "oauth_keys"),
            (NativeTailscaleDefinitionProfile.ForOAuthKeyOAuth(clientId: "client", clientSecret: material, ["scope"]), "auth.method", "oauth"),
            (new NativeOauthDefinitionProfile(clientId: "client", clientSecret: material, NativeOauthClientAuthentication.Post, tokenUrl: "https://oauth.test/token", revocationUrl: "https://oauth.test/revoke"), "clientAuth.method", "client_secret_post")
        ];
        try
        {
            for (int index = 0; index < alternatives.Length; index++)
            {
                (InfisicalDynamicProfile profile, string field, string expected) = alternatives[index];
                InfisicalDynamicTarget target = client.Definition("alternative-" + index);
                await Assert.That((await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromMinutes(1)),
                    null, new(target, InfisicalDynamicOperation.CreateDefinition))).IsSuccess).IsTrue();
                JsonElement input = wire.Inputs(target.Name);
                foreach (string part in field.Split('.')) { input = input.GetProperty(part); }
                await Assert.That(input.GetString()).IsEqualTo(expected);
                await Assert.That(JsonSerializer.Serialize(profile).Contains(material, StringComparison.Ordinal)).IsFalse();
            }
            await Assert.That(wire.LeaseCount).IsEqualTo(0);
        }
        finally
        {
            foreach ((InfisicalDynamicProfile profile, _, _) in alternatives) { profile.Dispose(); }
        }
    }

    [Test]
    public async Task TypedInputPatchRenameAndExplicitPolicyClearingRetainExactDefinitionIdentity()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        InfisicalDynamicDefinition original = await wire.CreateDatabaseAsync(client);
        string material = DynamicWireFixture.Material();
        using var replacement = new NativeSqlDefinitionProfile(NativeSqlEngine.Mysql, "changed.test", 3306,
            username: material, password: material, database: "changed", creationStatement: "create", revocationStatement: "revoke");
        var patch = new NativeDynamicDefinitionPatch(inputs: replacement, newName: "renamed",
            options: new NativeDynamicDefinitionOptions(metadata: [new(key: material, value: material)]), clear: new() { MaximumTtl = true, UsernameTemplate = true });
        var receipt = new InfisicalDynamicMutationReceipt(original.Target, InfisicalDynamicOperation.UpdateDefinition);
        InfisicalDynamicDefinition updated = (await client.UpdateDefinitionAsync(original, patch, receipt)).Value;
        await Assert.That(updated.Id).IsEqualTo(original.Id);
        await Assert.That(updated.Target.Name).IsEqualTo("renamed");
        await Assert.That(updated.MaximumTtl is null).IsTrue();
        await Assert.That((await client.InspectDefinitionAsync(original.Target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(wire.Inputs("renamed").GetProperty("password").GetString()).IsEqualTo(material);
        await Assert.That(JsonSerializer.Serialize(patch).Contains(material, StringComparison.Ordinal)).IsFalse();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }

    [Test]
    public async Task UnsupportedRequestSerializationIsInvalidWithoutClaimingSizeOrDispatch()
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        await using var state = connection.CreateDynamicState(client, maximumItems: 128);
        var sender = connection.CreateDynamicWire(wire.Scope, state);
        var target = client.Definition("serialization");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        using var budget = new InfisicalOperationBudget(TimeSpan.FromMinutes(1), TimeProvider.System, default);
        var intent = new InfisicalNativeRequestIntent(HttpMethod.Post, "/api/v1/dynamic-secrets");

        var result = await sender.SendCoreAsync<string>(intent,
            _ => throw new InvalidOperationException("Request must not be constructed."),
            maximum => InfisicalOperationBudget.Serialize(
                _ => throw new NotSupportedException("Opaque serializer detail."), maximum),
            receipt, budget, (_, _) => throw new InvalidOperationException("Response must not be read."));

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task InputResponseBytesDepthCountsAndDuplicateKeysFailClosedWithoutLeaking()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection(maximumBytes: 1024, maximumRequestBytes: 1024);
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        InfisicalDynamicTarget target = client.Definition("bounded");
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432,
            username: DynamicWireFixture.Material(), password: DynamicWireFixture.Material(), database: "db", creationStatement: new string('x', 2048), revocationStatement: "revoke");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var oversized = await client.CreateDefinitionAsync(target, profile,
            defaultTtl: new(TimeSpan.FromSeconds(60)), null, receipt);
        await Assert.That(oversized.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(oversized.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.DefinitionCount).IsEqualTo(0);
        foreach (string raw in new[]
        {
            new string('x', 2048),
            "{\"dynamicSecrets\":[],\"dynamicSecrets\":[]}",
            new string('[', 33) + "0" + new string(']', 33),
            "{\"dynamicSecrets\":[" + string.Join(',', Enumerable.Repeat("{}", 129)) + "]}"
        })
        {
            wire.RawNextResponse = raw;
            await Assert.That((await client.ListDefinitionsAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        }
        string error = DynamicWireFixture.Material();
        wire.RawNextResponse = error;
        wire.StatusNextResponse = System.Net.HttpStatusCode.Forbidden;
        SecretOutcome<InfisicalDynamicDefinition> denied = await client.InspectDefinitionAsync(target);
        await Assert.That(denied.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((denied + JsonSerializer.Serialize(denied)).Contains(error, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task ProfileConstraintsAndDisposedInputsCannotDispatchDefinition()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        await Assert.That(() => new NativeSqlDefinitionProfile((NativeSqlEngine)100, "db.test", 5432,
            username: DynamicWireFixture.Material(), password: DynamicWireFixture.Material(), database: "db", creationStatement: "create", revocationStatement: "revoke")).Throws<ArgumentException>();
        await Assert.That(() => new NativeSshDefinitionProfile([])).Throws<ArgumentException>();
        await Assert.That(() => new NativeOauthDefinitionProfile(clientId: "client", clientSecret: new string('x', 4097),
            NativeOauthClientAuthentication.Basic, tokenUrl: "https://oauth.test", revocationUrl: "https://oauth.test")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalLeaseDuration(TimeSpan.Zero)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalConnection(new Uri("https://dynamic.test/escape"), new FailingSource())).Throws<ArgumentException>();
        using var profile = new NativeGithubDefinitionProfile(applicationId: 1, installationId: 2, DynamicWireFixture.Material());
        profile.Dispose();
        InfisicalDynamicTarget target = client.Definition("disposed");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        await Assert.That(async () => await client.CreateDefinitionAsync(target, profile,
            defaultTtl: new(TimeSpan.FromSeconds(60)), null, receipt)).Throws<ObjectDisposedException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.DefinitionCount).IsEqualTo(0);
    }

    [Test]
    public async Task DefinitionListRetainsBoundedStreamingWithoutResponseBuffering()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection(maximumBytes: 1024);
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        wire.NextStreamingResponse = new StreamingContent("{\"dynamicSecrets\":[]}");
        await Assert.That((await client.ListDefinitionsAsync()).Value.Items.Count).IsEqualTo(0);
        wire.NextStreamingResponse = new StreamingContent(new string('x', 2048));
        await Assert.That((await client.ListDefinitionsAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("exact")]
    [Arguments("duplicate-id")]
    [Arguments("duplicate-name")]
    [Arguments("foreign-folder")]
    [Arguments("missing-name")]
    [Arguments("string-version")]
    [Arguments("null-row")]
    public async Task DefinitionListRequiresExactScopeAndUniqueTypedEvidence(string fault)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        const decimal version = 1.0000000000000000000000000001m;
        var first = new Dictionary<string, object?>
        {
            ["name"] = "first",
            ["id"] = "00000000-0000-0000-0000-000000000001",
            ["folderId"] = wire.FolderId,
            ["type"] = "sql-database",
            ["defaultTTL"] = "60s",
            ["maxTTL"] = null,
            ["status"] = null,
            ["version"] = version,
            ["createdAt"] = "2026-11-01T00:00:00Z",
            ["updatedAt"] = "2026-11-01T00:00:00Z"
        };
        var second = new Dictionary<string, object?>(first)
        {
            ["name"] = fault == "duplicate-name" ? "first" : "second",
            ["id"] = fault == "duplicate-id" ? first["id"] : "00000000-0000-0000-0000-000000000002"
        };
        if (fault == "foreign-folder") second["folderId"] = "00000000-0000-0000-0000-000000000003";
        if (fault == "missing-name") second.Remove("name");
        if (fault == "string-version") second["version"] = "1";
        object?[] rows = [first, fault == "null-row" ? null : second];
        wire.RawNextResponse = JsonSerializer.Serialize(new { dynamicSecrets = rows });

        var result = await client.ListDefinitionsAsync();

        await Assert.That(result.Error?.Category).IsEqualTo(fault == "exact" ? null : SecretErrorCategory.Invalid);
        if (fault == "exact")
        {
            await Assert.That(result.Value.Items.Count).IsEqualTo(2);
            await Assert.That(result.Value.Items[0].Version).IsEqualTo(version);
        }
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }

    private sealed class StreamingContent : HttpContent
    {
        private readonly byte[] _bytes;
        internal StreamingContent(string text) => _bytes = System.Text.Encoding.UTF8.GetBytes(text);
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) =>
            throw new InvalidOperationException("Native responses must not be automatically buffered.");
        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new MemoryStream(_bytes, writable: false));
    }

    private sealed class FailingSource : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException("An invalid origin must never acquire a token.");
    }
}
