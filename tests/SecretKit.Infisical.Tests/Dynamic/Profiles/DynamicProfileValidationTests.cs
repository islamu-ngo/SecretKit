using System.Text.Json;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Internal.Dynamic;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicProfileValidationTests
{
    [Test]
    [Arguments(null)]
    [Arguments("")]
    [Arguments("missing-delimiter")]
    public async Task InvalidServiceAccountEmailRejectsWithoutEchoingInput(string? email)
    {
        var error = await Assert.That(() =>
        {
            using var profile = new NativeGcpIamDefinitionProfile(email!);
        }).Throws<ArgumentException>();

        if (!string.IsNullOrEmpty(email))
        {
            await Assert.That(error!.Message.Contains(email, StringComparison.Ordinal)).IsFalse();
        }
    }

    [Test]
    public async Task HostAndRenameSelectorsPreserveExactNamesAndRejectInvalidInput()
    {
        using var wire = new DynamicWireFixture();
        await using var connection = wire.Connection();
        await using var client = new InfisicalDynamicClient(connection, wire.Scope);
        string name = " é/" + new string('x', 61);

        var target = client.Definition(name);
        var patch = new NativeDynamicDefinitionPatch(newName: name);
        await Assert.That(target.Name).IsEqualTo(name);
        await Assert.That(patch.NewName).IsEqualTo(name);
        await Assert.That(target.DefinitionName == patch.RenameTo).IsTrue();
        await Assert.That(target.DefinitionName == DynamicDefinitionName.Parse(name.ToUpperInvariant())).IsFalse();
        await Assert.That(target.DefinitionName.ToString()).IsEqualTo("[DynamicDefinitionName]");
        await Assert.That(JsonSerializer.Serialize(target.DefinitionName)).IsEqualTo("{}");

        foreach (string invalid in new[] { " ", ".", "..", "a\nb", name + "x" })
        {
            await Assert.That(() => client.Definition(invalid)).Throws<ArgumentException>();
            await Assert.That(() => new NativeDynamicDefinitionPatch(newName: invalid)).Throws<ArgumentException>();
            await Assert.That(DynamicDefinitionName.Parse(invalid) is null).IsTrue();
        }
    }

    private static async Task RejectAsync(Func<IDisposable> construct)
    {
        await Assert.That(() =>
        {
            using var invalid = construct();
        }).Throws<ArgumentException>();
    }

    [Test]
    public async Task InvalidAtlasAndCouchbaseSelectorsRejectBeforeDispatch()
    {
        string material = DynamicWireFixture.Material();
        await Assert.That(() => new NativeAtlasRole(databaseName: "db", roleName: "reader", collectionName: "..")).Throws<ArgumentException>();
        await Assert.That(() => new NativeAtlasScope(name: "cluster", type: "")).Throws<ArgumentException>();
        await RejectAsync(() => new NativeAtlasDefinitionProfile(adminPublicKey: material, adminPrivateKey: material,
            groupId: "", [new(databaseName: "db", roleName: "reader")], []));
        await RejectAsync(() => new NativeCouchbaseDefinitionProfile(url: "https://couch.test", apiKey: material,
            organizationId: "organization", projectId: "project", clusterId: "", ["reader"]));
        await RejectAsync(() => new NativeCouchbaseScope(""));
        await RejectAsync(() => new NativeCouchbaseBucket(""));
        await RejectAsync(() => NativeCouchbaseBuckets.FromText(""));
    }

    [Test]
    public async Task InvalidIdentityAndFederationInputsRejectBeforeDispatch()
    {
        string material = DynamicWireFixture.Material();
        await RejectAsync(() => new NativeAzureEntraDefinitionProfile(tenantId: "", applicationId: "app",
            clientSecret: material, userId: "user", email: "owner@example.test"));
        await RejectAsync(() => NativeAwsIamDefinitionProfile.ForAssumeRole(roleArn: "", region: "east"));
        await RejectAsync(() => NativeAwsIamDefinitionProfile.ForIrsa(""));
        await RejectAsync(() => new NativeAwsIamOptions(policyDocument: new string('x', 65537)));
        await RejectAsync(() => NativeTailscaleDefinitionProfile.ForOAuthAuthority(clientId: "", clientSecret: material));
        await RejectAsync(() => NativeTailscaleDefinitionProfile.ForFederatedApiKey(apiKey: material, issuer: "",
            subject: "subject", ["read"]));
        await RejectAsync(() => NativeTailscaleDefinitionProfile.ForFederatedOAuth(clientId: "client", clientSecret: material,
            issuer: "issuer", subject: "", ["read"]));
        await RejectAsync(() => new NativeTailscaleDefinitionProfile(apiKey: material, tailnet: new string('x', 65537)));
        await RejectAsync(() => new NativePasswordRequirements(length: 20, lowercase: 1, uppercase: 1,
            digits: 1, symbols: 1, allowedSymbols: new string('x', 4097)));
    }

    [Test]
    public async Task InvalidServiceCredentialsAndPermissionsRejectBeforeDispatch()
    {
        string material = DynamicWireFixture.Material();
        await RejectAsync(() => new NativeMilvusPrivilege(objectType: "collection", privilege: ""));
        await RejectAsync(() => new NativeMilvusDefinitionProfile("service.test", 19530, username: "", password: material));
        await RejectAsync(() => new NativeMilvusDefinitionProfile("service.test", 19530, username: "owner",
            password: material, database: new string('x', 65537)));
        await RejectAsync(() => new NativeMongoDefinitionProfile(host: "service.test", username: "owner",
            password: material, database: "", ["reader"]));
        await RejectAsync(() => new NativeRabbitDefinitionProfile("", 5672, username: "owner", password: material,
            virtualHost: "tenant", configurePermission: "cfg", writePermission: "pub", readPermission: "sub"));
        await RejectAsync(() => new NativeRabbitDefinitionProfile("service.test", 5672, username: "owner", password: material,
            virtualHost: "tenant", configurePermission: "cfg", writePermission: "pub", readPermission: ""));
        await RejectAsync(() => new NativeElasticsearchDefinitionProfile("", 9200, username: "owner", password: material, ["reader"]));
        await RejectAsync(() => NativeElasticsearchDefinitionProfile.ForApiKey("service.test", 9200,
            apiKeyId: new string('x', 65537), apiKey: material, ["reader"]));
    }

    [Test]
    public async Task InvalidIbmSelectorsAndNonPublicInstanceRejectBeforeDispatch()
    {
        string material = DynamicWireFixture.Material();
        await RejectAsync(() => Ibm(catalogId: "", instanceUrl: "https://ibm.test"));
        await RejectAsync(() => Ibm(catalogId: "catalog", instanceUrl: "https://127.0.0.1"));

        NativeIbmApiDefinitionProfile Ibm(string catalogId, string instanceUrl) =>
            new(apiKey: material, applicationId: "application", clientId: "client", clientSecret: material,
                organizationId: "organization", catalogId, consumerOrganizationId: "consumer", instanceUrl);
    }

    [Test]
    public async Task DirectoryAndCacheProfilesEnforceRequiredFieldsAndStatementLimits()
    {
        string material = DynamicWireFixture.Material();
        string oversized = new('x', 65537);
        await RejectAsync(() => NativeLdapDefinitionProfile.ForStaticAccount(url: "ldaps://directory.test",
            bindDn: "", bindPassword: material, rotationLdif: "rotate"));
        await RejectAsync(() => NativeLdapDefinitionProfile.ForStaticAccount(url: "ldaps://directory.test",
            bindDn: "cn=owner", bindPassword: material, rotationLdif: ""));
        await RejectAsync(() => new NativeLdapDefinitionProfile(url: "ldaps://directory.test", bindDn: "cn=owner",
            bindPassword: material, creationLdif: "create", revocationLdif: "revoke", rollbackLdif: oversized));
        await RejectAsync(() => new NativeAwsMemorydbDefinitionProfile(accessKeyId: "key-id", secretAccessKey: material,
            region: "east", clusterName: "", creation: "", revocation: ""));
        await RejectAsync(() => new NativeAwsElasticacheDefinitionProfile(accessKeyId: "key-id", secretAccessKey: material,
            region: "east", clusterName: "cache", creation: oversized, revocation: ""));
    }

    [Test]
    public async Task DatabaseProfilesEnforceConnectionAndStatementLimits()
    {
        string material = DynamicWireFixture.Material();
        string oversized = new('x', 65537);
        await RejectAsync(() => Azure(host: "", database: "application"));
        await RejectAsync(() => Azure(host: "database.test", database: oversized));
        await RejectAsync(() => Azure(host: "database.test", database: "application", creation: oversized));
        await RejectAsync(() => Azure(host: "database.test", database: "application", masterCreation: oversized));
        await RejectAsync(() => Azure(host: "database.test", database: "application", masterDatabase: oversized));
        await RejectAsync(() => Azure(host: "database.test", database: "application", renewal: oversized));
        await RejectAsync(() => new NativeCassandraDefinitionProfile("database.test", 9042, username: "owner", password: material,
            localDataCenter: "", creation: "", revocation: ""));
        await RejectAsync(() => new NativeCassandraDefinitionProfile("database.test", 9042, username: "owner", password: material,
            localDataCenter: "east", creation: "", revocation: "", keyspace: oversized));

        NativeAzureSqlDefinitionProfile Azure(string host, string database, string creation = "", string masterCreation = "",
            string? masterDatabase = null, string? renewal = null) =>
            new(host, 1433, username: "owner", password: material, database, creation,
                masterCreation, revocation: "", masterDatabase, renewal);
    }

    [Test]
    public async Task SqlAndSnowflakeRejectMissingSelectorsAndOversizedStatements()
    {
        string material = DynamicWireFixture.Material();
        string oversized = new('x', 65537);
        await RejectAsync(() => Sql(database: ""));
        await RejectAsync(() => Sql(database: "app", creation: oversized));
        await RejectAsync(() => Sql(database: "app", renewal: oversized));
        await RejectAsync(() => Snowflake(account: "", creation: "create"));
        await RejectAsync(() => Snowflake(account: "account", creation: ""));
        await RejectAsync(() => Snowflake(account: "account", creation: "create", renewal: oversized));

        NativeSqlDefinitionProfile Sql(string database, string creation = "", string? renewal = null) =>
            new(NativeSqlEngine.Postgres, "database.test", 5432, username: "owner", password: material,
                database, creationStatement: creation, revocationStatement: "", renewalStatement: renewal);

        NativeSnowflakeDefinitionProfile Snowflake(string account, string creation, string? renewal = null) =>
            new(accountId: account, organizationId: "organization", username: "owner", password: material,
                creation, revocation: "revoke", renewal);
    }
}
