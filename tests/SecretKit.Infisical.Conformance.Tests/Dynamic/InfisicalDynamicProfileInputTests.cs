using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalDynamicProfileInputTests
{
    [Test]
    [Arguments(true, NativeAwsCredentialKind.IamUser)]
    [Arguments(true, NativeAwsCredentialKind.Temporary)]
    [Arguments(false, NativeAwsCredentialKind.IamUser)]
    [Arguments(false, NativeAwsCredentialKind.Temporary)]
    public async Task AwsRoleInputsUsePublicAlternativeConstructorsWithoutAccessKeys(
        bool assumeRole, NativeAwsCredentialKind kind)
    {
        var sample = Sample(InfisicalDynamicProvider.AwsIam, selected: false);
        using var sampled = sample.Profile;
        var json = JsonSerializer.SerializeToNode(sample.Input, InfisicalLifecycleFamilies.Options)!;
        json["awsIam"]!["accessKey"] = null;
        json["awsIam"]!["secretAccessKey"] = null;
        json["awsIam"]!["authentication"] = assumeRole ? "AssumeRole" : "Irsa";
        json["awsIam"]!["roleArn"] = assumeRole ? "role-canary" : null;
        json["awsIam"]!["credentialKind"] = kind.ToString();
        var input = JsonSerializer.Deserialize<InfisicalDynamicProfileInput>(json.ToJsonString(),
            InfisicalLifecycleFamilies.Options)!;
        using var actual = InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.AwsIam, input);
        using var expected = assumeRole ?
            NativeAwsIamDefinitionProfile.ForAssumeRole(roleArn: "role-canary", region: "region-canary", kind) :
            NativeAwsIamDefinitionProfile.ForIrsa("region-canary", kind);
        await Assert.That(JsonElement.DeepEquals(element1: await Capture(actual), element2: await Capture(expected))).IsTrue();
    }

    [Test]
    public async Task AwsAuthenticationRejectsMissingAndConflictingInputs()
    {
        DynamicAwsIamInput[] invalid =
        [
            new(AccessKey: null, SecretAccessKey: null, Region: "region"),
            new(AccessKey: "access", SecretAccessKey: "secret", Region: "region", Authentication: DynamicAwsAuthentication.AssumeRole, RoleArn: "role"),
            new(AccessKey: null, SecretAccessKey: null, Region: "region", Authentication: DynamicAwsAuthentication.AssumeRole),
            new(AccessKey: null, SecretAccessKey: null, Region: "region", Authentication: DynamicAwsAuthentication.Irsa, RoleArn: "role"),
            new(AccessKey: null, SecretAccessKey: null, Region: "region", Authentication: (DynamicAwsAuthentication)999)
        ];
        foreach (var input in invalid)
            await Assert.That(() => InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.AwsIam,
                new(AwsIam: input))).Throws<ArgumentException>();
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Clickhouse, false)]
    [Arguments(InfisicalDynamicProvider.Clickhouse, true)]
    [Arguments(InfisicalDynamicProvider.Cassandra, false)]
    [Arguments(InfisicalDynamicProvider.Cassandra, true)]
    [Arguments(InfisicalDynamicProvider.SapAse, false)]
    [Arguments(InfisicalDynamicProvider.SapAse, true)]
    [Arguments(InfisicalDynamicProvider.SapHana, false)]
    [Arguments(InfisicalDynamicProvider.SapHana, true)]
    [Arguments(InfisicalDynamicProvider.Redis, false)]
    [Arguments(InfisicalDynamicProvider.Redis, true)]
    [Arguments(InfisicalDynamicProvider.Vertica, false)]
    [Arguments(InfisicalDynamicProvider.Vertica, true)]
    [Arguments(InfisicalDynamicProvider.AzureSqlDatabase, false)]
    [Arguments(InfisicalDynamicProvider.AzureSqlDatabase, true)]
    [Arguments(InfisicalDynamicProvider.Snowflake, false)]
    [Arguments(InfisicalDynamicProvider.Snowflake, true)]
    [Arguments(InfisicalDynamicProvider.AwsIam, false)]
    [Arguments(InfisicalDynamicProvider.AwsIam, true)]
    [Arguments(InfisicalDynamicProvider.AwsElasticache, false)]
    [Arguments(InfisicalDynamicProvider.AwsElasticache, true)]
    [Arguments(InfisicalDynamicProvider.AwsMemorydb, false)]
    [Arguments(InfisicalDynamicProvider.AwsMemorydb, true)]
    [Arguments(InfisicalDynamicProvider.AzureEntraId, false)]
    [Arguments(InfisicalDynamicProvider.AzureEntraId, true)]
    [Arguments(InfisicalDynamicProvider.GcpIam, false)]
    [Arguments(InfisicalDynamicProvider.GcpIam, true)]
    [Arguments(InfisicalDynamicProvider.Github, false)]
    [Arguments(InfisicalDynamicProvider.Github, true)]
    [Arguments(InfisicalDynamicProvider.Milvus, false)]
    [Arguments(InfisicalDynamicProvider.Milvus, true)]
    [Arguments(InfisicalDynamicProvider.MongoDb, false)]
    [Arguments(InfisicalDynamicProvider.MongoDb, true)]
    [Arguments(InfisicalDynamicProvider.ElasticSearch, false)]
    [Arguments(InfisicalDynamicProvider.ElasticSearch, true)]
    [Arguments(InfisicalDynamicProvider.RabbitMq, false)]
    [Arguments(InfisicalDynamicProvider.RabbitMq, true)]
    [Arguments(InfisicalDynamicProvider.Kubernetes, false)]
    [Arguments(InfisicalDynamicProvider.Kubernetes, true)]
    [Arguments(InfisicalDynamicProvider.Ldap, false)]
    [Arguments(InfisicalDynamicProvider.Ldap, true)]
    [Arguments(InfisicalDynamicProvider.Totp, false)]
    [Arguments(InfisicalDynamicProvider.Totp, true)]
    [Arguments(InfisicalDynamicProvider.Ssh, false)]
    [Arguments(InfisicalDynamicProvider.Ssh, true)]
    [Arguments(InfisicalDynamicProvider.IbmApiConnect, false)]
    [Arguments(InfisicalDynamicProvider.IbmApiConnect, true)]
    [Arguments(InfisicalDynamicProvider.Oauth2, false)]
    [Arguments(InfisicalDynamicProvider.Oauth2, true)]
    [Arguments(InfisicalDynamicProvider.Tailscale, false)]
    [Arguments(InfisicalDynamicProvider.Tailscale, true)]
    [Arguments(InfisicalDynamicProvider.Couchbase, false)]
    [Arguments(InfisicalDynamicProvider.Couchbase, true)]
    [Arguments(InfisicalDynamicProvider.MongoDbAtlas, false)]
    [Arguments(InfisicalDynamicProvider.MongoDbAtlas, true)]
    public async Task EveryTypedConstructorPreservesActualDefinitionWire(InfisicalDynamicProvider provider, bool selected)
    {
        var sample = Sample(provider, selected);
        using var expected = sample.Profile;
        string json = JsonSerializer.Serialize(sample.Input, InfisicalLifecycleFamilies.Options);
        var input = JsonSerializer.Deserialize<InfisicalDynamicProfileInput>(json, InfisicalLifecycleFamilies.Options)!;
        using var actual = InfisicalDynamicProfileInputs.Create(provider, input);
        await Assert.That(actual.Provider).IsEqualTo(provider);
        JsonElement actualWire = await Capture(actual);
        JsonElement expectedWire = await Capture(expected);
        await Assert.That(JsonElement.DeepEquals(element1: actualWire, element2: expectedWire)).IsTrue();
        await Assert.That(input.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(actual.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Clickhouse)]
    [Arguments(InfisicalDynamicProvider.Cassandra)]
    [Arguments(InfisicalDynamicProvider.SapAse)]
    [Arguments(InfisicalDynamicProvider.SapHana)]
    [Arguments(InfisicalDynamicProvider.Redis)]
    [Arguments(InfisicalDynamicProvider.Vertica)]
    [Arguments(InfisicalDynamicProvider.AzureSqlDatabase)]
    [Arguments(InfisicalDynamicProvider.Snowflake)]
    [Arguments(InfisicalDynamicProvider.AwsIam)]
    [Arguments(InfisicalDynamicProvider.AwsElasticache)]
    [Arguments(InfisicalDynamicProvider.AwsMemorydb)]
    [Arguments(InfisicalDynamicProvider.AzureEntraId)]
    [Arguments(InfisicalDynamicProvider.GcpIam)]
    [Arguments(InfisicalDynamicProvider.Github)]
    [Arguments(InfisicalDynamicProvider.Milvus)]
    [Arguments(InfisicalDynamicProvider.MongoDb)]
    [Arguments(InfisicalDynamicProvider.ElasticSearch)]
    [Arguments(InfisicalDynamicProvider.RabbitMq)]
    [Arguments(InfisicalDynamicProvider.Kubernetes)]
    [Arguments(InfisicalDynamicProvider.Ldap)]
    [Arguments(InfisicalDynamicProvider.Totp)]
    [Arguments(InfisicalDynamicProvider.Ssh)]
    [Arguments(InfisicalDynamicProvider.IbmApiConnect)]
    [Arguments(InfisicalDynamicProvider.Oauth2)]
    [Arguments(InfisicalDynamicProvider.Tailscale)]
    [Arguments(InfisicalDynamicProvider.Couchbase)]
    [Arguments(InfisicalDynamicProvider.MongoDbAtlas)]
    public async Task MissingAndWrongTypedInputsFailClosed(InfisicalDynamicProvider provider)
    {
        var wrong = provider == InfisicalDynamicProvider.Ssh ?
            new InfisicalDynamicProfileInput(Totp: new("https://totp.test")) :
            new InfisicalDynamicProfileInput(Ssh: new(["principal-canary"]));
        await Assert.That(() => InfisicalDynamicProfileInputs.Create(provider, new())).Throws<ArgumentException>();
        await Assert.That(() => InfisicalDynamicProfileInputs.Create(provider, wrong)).Throws<ArgumentException>();
        await Assert.That(() => InfisicalDynamicProfileInputs.Create(provider, null!)).Throws<ArgumentNullException>();
    }

    [Test]
    [Arguments(InfisicalDynamicProvider.Clickhouse)]
    [Arguments(InfisicalDynamicProvider.Cassandra)]
    [Arguments(InfisicalDynamicProvider.SapAse)]
    [Arguments(InfisicalDynamicProvider.SapHana)]
    [Arguments(InfisicalDynamicProvider.Redis)]
    [Arguments(InfisicalDynamicProvider.Vertica)]
    [Arguments(InfisicalDynamicProvider.AzureSqlDatabase)]
    [Arguments(InfisicalDynamicProvider.Snowflake)]
    [Arguments(InfisicalDynamicProvider.AwsIam)]
    [Arguments(InfisicalDynamicProvider.AwsElasticache)]
    [Arguments(InfisicalDynamicProvider.AwsMemorydb)]
    [Arguments(InfisicalDynamicProvider.AzureEntraId)]
    [Arguments(InfisicalDynamicProvider.GcpIam)]
    [Arguments(InfisicalDynamicProvider.Github)]
    [Arguments(InfisicalDynamicProvider.Milvus)]
    [Arguments(InfisicalDynamicProvider.MongoDb)]
    [Arguments(InfisicalDynamicProvider.ElasticSearch)]
    [Arguments(InfisicalDynamicProvider.RabbitMq)]
    [Arguments(InfisicalDynamicProvider.Kubernetes)]
    [Arguments(InfisicalDynamicProvider.Ldap)]
    [Arguments(InfisicalDynamicProvider.Totp)]
    [Arguments(InfisicalDynamicProvider.Ssh)]
    [Arguments(InfisicalDynamicProvider.IbmApiConnect)]
    [Arguments(InfisicalDynamicProvider.Oauth2)]
    [Arguments(InfisicalDynamicProvider.Tailscale)]
    [Arguments(InfisicalDynamicProvider.Couchbase)]
    [Arguments(InfisicalDynamicProvider.MongoDbAtlas)]
    public async Task StrictPrivateInputRequiresConstructorFieldsAndRejectsUnknownFields(InfisicalDynamicProvider provider)
    {
        var sample = Sample(provider, selected: false);
        using var expected = sample.Profile;
        var root = JsonNode.Parse(JsonSerializer.Serialize(sample.Input, InfisicalLifecycleFamilies.Options))!;
        string selection = JsonNamingPolicy.CamelCase.ConvertName(provider.ToString());
        var profile = root[selection]!.AsObject();
        profile.Remove(sample.RequiredField);
        await Assert.That(() => JsonSerializer.Deserialize<InfisicalDynamicProfileInput>(root.ToJsonString(),
            InfisicalLifecycleFamilies.Options)).Throws<JsonException>();
        root = JsonNode.Parse(JsonSerializer.Serialize(sample.Input, InfisicalLifecycleFamilies.Options))!;
        root[selection]!["arbitraryField"] = "canary";
        await Assert.That(() => JsonSerializer.Deserialize<InfisicalDynamicProfileInput>(root.ToJsonString(),
            InfisicalLifecycleFamilies.Options)).Throws<JsonException>();
    }

    [Test]
    public async Task FactoryCopiesNestedProtectedInputsBeforeReturningIndependentOwners()
    {
        var privilege = new DynamicMilvusPrivilegeInput(ObjectType: "object-canary", Privilege: "privilege-canary", ObjectName: "name-canary", DbName: "db-canary");
        DynamicMilvusPrivilegeInput[] privileges = [privilege];
        var input = new InfisicalDynamicProfileInput(Milvus: new("host-canary", 1234, Username: "user-canary", Password: "password-canary",
            Gateway: new(ClearGatewayId: true, ClearGatewayPoolId: true), Privileges: privileges));
        using var first = InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.Milvus, input);
        using var second = InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.Milvus, input);
        privileges[0] = new(ObjectType: "changed", Privilege: "changed");
        first.Dispose();
        JsonElement wire = await Capture(second);
        var inputs = wire.GetProperty("inputs");
        await Assert.That(inputs.GetProperty("privileges")[0].GetProperty("objectName").GetString() == "name-canary").IsTrue();
        await Assert.That(inputs.GetProperty("gatewayId").ValueKind).IsEqualTo(JsonValueKind.Null);
        await Assert.That(inputs.GetProperty("gatewayPoolId").ValueKind).IsEqualTo(JsonValueKind.Null);
        await Assert.That(privilege.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(input.Milvus!.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
        second.Dispose();
        using var handler = new CaptureTransport();
        await using var connection = Connection(handler);
        await using var client = new InfisicalDynamicClient(connection, new(projectSlug: "project", environmentSlug: "environment", path: "/folder", CaptureTransport.FolderId));
        var target = client.Definition("offline");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        await Assert.That(async () => await client.CreateDefinitionAsync(target, second, defaultTtl: new(TimeSpan.FromSeconds(60)),
            maximumTtl: new(TimeSpan.FromSeconds(120)), receipt)).Throws<ObjectDisposedException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(handler.Provider).IsNull();
    }

    [Test]
    public async Task MultipleSelectionsSqlAndUndefinedProvidersAreRejected()
    {
        var input = new InfisicalDynamicProfileInput(Ssh: new(["principal"]), Totp: new("https://totp.test"));
        await Assert.That(() => InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.Ssh, input)).Throws<ArgumentException>();
        await Assert.That(() => InfisicalDynamicProfileInputs.Create(InfisicalDynamicProvider.SqlDatabase, input)).Throws<ArgumentException>();
        await Assert.That(() => InfisicalDynamicProfileInputs.Create((InfisicalDynamicProvider)999, input)).Throws<ArgumentException>();
    }

    internal static (InfisicalDynamicProfileInput Input, InfisicalDynamicProfile Profile, string RequiredField)
        Sample(InfisicalDynamicProvider provider, bool selected)
    {
        using var gateway = new NativeGatewayOptions(gatewayId: "gateway-canary", gatewayPoolId: "pool-canary");
        using var password = new NativePasswordRequirements(length: 24, lowercase: 2, uppercase: 3, digits: 4, symbols: 5, "symbols-canary");
        using var tag = new NativeAwsTag(key: "key-canary", value: "value-canary");
        using var absentTag = new NativeAwsTag("absent-canary");
        using var aws = new NativeAwsIamOptions(awsPath: "path-canary", permissionBoundaryPolicyArn: "boundary-canary", policyArns: "policies-canary", policyDocument: "document-canary",
            userGroups: "groups-canary", [tag, absentTag]);
        using var privilege = new NativeMilvusPrivilege(objectType: "object-canary", privilege: "privilege-canary", objectName: "name-canary", dbName: "database-canary");
        using var minimalPrivilege = new NativeMilvusPrivilege(objectType: "minimal-object", privilege: "minimal-privilege");
        NativeMilvusPrivilege[] privileges = [privilege, minimalPrivilege];
        using var parameter = new NativeOauthExtraParameter(key: "key-canary", value: "value-canary");
        NativeOauthExtraParameter[] parameters = [parameter];
        using var scope = new NativeCouchbaseScope("scope-canary", ["collection-canary"]);
        using var absentScope = new NativeCouchbaseScope("absent-scope");
        using var bucket = new NativeCouchbaseBucket("bucket-canary", [scope, absentScope]);
        using var emptyBucket = new NativeCouchbaseBucket("empty-bucket", []);
        using var buckets = NativeCouchbaseBuckets.FromBuckets([bucket, emptyBucket]);
        NativeAtlasRole[] roles = [new(databaseName: "database-canary", roleName: "role-canary", collectionName: "collection-canary"), new(databaseName: "db-minimal", roleName: "role-minimal")];
        NativeAtlasScope[] scopes = [new(name: "scope-canary", type: "type-canary")];
        return provider switch
        {
            InfisicalDynamicProvider.Clickhouse => (new(Clickhouse: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Database: "database-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                Renewal: selected ? "renewal-canary" : null,
                Ca: selected ? "ca-canary" : null,
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null,
                selected ? new DynamicPasswordInput(Length: 24, Lowercase: 2, Uppercase: 3, Digits: 4, Symbols: 5, "symbols-canary") : null)),
                new NativeClickhouseDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    database: "database-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    renewal: selected ? "renewal-canary" : null,
                    ca: selected ? "ca-canary" : null,
                    selected ? gateway : null,
                    selected ? password : null), "host"),
            InfisicalDynamicProvider.Cassandra => (new(Cassandra: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                LocalDataCenter: "localDataCenter-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                Keyspace: selected ? "keyspace-canary" : null,
                Renewal: selected ? "renewal-canary" : null,
                Ca: selected ? "ca-canary" : null)),
                new NativeCassandraDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    localDataCenter: "localDataCenter-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    keyspace: selected ? "keyspace-canary" : null,
                    renewal: selected ? "renewal-canary" : null,
                    ca: selected ? "ca-canary" : null), "host"),
            InfisicalDynamicProvider.SapAse => (new(SapAse: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Database: "database-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary")),
                new NativeSapAseDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    database: "database-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary"), "host"),
            InfisicalDynamicProvider.SapHana => (new(SapHana: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                Renewal: selected ? "renewal-canary" : null,
                Ca: selected ? "ca-canary" : null)),
                new NativeSapHanaDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    renewal: selected ? "renewal-canary" : null,
                    ca: selected ? "ca-canary" : null), "host"),
            InfisicalDynamicProvider.Redis => (new(Redis: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                Password: selected ? "password-canary" : null,
                Renewal: selected ? "renewal-canary" : null,
                Ca: selected ? "ca-canary" : null)),
                new NativeRedisDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    password: selected ? "password-canary" : null,
                    renewal: selected ? "renewal-canary" : null,
                    ca: selected ? "ca-canary" : null), "host"),
            InfisicalDynamicProvider.Vertica => (new(Vertica: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Database: "database-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null,
                selected ? new DynamicPasswordInput(Length: 24, Lowercase: 2, Uppercase: 3, Digits: 4, Symbols: 5, "symbols-canary") : null)),
                new NativeVerticaDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    database: "database-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    selected ? gateway : null,
                    selected ? password : null), "host"),
            InfisicalDynamicProvider.AzureSqlDatabase => (new(AzureSqlDatabase: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Database: "database-canary",
                Creation: "creation-canary",
                MasterCreation: "masterCreation-canary",
                Revocation: "revocation-canary",
                MasterDatabase: selected ? "masterDatabase-canary" : null,
                Renewal: selected ? "renewal-canary" : null,
                Ca: selected ? "ca-canary" : null,
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null,
                selected ? new DynamicPasswordInput(Length: 24, Lowercase: 2, Uppercase: 3, Digits: 4, Symbols: 5, "symbols-canary") : null,
                selected ? true : null)),
                new NativeAzureSqlDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    database: "database-canary",
                    creation: "creation-canary",
                    masterCreation: "masterCreation-canary",
                    revocation: "revocation-canary",
                    masterDatabase: selected ? "masterDatabase-canary" : null,
                    renewal: selected ? "renewal-canary" : null,
                    ca: selected ? "ca-canary" : null,
                    selected ? gateway : null,
                    selected ? password : null,
                    selected ? true : null), "host"),
            InfisicalDynamicProvider.Snowflake => (new(Snowflake: new(
                AccountId: "accountId-canary",
                OrganizationId: "organizationId-canary",
                Username: "username-canary",
                Password: "password-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary",
                Renewal: selected ? "renewal-canary" : null)),
                new NativeSnowflakeDefinitionProfile(
                    accountId: "accountId-canary",
                    organizationId: "organizationId-canary",
                    username: "username-canary",
                    password: "password-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary",
                    renewal: selected ? "renewal-canary" : null), "accountId"),
            InfisicalDynamicProvider.AwsIam => (new(AwsIam: new(
                AccessKey: "accessKey-canary",
                SecretAccessKey: "secretAccessKey-canary",
                Region: "region-canary",
                selected ? NativeAwsCredentialKind.Temporary : NativeAwsCredentialKind.IamUser,
                selected ? new DynamicAwsIamOptionsInput(AwsPath: "path-canary", PermissionBoundaryPolicyArn: "boundary-canary", PolicyArns: "policies-canary", PolicyDocument: "document-canary", UserGroups: "groups-canary", [new(Key: "key-canary", Value: "value-canary"), new("absent-canary")]) : null)),
                new NativeAwsIamDefinitionProfile(
                    accessKey: "accessKey-canary",
                    secretAccessKey: "secretAccessKey-canary",
                    region: "region-canary",
                    selected ? NativeAwsCredentialKind.Temporary : NativeAwsCredentialKind.IamUser,
                    selected ? aws : null), "accessKey"),
            InfisicalDynamicProvider.AwsElasticache => (new(AwsElasticache: new(
                AccessKeyId: "accessKeyId-canary",
                SecretAccessKey: "secretAccessKey-canary",
                Region: "region-canary",
                ClusterName: "clusterName-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary")),
                new NativeAwsElasticacheDefinitionProfile(
                    accessKeyId: "accessKeyId-canary",
                    secretAccessKey: "secretAccessKey-canary",
                    region: "region-canary",
                    clusterName: "clusterName-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary"), "accessKeyId"),
            InfisicalDynamicProvider.AwsMemorydb => (new(AwsMemorydb: new(
                AccessKeyId: "accessKeyId-canary",
                SecretAccessKey: "secretAccessKey-canary",
                Region: "region-canary",
                ClusterName: "clusterName-canary",
                Creation: "creation-canary",
                Revocation: "revocation-canary")),
                new NativeAwsMemorydbDefinitionProfile(
                    accessKeyId: "accessKeyId-canary",
                    secretAccessKey: "secretAccessKey-canary",
                    region: "region-canary",
                    clusterName: "clusterName-canary",
                    creation: "creation-canary",
                    revocation: "revocation-canary"), "accessKeyId"),
            InfisicalDynamicProvider.AzureEntraId => (new(AzureEntraId: new(
                TenantId: "tenantId-canary",
                ApplicationId: "applicationId-canary",
                ClientSecret: "clientSecret-canary",
                UserId: "userId-canary",
                Email: "email-canary")),
                new NativeAzureEntraDefinitionProfile(
                    tenantId: "tenantId-canary",
                    applicationId: "applicationId-canary",
                    clientSecret: "clientSecret-canary",
                    userId: "userId-canary",
                    email: "email-canary"), "tenantId"),
            InfisicalDynamicProvider.GcpIam => (new(GcpIam: new(
                "account@offline.test",
                selected ? ["tokenScopes-one", "tokenScopes-two"] : null)),
                new NativeGcpIamDefinitionProfile(
                    "account@offline.test",
                    selected ? ["tokenScopes-one", "tokenScopes-two"] : null), "serviceAccountEmail"),
            InfisicalDynamicProvider.Github => (new(Github: new(
                ApplicationId: 123L,
                InstallationId: 456L,
                "privateKey-canary")),
                new NativeGithubDefinitionProfile(
                    applicationId: 123L,
                    installationId: 456L,
                    "privateKey-canary"), "applicationId"),
            InfisicalDynamicProvider.Milvus => (new(Milvus: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                Database: selected ? "database-canary" : null,
                Ca: selected ? "ca-canary" : null,
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null,
                selected ? [new DynamicMilvusPrivilegeInput(ObjectType: "object-canary", Privilege: "privilege-canary", ObjectName: "name-canary", DbName: "database-canary"), new(ObjectType: "minimal-object", Privilege: "minimal-privilege")] : null)),
                new NativeMilvusDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    database: selected ? "database-canary" : null,
                    ca: selected ? "ca-canary" : null,
                    selected ? gateway : null,
                    selected ? privileges : null), "host"),
            InfisicalDynamicProvider.MongoDb => (new(MongoDb: new(
                Host: "host-canary",
                Username: "username-canary",
                Password: "password-canary",
                Database: "database-canary",
                ["roles-one", "roles-two"],
                selected ? 1234 : null,
                selected ? "ca-canary" : null,
                ClearPort: false,
                ClearCa: false)),
                new NativeMongoDefinitionProfile(
                    host: "host-canary",
                    username: "username-canary",
                    password: "password-canary",
                    database: "database-canary",
                    ["roles-one", "roles-two"],
                    selected ? 1234 : null,
                    selected ? "ca-canary" : null,
                    default), "host"),
            InfisicalDynamicProvider.ElasticSearch => (new(ElasticSearch: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                ["roles-one", "roles-two"],
                selected ? "ca-canary" : null)),
                new NativeElasticsearchDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    ["roles-one", "roles-two"],
                    selected ? "ca-canary" : null), "host"),
            InfisicalDynamicProvider.RabbitMq => (new(RabbitMq: new(
                "host-canary",
                1234,
                Username: "username-canary",
                Password: "password-canary",
                VirtualHost: "virtualHost-canary",
                ConfigurePermission: "configurePermission-canary",
                WritePermission: "writePermission-canary",
                ReadPermission: "readPermission-canary",
                selected ? ["tags-one", "tags-two"] : null,
                selected ? "ca-canary" : null)),
                new NativeRabbitDefinitionProfile(
                    "host-canary",
                    1234,
                    username: "username-canary",
                    password: "password-canary",
                    virtualHost: "virtualHost-canary",
                    configurePermission: "configurePermission-canary",
                    writePermission: "writePermission-canary",
                    readPermission: "readPermission-canary",
                    selected ? ["tags-one", "tags-two"] : null,
                    selected ? "ca-canary" : null), "host"),
            InfisicalDynamicProvider.Kubernetes => (new(Kubernetes: new(
                NameSpace: "nameSpace-canary",
                Role: "role-canary",
                ClusterRole: true,
                ["audiences-one", "audiences-two"],
                ClusterToken: selected ? "clusterToken-canary" : null,
                Url: selected ? "https://url.test/path" : null,
                Ca: selected ? "ca-canary" : null,
                selected ? NativeKubernetesAuthentication.Gateway : null,
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null,
                selected ? true : null)),
                new NativeKubernetesDefinitionProfile(
                    nameSpace: "nameSpace-canary",
                    role: "role-canary",
                    NativeKubernetesRoleScope.Cluster,
                    ["audiences-one", "audiences-two"],
                    clusterToken: selected ? "clusterToken-canary" : null,
                    url: selected ? "https://url.test/path" : null,
                    ca: selected ? "ca-canary" : null,
                    selected ? NativeKubernetesAuthentication.Gateway : null,
                    selected ? gateway : null,
                    selected ? true : null), "nameSpace"),
            InfisicalDynamicProvider.Ldap => (new(Ldap: new(
                Url: "https://url.test/path",
                BindDn: "bindDn-canary",
                BindPassword: "bindPassword-canary",
                CreationLdif: "creationLdif-canary",
                RevocationLdif: "revocationLdif-canary",
                RollbackLdif: selected ? "rollbackLdif-canary" : null,
                Ca: selected ? "ca-canary" : null)),
                new NativeLdapDefinitionProfile(
                    url: "https://url.test/path",
                    bindDn: "bindDn-canary",
                    bindPassword: "bindPassword-canary",
                    creationLdif: "creationLdif-canary",
                    revocationLdif: "revocationLdif-canary",
                    rollbackLdif: selected ? "rollbackLdif-canary" : null,
                    ca: selected ? "ca-canary" : null), "url"),
            InfisicalDynamicProvider.Totp => (new(Totp: new(
                "otpauth://totp/synthetic?secret=JBSWY3DPEHPK3PXP")),
                new NativeTotpDefinitionProfile(
                    "otpauth://totp/synthetic?secret=JBSWY3DPEHPK3PXP"), "provisioningUrl"),
            InfisicalDynamicProvider.Ssh => (new(Ssh: new(
                ["principals-one", "principals-two"],
                KeyAlgorithm: selected ? NativeSshKeyAlgorithm.Ed25519 : null,
                CaKeyAlgorithm: selected ? NativeSshKeyAlgorithm.Rsa4096 : null)),
                new NativeSshDefinitionProfile(
                    ["principals-one", "principals-two"],
                    keyAlgorithm: selected ? NativeSshKeyAlgorithm.Ed25519 : null,
                    caKeyAlgorithm: selected ? NativeSshKeyAlgorithm.Rsa4096 : null), "principals"),
            InfisicalDynamicProvider.IbmApiConnect => (new(IbmApiConnect: new(
                ApiKey: "apiKey-canary",
                ApplicationId: "applicationId-canary",
                ClientId: "clientId-canary",
                ClientSecret: "clientSecret-canary",
                OrganizationId: "organizationId-canary",
                CatalogId: "catalogId-canary",
                ConsumerOrganizationId: "consumerOrganizationId-canary",
                InstanceUrl: "https://instanceurl.test/path",
                selected ? new DynamicGatewayInput(GatewayId: "gateway-canary", GatewayPoolId: "pool-canary") : null)),
                new NativeIbmApiDefinitionProfile(
                    apiKey: "apiKey-canary",
                    applicationId: "applicationId-canary",
                    clientId: "clientId-canary",
                    clientSecret: "clientSecret-canary",
                    organizationId: "organizationId-canary",
                    catalogId: "catalogId-canary",
                    consumerOrganizationId: "consumerOrganizationId-canary",
                    instanceUrl: "https://instanceurl.test/path",
                    selected ? gateway : null), "apiKey"),
            InfisicalDynamicProvider.Oauth2 => (new(Oauth2: new(
                ClientId: "clientId-canary",
                ClientSecret: "clientSecret-canary",
                NativeOauthClientAuthentication.Post,
                TokenUrl: "https://tokenurl.test/path",
                RevocationUrl: "https://revocationurl.test/path",
                Scope: selected ? "scope-canary" : null,
                selected ? [new DynamicOauthExtraParameterInput(Key: "key-canary", Value: "value-canary")] : null)),
                new NativeOauthDefinitionProfile(
                    clientId: "clientId-canary",
                    clientSecret: "clientSecret-canary",
                    NativeOauthClientAuthentication.Post,
                    tokenUrl: "https://tokenurl.test/path",
                    revocationUrl: "https://revocationurl.test/path",
                    scope: selected ? "scope-canary" : null,
                    selected ? parameters : null), "clientId"),
            InfisicalDynamicProvider.Tailscale => (new(Tailscale: new(
                ApiKey: "apiKey-canary",
                Tailnet: selected ? "tailnet-canary" : null,
                Reusable: selected ? true : false,
                Preauthorized: selected ? true : false,
                selected ? ["tags-one", "tags-two"] : null,
                selected ? "description-canary" : null)),
                new NativeTailscaleDefinitionProfile(
                    apiKey: "apiKey-canary",
                    tailnet: selected ? "tailnet-canary" : null,
                    new() { Reusable = selected, Preauthorized = selected },
                    selected ? ["tags-one", "tags-two"] : null,
                    selected ? "description-canary" : null), "apiKey"),
            InfisicalDynamicProvider.Couchbase => (new(Couchbase: new(
                Url: "https://url.test/path",
                ApiKey: "apiKey-canary",
                OrganizationId: "organizationId-canary",
                ProjectId: "projectId-canary",
                ClusterId: "clusterId-canary",
                ["roles-one", "roles-two"],
                selected ? new DynamicCouchbaseBucketsInput(Buckets: [new("bucket-canary", [new("scope-canary", ["collection-canary"]), new("absent-scope")]), new("empty-bucket", [])]) : null,
                selected ? new DynamicPasswordInput(Length: 24, Lowercase: 2, Uppercase: 3, Digits: 4, Symbols: 5, "symbols-canary") : null)),
                new NativeCouchbaseDefinitionProfile(
                    url: "https://url.test/path",
                    apiKey: "apiKey-canary",
                    organizationId: "organizationId-canary",
                    projectId: "projectId-canary",
                    clusterId: "clusterId-canary",
                    ["roles-one", "roles-two"],
                    selected ? buckets : null,
                    selected ? password : null), "url"),
            InfisicalDynamicProvider.MongoDbAtlas => (new(MongoDbAtlas: new(
                AdminPublicKey: "adminPublicKey-canary",
                AdminPrivateKey: "adminPrivateKey-canary",
                GroupId: "groupId-canary",
                [new DynamicAtlasRoleInput(DatabaseName: "database-canary", RoleName: "role-canary", CollectionName: "collection-canary"), new(DatabaseName: "db-minimal", RoleName: "role-minimal")],
                [new DynamicAtlasScopeInput(Name: "scope-canary", Type: "type-canary")])),
                new NativeAtlasDefinitionProfile(
                    adminPublicKey: "adminPublicKey-canary",
                    adminPrivateKey: "adminPrivateKey-canary",
                    groupId: "groupId-canary",
                    roles,
                    scopes), "adminPublicKey"),
            _ => throw new ArgumentException()
        };
    }

    private static InfisicalConnection Connection(CaptureTransport handler) => new(new("https://dynamic.test"),
        new Tokens(), new() { Transport = InfisicalTransportOptions.HostControlled(handler) });

    private static async Task<JsonElement> Capture(InfisicalDynamicProfile profile)
    {
        using var handler = new CaptureTransport();
        await using var connection = Connection(handler);
        await using var client = new InfisicalDynamicClient(connection, new(projectSlug: "project", environmentSlug: "environment", path: "/folder", CaptureTransport.FolderId));
        var target = client.Definition("offline");
        var result = await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromSeconds(60)),
            maximumTtl: new(TimeSpan.FromSeconds(120)), new(target, InfisicalDynamicOperation.CreateDefinition));
        await Assert.That(result.IsSuccess).IsTrue();
        return handler.Provider!.Value;
    }

    private sealed class CaptureTransport : HttpMessageHandler
    {
        internal static readonly Guid FolderId = new("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        internal JsonElement? Provider { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            await Assert.That(request.Method).IsEqualTo(HttpMethod.Post);
            await Assert.That(request.RequestUri!.AbsoluteUri).IsEqualTo("https://dynamic.test/api/v1/dynamic-secrets");
            using var document = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
            JsonElement body = document.RootElement;
            Provider = body.GetProperty("provider").Clone();
            return new(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    dynamicSecret = new
                    {
                        id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                        name = body.GetProperty("name").GetString(),
                        type = Provider.Value.GetProperty("type").GetString(),
                        folderId = FolderId,
                        defaultTTL = body.GetProperty("defaultTTL").GetString(),
                        maxTTL = body.GetProperty("maxTTL").GetString(),
                        createdAt = "2026-01-01T00:00:00Z",
                        updatedAt = "2026-01-01T00:00:00Z",
                        version = 1,
                        status = (string?)null
                    }
                }), Encoding.UTF8, "application/json")
            };
        }
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("offline-token"))));
        }
    }
}
