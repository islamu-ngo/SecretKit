using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Tests;

public sealed class DynamicProfileOptionTests
{
    [Test]
    [Arguments("clickhouse", "omitted")]
    [Arguments("clickhouse", "selected")]
    [Arguments("clickhouse", "cleared")]
    [Arguments("vertica", "omitted")]
    [Arguments("vertica", "selected")]
    [Arguments("vertica", "cleared")]
    [Arguments("azure", "omitted")]
    [Arguments("azure", "selected")]
    [Arguments("azure", "cleared")]
    [Arguments("milvus", "omitted")]
    [Arguments("milvus", "selected")]
    [Arguments("milvus", "cleared")]
    [Arguments("ibm", "omitted")]
    [Arguments("ibm", "selected")]
    [Arguments("ibm", "cleared")]
    public async Task GatewayAndPasswordFieldsPreserveOmissionSelectionAndClearing(string kind, string mode)
    {
        using var gateway = new NativeGatewayOptions(gatewayId: mode == "selected" ? "gateway" : null,
            gatewayPoolId: mode == "selected" ? "pool" : null, new() { GatewayId = mode == "cleared", GatewayPoolId = mode == "cleared" });
        using var password = mode == "selected" ? new NativePasswordRequirements(length: 24, lowercase: 4, uppercase: 4, digits: 4, symbols: 4, "") : null;
        using InfisicalDynamicProfile profile = kind switch
        {
            "clickhouse" => new NativeClickhouseDefinitionProfile("db.test", 8123, username: "user", password: "password",
                database: "db", creation: "", revocation: "", gateway: gateway, passwordRequirements: password),
            "vertica" => new NativeVerticaDefinitionProfile("db.test", 5433, username: "user", password: "password",
                database: "db", creation: "", revocation: "", gateway, password),
            "azure" => new NativeAzureSqlDefinitionProfile("db.test", 1433, username: "user", password: "password",
                database: "db", creation: "", masterCreation: "", revocation: "", gateway: gateway, passwordRequirements: password,
                sslEnabled: mode == "selected" ? false : null),
            "milvus" => new NativeMilvusDefinitionProfile("db.test", 19530, username: "user", password: "password", gateway: gateway),
            _ => new NativeIbmApiDefinitionProfile(apiKey: "key", applicationId: "app", clientId: "client", clientSecret: "secret",
                organizationId: "org", catalogId: "catalog", consumerOrganizationId: "consumer", instanceUrl: "https://ibm.test", gateway)
        };
        gateway.Dispose(); password?.Dispose();
        JsonElement inputs = await Create(profile);
        foreach (string field in new[] { "gatewayId", "gatewayPoolId" })
        {
            if (mode == "omitted") await Assert.That(inputs.TryGetProperty(field, out _)).IsFalse();
            else if (mode == "cleared") await Assert.That(inputs.GetProperty(field).ValueKind).IsEqualTo(JsonValueKind.Null);
            else await Assert.That(inputs.GetProperty(field).GetString()).IsEqualTo(field == "gatewayId" ? "gateway" : "pool");
        }
        if (kind is "clickhouse" or "vertica" or "azure")
        {
            if (mode == "selected")
            {
                JsonElement requirements = inputs.GetProperty("passwordRequirements");
                await Assert.That(requirements.GetProperty("length").GetInt32()).IsEqualTo(24);
                foreach (string field in new[] { "lowercase", "uppercase", "digits", "symbols" })
                    await Assert.That(requirements.GetProperty("required").GetProperty(field).GetInt32()).IsEqualTo(4);
                await Assert.That(requirements.GetProperty("allowedSymbols").GetString()).IsEqualTo("");
            }
            else await Assert.That(inputs.TryGetProperty("passwordRequirements", out _)).IsFalse();
        }
        if (kind == "azure")
        {
            if (mode == "selected") await Assert.That(inputs.GetProperty("sslEnabled").GetBoolean()).IsFalse();
            else await Assert.That(inputs.TryGetProperty("sslEnabled", out _)).IsFalse();
        }
        await Assert.That(inputs.TryGetProperty("sslRejectUnauthorized", out _)).IsFalse();
    }

    [Test]
    [Arguments("access-key")]
    [Arguments("assume-role")]
    [Arguments("irsa")]
    public async Task AwsPoliciesGroupsAndTagsUseExactStringAndArrayContracts(string method)
    {
        string secret = DynamicWireFixture.Material();
        using var tag = new NativeAwsTag(key: secret, value: "");
        using var absentTag = new NativeAwsTag("absent");
        NativeAwsTag[] tags = [tag, absentTag];
        using var options = new NativeAwsIamOptions(awsPath: "", permissionBoundaryPolicyArn: secret, policyArns: secret, policyDocument: secret, userGroups: "",
            tags, sessionPolicyArns: method == "assume-role" ? secret : null, sessionPolicyDocument: method == "assume-role" ? "" : null);
        using NativeAwsIamDefinitionProfile profile = method switch
        {
            "access-key" => new(accessKey: secret, secretAccessKey: secret, region: "region", options: options),
            "assume-role" => NativeAwsIamDefinitionProfile.ForAssumeRole(roleArn: "role", region: "region", options: options),
            _ => NativeAwsIamDefinitionProfile.ForIrsa("region", options: options)
        };
        tag.Dispose(); absentTag.Dispose(); options.Dispose(); tags[0] = absentTag;
        await Assert.That(JsonSerializer.Serialize(options)).IsEqualTo("{}");
        JsonElement inputs = await Create(profile);
        foreach (string field in new[] { "permissionBoundaryPolicyArn", "policyArns", "policyDocument" })
            await Assert.That(inputs.GetProperty(field).GetString() == secret).IsTrue();
        await Assert.That(inputs.GetProperty("awsPath").GetString()).IsEqualTo("");
        await Assert.That(inputs.GetProperty("userGroups").GetString()).IsEqualTo("");
        await Assert.That(inputs.GetProperty("tags")[0].GetProperty("key").GetString() == secret).IsTrue();
        await Assert.That(inputs.GetProperty("tags")[0].GetProperty("value").GetString()).IsEqualTo("");
        await Assert.That(inputs.GetProperty("tags")[1].TryGetProperty("value", out _)).IsFalse();
        if (method == "assume-role")
        {
            await Assert.That(inputs.GetProperty("sessionPolicyArns").GetString() == secret).IsTrue();
            await Assert.That(inputs.GetProperty("sessionPolicyDocument").GetString()).IsEqualTo("");
        }
        else
        {
            await Assert.That(inputs.TryGetProperty("sessionPolicyArns", out _)).IsFalse();
            await Assert.That(inputs.TryGetProperty("sessionPolicyDocument", out _)).IsFalse();
        }
    }

    [Test]
    [Arguments("elastic-ca")]
    [Arguments("mongo-null")]
    [Arguments("kube-dynamic")]
    [Arguments("kube-static")]
    [Arguments("milvus-privileges")]
    [Arguments("couch-text")]
    [Arguments("couch-structured")]
    [Arguments("couch-empty")]
    [Arguments("ssh-rsa2048")]
    [Arguments("ssh-rsa4096")]
    [Arguments("ssh-p256")]
    [Arguments("ssh-p384")]
    [Arguments("ssh-ed25519")]
    [Arguments("tailscale-auth")]
    [Arguments("tailscale-federated-api")]
    [Arguments("tailscale-federated-oauth")]
    [Arguments("tailscale-oauth-api")]
    [Arguments("tailscale-oauth-oauth")]
    [Arguments("oauth-extra")]
    public async Task TypedOptionalAlternativesAreCopiedAndWrittenAtPublicRequestSeam(string kind)
    {
        string secret = DynamicWireFixture.Material();
        using var gateway = new NativeGatewayOptions(clear: new() { GatewayId = true, GatewayPoolId = true });
        using var privilege = new NativeMilvusPrivilege(objectType: secret, privilege: secret, objectName: secret, dbName: secret);
        using var minimalPrivilege = new NativeMilvusPrivilege(objectType: "Global", privilege: "All");
        using var scope = new NativeCouchbaseScope(secret, [secret]);
        using var bucket = new NativeCouchbaseBucket(secret, [scope]);
        using var minimalBucket = new NativeCouchbaseBucket("minimal");
        using var buckets = kind == "couch-text" ? NativeCouchbaseBuckets.FromText(secret) :
            NativeCouchbaseBuckets.FromBuckets(kind == "couch-empty" ? [] : [bucket, minimalBucket]);
        using var tailscale = new NativeTailscaleOptions(secret, [], description: "",
            audience: kind.StartsWith("tailscale-federated", StringComparison.Ordinal) ? "" : null,
            kind == "tailscale-auth" ? new() { Reusable = false, Preauthorized = false } : default);
        using var parameter = new NativeOauthExtraParameter(key: secret, value: secret);
        using var password = new NativePasswordRequirements(length: 16, lowercase: 2, uppercase: 2, digits: 2, symbols: 2, "");
        var algorithms = new Dictionary<string, (NativeSshKeyAlgorithm Algorithm, string Wire)>
        {
            ["ssh-rsa2048"] = (NativeSshKeyAlgorithm.Rsa2048, "RSA_2048"),
            ["ssh-rsa4096"] = (NativeSshKeyAlgorithm.Rsa4096, "RSA_4096"),
            ["ssh-p256"] = (NativeSshKeyAlgorithm.EcPrime256v1, "EC_prime256v1"),
            ["ssh-p384"] = (NativeSshKeyAlgorithm.EcSecp384r1, "EC_secp384r1"),
            ["ssh-ed25519"] = (NativeSshKeyAlgorithm.Ed25519, "ED25519")
        };
        using InfisicalDynamicProfile profile = kind switch
        {
            "elastic-ca" => NativeElasticsearchDefinitionProfile.ForApiKey("db.test", 9200, apiKeyId: secret, apiKey: secret, ["role"], secret),
            "mongo-null" => new NativeMongoDefinitionProfile(host: "db.test", username: secret, password: secret, database: "db", ["role"], clear: new() { Port = true, Ca = true }),
            "kube-dynamic" => new NativeKubernetesDefinitionProfile(nameSpace: "namespace", role: "role", NativeKubernetesRoleScope.Namespace, [],
                authentication: NativeKubernetesAuthentication.Gateway, gateway: gateway, sslEnabled: false),
            "kube-static" => NativeKubernetesDefinitionProfile.ForStaticAccount(nameSpace: "namespace", serviceAccountName: "account", [],
                authentication: NativeKubernetesAuthentication.Gateway, gateway: gateway, sslEnabled: false),
            "milvus-privileges" => new NativeMilvusDefinitionProfile("db.test", 19530, username: secret, password: secret,
                privileges: [privilege, minimalPrivilege]),
            "couch-text" or "couch-structured" or "couch-empty" => new NativeCouchbaseDefinitionProfile(
                url: "https://couchbase.test", apiKey: secret, organizationId: "org", projectId: "project", clusterId: "cluster", ["role"], buckets,
                password),
            "tailscale-auth" => NativeTailscaleDefinitionProfile.ForOAuthAuthority(clientId: "client", clientSecret: secret, tailscale),
            "tailscale-federated-api" => NativeTailscaleDefinitionProfile.ForFederatedApiKey(apiKey: secret, issuer: "issuer", subject: "subject", ["scope"], tailscale),
            "tailscale-federated-oauth" => NativeTailscaleDefinitionProfile.ForFederatedOAuth(clientId: "client", clientSecret: secret, issuer: "issuer", subject: "subject", ["scope"], tailscale),
            "tailscale-oauth-api" => NativeTailscaleDefinitionProfile.ForOAuthKeyApiKey(secret, ["scope"], tailscale),
            "tailscale-oauth-oauth" => NativeTailscaleDefinitionProfile.ForOAuthKeyOAuth(clientId: "client", clientSecret: secret, ["scope"], tailscale),
            "oauth-extra" => new NativeOauthDefinitionProfile(clientId: "client", clientSecret: secret, NativeOauthClientAuthentication.Post,
                tokenUrl: "https://oauth.test/token", revocationUrl: "https://oauth.test/revoke", extraParameters: [parameter]),
            _ => new NativeSshDefinitionProfile(["principal"], keyAlgorithm: algorithms[kind].Algorithm, caKeyAlgorithm: algorithms[kind].Algorithm)
        };
        gateway.Dispose(); privilege.Dispose(); minimalPrivilege.Dispose(); scope.Dispose(); bucket.Dispose();
        minimalBucket.Dispose(); buckets.Dispose(); tailscale.Dispose(); parameter.Dispose(); password.Dispose();
        await Assert.That(JsonSerializer.Serialize(profile).Contains(secret, StringComparison.Ordinal)).IsFalse();
        JsonElement inputs = await Create(profile);
        switch (kind)
        {
            case "elastic-ca":
                await Assert.That(inputs.GetProperty("ca").GetString() == secret).IsTrue();
                break;
            case "mongo-null":
                await Assert.That(inputs.GetProperty("port").ValueKind).IsEqualTo(JsonValueKind.Null);
                await Assert.That(inputs.GetProperty("ca").ValueKind).IsEqualTo(JsonValueKind.Null);
                break;
            case "kube-dynamic":
            case "kube-static":
                await Assert.That(inputs.GetProperty("authMethod").GetString()).IsEqualTo("gateway");
                await Assert.That(inputs.GetProperty("sslEnabled").GetBoolean()).IsFalse();
                await Assert.That(inputs.GetProperty("gatewayId").ValueKind).IsEqualTo(JsonValueKind.Null);
                await Assert.That(inputs.GetProperty("gatewayPoolId").ValueKind).IsEqualTo(JsonValueKind.Null);
                await Assert.That(inputs.TryGetProperty("url", out _)).IsFalse();
                await Assert.That(inputs.TryGetProperty("clusterToken", out _)).IsFalse();
                await Assert.That(inputs.GetProperty("sslRejectUnauthorized").GetBoolean()).IsTrue();
                break;
            case "milvus-privileges":
                foreach (string field in new[] { "objectType", "objectName", "privilege", "dbName" })
                    await Assert.That(inputs.GetProperty("privileges")[0].GetProperty(field).GetString() == secret).IsTrue();
                await Assert.That(inputs.GetProperty("privileges")[1].TryGetProperty("objectName", out _)).IsFalse();
                await Assert.That(inputs.GetProperty("privileges")[1].TryGetProperty("dbName", out _)).IsFalse();
                break;
            case "couch-text":
                await Assert.That(inputs.GetProperty("buckets").GetString() == secret).IsTrue();
                await Assert.That(inputs.GetProperty("passwordRequirements").GetProperty("length").GetInt32()).IsEqualTo(16);
                break;
            case "couch-structured":
                JsonElement first = inputs.GetProperty("buckets")[0];
                await Assert.That(first.GetProperty("name").GetString() == secret).IsTrue();
                await Assert.That(first.GetProperty("scopes")[0].GetProperty("name").GetString() == secret).IsTrue();
                await Assert.That(first.GetProperty("scopes")[0].GetProperty("collections")[0].GetString() == secret).IsTrue();
                await Assert.That(inputs.GetProperty("buckets")[1].TryGetProperty("scopes", out _)).IsFalse();
                break;
            case "couch-empty":
                await Assert.That(inputs.GetProperty("buckets").GetArrayLength()).IsEqualTo(0);
                break;
            case "oauth-extra":
                await Assert.That(inputs.GetProperty("extraParams")[0].GetProperty("key").GetString() == secret).IsTrue();
                await Assert.That(inputs.GetProperty("extraParams")[0].GetProperty("value").GetString() == secret).IsTrue();
                break;
            default:
                if (algorithms.TryGetValue(kind, out var algorithm))
                {
                    await Assert.That(inputs.GetProperty("keyAlgorithm").GetString()).IsEqualTo(algorithm.Wire);
                    await Assert.That(inputs.GetProperty("caKeyAlgorithm").GetString()).IsEqualTo(algorithm.Wire);
                }
                else
                {
                    await Assert.That(inputs.GetProperty("tailnet").GetString() == secret).IsTrue();
                    await Assert.That(inputs.GetProperty("tags").GetArrayLength()).IsEqualTo(0);
                    await Assert.That(inputs.GetProperty("description").GetString()).IsEqualTo("");
                    if (kind == "tailscale-auth")
                    {
                        await Assert.That(inputs.GetProperty("reusable").GetBoolean()).IsFalse();
                        await Assert.That(inputs.GetProperty("preauthorized").GetBoolean()).IsFalse();
                    }
                    else
                    {
                        await Assert.That(inputs.TryGetProperty("reusable", out _)).IsFalse();
                        await Assert.That(inputs.TryGetProperty("preauthorized", out _)).IsFalse();
                    }
                    if (kind.StartsWith("tailscale-federated", StringComparison.Ordinal))
                        await Assert.That(inputs.GetProperty("audience").GetString()).IsEqualTo("");
                    else await Assert.That(inputs.TryGetProperty("audience", out _)).IsFalse();
                }
                break;
        }
    }

    [Test]
    [Arguments("gateway-id")]
    [Arguments("gateway-pool")]
    [Arguments("mongo-port")]
    [Arguments("mongo-ca")]
    [Arguments("aws-key-session")]
    [Arguments("aws-irsa-session")]
    [Arguments("tailscale-auth-audience")]
    [Arguments("tailscale-oauth-audience")]
    [Arguments("tailscale-oauth-flags")]
    [Arguments("tailscale-federated-flags")]
    [Arguments("ssh-key")]
    [Arguments("ssh-ca")]
    [Arguments("kube-auth")]
    [Arguments("couch-length-low")]
    [Arguments("couch-length-high")]
    [Arguments("couch-count")]
    [Arguments("oauth-count")]
    [Arguments("oauth-key")]
    [Arguments("oauth-value")]
    [Arguments("oauth-key-length")]
    [Arguments("oauth-value-length")]
    [Arguments("tag-key")]
    [Arguments("tag-value-length")]
    [Arguments("milvus-object")]
    [Arguments("milvus-database")]
    [Arguments("bucket-count")]
    [Arguments("collection-empty")]
    [Arguments("tailnet-empty")]
    [Arguments("description-length")]
    public async Task UnsupportedVariantsAndInvalidBoundsFailWithoutDispatch(string kind)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        var receipt = new InfisicalDynamicMutationReceipt(client.Definition("invalid"), InfisicalDynamicOperation.CreateDefinition);
        using var session = new NativeAwsIamOptions(sessionPolicyDocument: "");
        using var audience = new NativeTailscaleOptions(audience: "");
        using var flags = new NativeTailscaleOptions(settings: new() { Reusable = false });
        using var parameter = new NativeOauthExtraParameter(key: "key", value: "value");
        using var bucket = new NativeCouchbaseBucket("bucket");
        using var password = kind == "couch-length-low" ? new NativePasswordRequirements(length: 7, lowercase: 1, uppercase: 1, digits: 1, symbols: 1) :
            kind == "couch-length-high" ? new NativePasswordRequirements(length: 129, lowercase: 1, uppercase: 1, digits: 1, symbols: 1) :
            new NativePasswordRequirements(length: 16, lowercase: 0, uppercase: 1, digits: 1, symbols: 1);
        Action construct = kind switch
        {
            "gateway-id" => () => _ = new NativeGatewayOptions(gatewayId: "", clear: new() { GatewayId = true }),
            "gateway-pool" => () => _ = new NativeGatewayOptions(gatewayPoolId: "", clear: new() { GatewayPoolId = true }),
            "mongo-port" => () => _ = new NativeMongoDefinitionProfile(host: "db", username: "u", password: "p", database: "db", ["role"], port: 1, clear: new() { Port = true }),
            "mongo-ca" => () => _ = new NativeMongoDefinitionProfile(host: "db", username: "u", password: "p", database: "db", ["role"], ca: "", clear: new() { Ca = true }),
            "aws-key-session" => () => _ = new NativeAwsIamDefinitionProfile(accessKey: "key", secretAccessKey: "secret", region: "region", options: session),
            "aws-irsa-session" => () => _ = NativeAwsIamDefinitionProfile.ForIrsa("region", options: session),
            "tailscale-auth-audience" => () => _ = NativeTailscaleDefinitionProfile.ForOAuthAuthority(clientId: "client", clientSecret: "secret", audience),
            "tailscale-oauth-audience" => () => _ = NativeTailscaleDefinitionProfile.ForOAuthKeyApiKey("key", ["scope"], audience),
            "tailscale-oauth-flags" => () => _ = NativeTailscaleDefinitionProfile.ForOAuthKeyOAuth(clientId: "client", clientSecret: "secret", ["scope"], flags),
            "tailscale-federated-flags" => () => _ = NativeTailscaleDefinitionProfile.ForFederatedApiKey(apiKey: "key", issuer: "issuer", subject: "subject", ["scope"], flags),
            "ssh-key" => () => _ = new NativeSshDefinitionProfile(["principal"], (NativeSshKeyAlgorithm)99),
            "ssh-ca" => () => _ = new NativeSshDefinitionProfile(["principal"], caKeyAlgorithm: (NativeSshKeyAlgorithm)99),
            "kube-auth" => () => _ = new NativeKubernetesDefinitionProfile(nameSpace: "ns", role: "role", NativeKubernetesRoleScope.Cluster, [],
                authentication: (NativeKubernetesAuthentication)99),
            "couch-length-low" or "couch-length-high" or "couch-count" => () => _ = new NativeCouchbaseDefinitionProfile(
                url: "https://couch.test", apiKey: "key", organizationId: "org", projectId: "project", clusterId: "cluster", ["role"], passwordRequirements: password),
            "oauth-count" => () => _ = new NativeOauthDefinitionProfile(clientId: "client", clientSecret: "secret", NativeOauthClientAuthentication.Basic,
                tokenUrl: "https://oauth.test", revocationUrl: "https://oauth.test", extraParameters: Enumerable.Repeat(parameter, 21).ToArray()),
            "oauth-key" => () => _ = new NativeOauthExtraParameter(key: "", value: "value"),
            "oauth-value" => () => _ = new NativeOauthExtraParameter(key: "key", value: ""),
            "oauth-key-length" => () => _ = new NativeOauthExtraParameter(key: new string('x', 129), value: "value"),
            "oauth-value-length" => () => _ = new NativeOauthExtraParameter(key: "key", value: new string('x', 2049)),
            "tag-key" => () => _ = new NativeAwsTag(""),
            "tag-value-length" => () => _ = new NativeAwsTag(key: "key", value: new string('x', 1021)),
            "milvus-object" => () => _ = new NativeMilvusPrivilege(objectType: "", privilege: "privilege"),
            "milvus-database" => () => _ = new NativeMilvusPrivilege(objectType: "object", privilege: "privilege", dbName: ""),
            "bucket-count" => () => _ = NativeCouchbaseBuckets.FromBuckets(Enumerable.Repeat(bucket, 129).ToArray()),
            "collection-empty" => () => _ = new NativeCouchbaseScope("scope", [""]),
            "tailnet-empty" => () => _ = new NativeTailscaleOptions(tailnet: ""),
            _ => () => _ = new NativeTailscaleOptions(description: new string('x', 51))
        };
        await Assert.That(construct).Throws<ArgumentException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.DefinitionCount).IsEqualTo(0);
    }

    [Test]
    public async Task DisposedOptionsRejectNewOwnersButIndependentProfilesRemainUsable()
    {
        string secret = DynamicWireFixture.Material();
        using var tag = new NativeAwsTag(key: secret, value: secret);
        using var options = new NativeAwsIamOptions(tags: [tag]);
        using var first = new NativeAwsIamDefinitionProfile(accessKey: "key", secretAccessKey: "secret", region: "region", options: options);
        using var second = new NativeAwsIamDefinitionProfile(accessKey: "key", secretAccessKey: "secret", region: "region", options: options);
        tag.Dispose(); options.Dispose(); first.Dispose();
        JsonElement inputs = await Create(second);
        await Assert.That(inputs.GetProperty("tags")[0].GetProperty("key").GetString() == secret).IsTrue();
        await Assert.That(() => new NativeAwsIamOptions(tags: [tag])).Throws<ObjectDisposedException>();
        await Assert.That(() => new NativeAwsIamDefinitionProfile(accessKey: "key", secretAccessKey: "secret", region: "region", options: options))
            .Throws<ObjectDisposedException>();
        using var policy = new NativePasswordRequirements(length: 16, lowercase: 1, uppercase: 1, digits: 1, symbols: 1, secret);
        using var sql = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, "db.test", 5432, username: "user", password: "password",
            database: "db", creationStatement: "", revocationStatement: "", passwordRequirements: policy);
        policy.Dispose();
        await Assert.That((await Create(sql)).GetProperty("passwordRequirements").GetProperty("allowedSymbols").GetString() == secret).IsTrue();
        await Assert.That(() => policy.AllowedSymbols).Throws<ObjectDisposedException>();
        await Assert.That(() => new NativeClickhouseDefinitionProfile("db", 8123, username: "u", password: "p", database: "db", creation: "", revocation: "",
            passwordRequirements: policy)).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task EmptyOptionalArraysAndNestedOmissionRemainDistinctFromAbsentFields()
    {
        using var tag = new NativeAwsTag(key: new string('x', 255), value: new string('v', 1020));
        using var emptyAws = new NativeAwsIamOptions(tags: []);
        using var maxAws = new NativeAwsIamOptions(tags: [tag]);
        using var aws = NativeAwsIamDefinitionProfile.ForIrsa("region", options: emptyAws);
        await Assert.That((await Create(aws)).GetProperty("tags").GetArrayLength()).IsEqualTo(0);
        using var awsBound = new NativeAwsIamDefinitionProfile(accessKey: "key", secretAccessKey: "secret", region: "region", options: maxAws);
        await Assert.That((await Create(awsBound)).GetProperty("tags")[0].GetProperty("key").GetString()!.Length).IsEqualTo(255);
        using var oauth = new NativeOauthDefinitionProfile(clientId: "client", clientSecret: "secret", NativeOauthClientAuthentication.Basic,
            tokenUrl: "https://oauth.test", revocationUrl: "https://oauth.test", extraParameters: []);
        await Assert.That((await Create(oauth)).GetProperty("extraParams").GetArrayLength()).IsEqualTo(0);
        using var milvus = new NativeMilvusDefinitionProfile("db", 19530, username: "u", password: "p", privileges: []);
        await Assert.That((await Create(milvus)).GetProperty("privileges").GetArrayLength()).IsEqualTo(0);
        using var emptyScope = new NativeCouchbaseScope("empty", []);
        using var absentScope = new NativeCouchbaseScope("absent");
        using var scopedBucket = new NativeCouchbaseBucket("scoped", [emptyScope, absentScope]);
        using var emptyBucket = new NativeCouchbaseBucket("empty", []);
        using var buckets = NativeCouchbaseBuckets.FromBuckets([scopedBucket, emptyBucket]);
        using var couch = new NativeCouchbaseDefinitionProfile(url: "https://couch.test", apiKey: "key", organizationId: "org", projectId: "project", clusterId: "cluster", ["role"], buckets);
        JsonElement inputs = await Create(couch);
        await Assert.That(inputs.GetProperty("buckets")[0].GetProperty("scopes")[0].GetProperty("collections").GetArrayLength()).IsEqualTo(0);
        await Assert.That(inputs.GetProperty("buckets")[0].GetProperty("scopes")[1].TryGetProperty("collections", out _)).IsFalse();
        await Assert.That(inputs.GetProperty("buckets")[1].GetProperty("scopes").GetArrayLength()).IsEqualTo(0);
    }

    [Test]
    public async Task TypedOptionsUseSameDefinitionUpdateSeamAndDisposedProfilesDoNotDispatch()
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        using var first = new NativeMongoDefinitionProfile(host: "db", username: "u", password: "p", database: "db", ["role"], port: 27017, ca: "ca");
        var target = client.Definition("mongo-options");
        var create = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var definition = (await client.CreateDefinitionAsync(target, first, defaultTtl: new(TimeSpan.FromMinutes(1)), null, create)).Value;
        using var cleared = new NativeMongoDefinitionProfile(host: "db", username: "u", password: "p", database: "db", ["role"], clear: new() { Port = true, Ca = true });
        var update = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.UpdateDefinition);
        await Assert.That((await client.UpdateDefinitionAsync(definition, new(inputs: cleared), update)).IsSuccess).IsTrue();
        await Assert.That(update.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.Inputs(target.Name).GetProperty("ca").ValueKind).IsEqualTo(JsonValueKind.Null);
        await Assert.That(wire.Inputs(target.Name).GetProperty("port").ValueKind).IsEqualTo(JsonValueKind.Null);
        cleared.Dispose();
        var disposed = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.UpdateDefinition);
        await Assert.That(async () => await client.UpdateDefinitionAsync(definition, new(inputs: cleared), disposed))
            .Throws<ObjectDisposedException>();
        await Assert.That(disposed.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }

    private static async Task<JsonElement> Create(InfisicalDynamicProfile profile)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        InfisicalDynamicTarget target = client.Definition("profile-options");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        await Assert.That((await client.CreateDefinitionAsync(target, profile,
            defaultTtl: new(TimeSpan.FromMinutes(1)), null, receipt)).IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
        return wire.Inputs(target.Name).Clone();
    }

    [Test]
    [Arguments("dynamic")]
    [Arguments("static")]
    [Arguments("oauth")]
    [Arguments("couchbase")]
    [Arguments("ibm")]
    public async Task ApprovedPrivateEndpointIsCopiedButTrustSelectionIsNot(string kind)
    {
        var origin = new Uri("https://10.0.0.1:6443");
        string endpoint = origin + "native/path";
        using InfisicalDynamicProfile profile = kind switch
        {
            "dynamic" => new NativeKubernetesDefinitionProfile(nameSpace: "ns", role: "role", NativeKubernetesRoleScope.Cluster, [],
                url: endpoint, trustedEndpointOrigin: origin),
            "static" => NativeKubernetesDefinitionProfile.ForStaticAccount(nameSpace: "ns", serviceAccountName: "account", [],
                url: endpoint, trustedEndpointOrigin: origin),
            "oauth" => new NativeOauthDefinitionProfile(clientId: "client", clientSecret: "test", NativeOauthClientAuthentication.Basic,
                tokenUrl: "https://oauth.test/token", revocationUrl: endpoint, trustedEndpointOrigin: origin),
            "ibm" => new NativeIbmApiDefinitionProfile(apiKey: "key", applicationId: "app", clientId: "id", clientSecret: "test", organizationId: "org", catalogId: "catalog", consumerOrganizationId: "consumer",
                instanceUrl: endpoint, trustedEndpointOrigin: origin),
            _ => new NativeCouchbaseDefinitionProfile(url: endpoint, apiKey: "test", organizationId: "org", projectId: "project", clusterId: "cluster", ["role"],
                trustedEndpointOrigin: origin)
        };
        var inputs = await Create(profile);
        string field = kind switch { "oauth" => "revocationUrl", "ibm" => "instanceUrl", _ => "url" };
        await Assert.That(inputs.GetProperty(field).GetString()).IsEqualTo(endpoint);
        await Assert.That(inputs.TryGetProperty("trustedEndpointOrigin", out _)).IsFalse();
        if (kind == "oauth")
            await Assert.That(inputs.GetProperty("tokenUrl").GetString()).IsEqualTo("https://oauth.test/token");
    }

    [Test]
    public async Task TotpProvisioningTextIsCopiedUnchangedWithoutPublicExposure()
    {
        string material = DynamicWireFixture.Material();
        string value = "otpauth://totp/Fixture%3Alabel?issuer=Fixture&secret=" + material;
        using var profile = new NativeTotpDefinitionProfile(value);
        var inputs = await Create(profile);
        await Assert.That(inputs.GetProperty("url").GetString() == value).IsTrue();
        await Assert.That(JsonSerializer.Serialize(profile).Contains(material, StringComparison.Ordinal)).IsFalse();
        await Assert.That(profile.ToString()!.Contains(material, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task KubernetesPublicOptionalUrlAndTokenCanBeOmitted(bool staticAccount)
    {
        using var wire = new DynamicWireFixture();
        await using var clientConnection = wire.Connection();
        await using InfisicalDynamicClient client = new InfisicalDynamicClient(clientConnection, wire.Scope);
        using NativeKubernetesDefinitionProfile profile = staticAccount
            ? NativeKubernetesDefinitionProfile.ForStaticAccount(nameSpace: "namespace", serviceAccountName: "account", [], null!, null!)
            : new(nameSpace: "namespace", role: "role", NativeKubernetesRoleScope.Cluster, [], null!, null!);
        InfisicalDynamicTarget target = client.Definition("optional-cluster");
        var receipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        await Assert.That((await client.CreateDefinitionAsync(target, profile,
            defaultTtl: new(TimeSpan.FromMinutes(1)), null, receipt)).IsSuccess).IsTrue();
        JsonElement inputs = wire.Inputs(target.Name);
        await Assert.That(inputs.TryGetProperty("url", out _)).IsFalse();
        await Assert.That(inputs.TryGetProperty("clusterToken", out _)).IsFalse();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.LeaseCount).IsEqualTo(0);
    }
}
