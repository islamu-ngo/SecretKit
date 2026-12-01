namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalRotationResponseProjection
{
    internal static string WireType(InfisicalRotationProfile profile) =>
        string.Concat(profile.ToString().Select((c, i) =>
            char.IsUpper(c) && i != 0 ? "-" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));

    internal static Dictionary<string, object?> CreateBase(
        (string Id, string ProjectId, string Environment, string Folder) scope,
        (string Name, string ConnectionName, string EnvironmentName) names,
        (string Type, string App, object Parameters) profile,
        DateTimeOffset clock,
        object secretsMapping)
    {
        const string folderId = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
        const string connectionId = "ffffffff-ffff-ffff-ffff-ffffffffffff";
        return new()
        {
            ["id"] = scope.Id,
            ["name"] = names.Name,
            ["projectId"] = scope.ProjectId,
            ["type"] = profile.Type,
            ["folderId"] = folderId,
            ["connectionId"] = connectionId,
            ["connection"] = new { id = connectionId, name = names.ConnectionName, app = profile.App },
            ["environment"] = new { id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", name = names.EnvironmentName, slug = scope.Environment },
            ["folder"] = new { id = folderId, path = scope.Folder },
            ["createdAt"] = clock,
            ["updatedAt"] = clock,
            ["rotationInterval"] = 1,
            ["rotateAtUtc"] = new { hours = 0, minutes = 0 },
            ["parameters"] = profile.Parameters,
            ["secretsMapping"] = secretsMapping
        };
    }

    internal static Dictionary<string, object?> CreateControlled(
        (string Id, string ProjectId, string Environment, string Folder) scope,
        string name,
        (InfisicalRotationProfile Profile, string WireType) profile,
        DateTimeOffset clock,
        Dictionary<string, string> secretsMapping,
        bool isAutoRotationEnabled)
    {
        var (app, parameters) = ControlledConfiguration(profile.Profile);
        var projection = CreateBase(scope, (name, "controlled-connection", "Testing"),
            (profile.WireType, app, parameters), clock, secretsMapping);
        projection.Add("rotationStatus", "success");
        projection.Add("isAutoRotationEnabled", isAutoRotationEnabled);
        projection.Add("lastRotationAttemptedAt", clock);
        projection.Add("lastRotatedAt", clock);
        projection.Add("nextRotationAt", null);
        return projection;
    }

    // Synthetic response configuration is not material or backend evidence.
    private static (string App, object Parameters) ControlledConfiguration(InfisicalRotationProfile profile)
    {
        object accounts = new { username1 = "fixture-a", username2 = "fixture-b" };
        object account = new { username = "fixture-account" };
        object named = new { name = "fixture-key" };
        object client = new { clientId = "fixture-client" };
        return profile switch
        {
            InfisicalRotationProfile.PostgresCredentials => ("postgres", accounts),
            InfisicalRotationProfile.MssqlCredentials => ("mssql", accounts),
            InfisicalRotationProfile.MysqlCredentials => ("mysql", accounts),
            InfisicalRotationProfile.OracledbCredentials => ("oracledb", accounts),
            InfisicalRotationProfile.MongodbCredentials => ("mongodb", accounts),
            InfisicalRotationProfile.Auth0ClientSecret => ("auth0", client),
            InfisicalRotationProfile.AzureClientSecret =>
                ("azure-client-secrets", new { objectId = "fixture-object", clientId = "fixture-client" }),
            InfisicalRotationProfile.AwsIamUserSecret => ("aws", new { userName = "fixture-user" }),
            InfisicalRotationProfile.LdapPassword => ("ldap", new { dn = "cn=fixture" }),
            InfisicalRotationProfile.OktaClientSecret => ("okta", client),
            InfisicalRotationProfile.RedisCredentials => ("redis", new { permissionScope = "fixture-scope" }),
            InfisicalRotationProfile.DatabricksServicePrincipalSecret =>
                ("databricks", new { servicePrincipalId = "fixture-principal", clientId = "fixture-client" }),
            InfisicalRotationProfile.UnixLinuxLocalAccount => ("ssh", account),
            InfisicalRotationProfile.DbtServiceToken =>
                ("dbt", new { tokenName = "fixture-token", permissionGrants = new[] { new { permissionSet = "readonly" } } }),
            InfisicalRotationProfile.WindowsLocalAccount => ("smb", account),
            InfisicalRotationProfile.OpenRouterApiKey => ("open-router", named),
            InfisicalRotationProfile.LitellmApiKey => ("litellm", named),
            InfisicalRotationProfile.OpenaiServiceAccount => ("openai", new { projectId = "fixture-project", name = "fixture-account" }),
            InfisicalRotationProfile.HpIloLocalAccount => ("hpe-ilo", account),
            InfisicalRotationProfile.SupabaseApiKey =>
                ("supabase", new { projectRef = "fixture-project", keyType = "publishable" }),
            InfisicalRotationProfile.SalesforceOauthCredentials =>
                ("salesforce", new { appId = "fixture-app", appName = "fixture-app-name" }),
            InfisicalRotationProfile.DatadogApplicationKeySecret => ("datadog", new { serviceAccountId = "fixture-account" }),
            InfisicalRotationProfile.DatadogApiKey => ("datadog", named),
            InfisicalRotationProfile.ConvexAccessKey => ("convex", new { namePrefix = "fixture" }),
            InfisicalRotationProfile.FireworksApiKey => ("fireworks", new { serviceAccountUserId = "fixture-account" }),
            InfisicalRotationProfile.SnowflakeUserKeyPair => ("snowflake", account),
            InfisicalRotationProfile.CloudflareApiToken => ("cloudflare", new
            {
                name = "fixture-token",
                policies = new[] { new { effect = "allow", scope = "account", permissionGroupIds = new[] { "fixture-group" } } }
            }),
            InfisicalRotationProfile.CloudflareR2AccessKey =>
                ("cloudflare", new { name = "fixture-key", buckets = new[] { new { name = "fixture-bucket" } } }),
            InfisicalRotationProfile.StripeApiKey => ("stripe", new { permissions = new[] { "account_link_write" } }),
            InfisicalRotationProfile.GcpServiceAccountKey => ("gcp", new { serviceAccountEmail = "fixture@example.invalid" }),
            _ => throw new InvalidOperationException("fixture-profile")
        };
    }
}
