using System.Text.Json;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Rotation;

internal static class RotationProjection
{
    internal static InfisicalRotationProgress Project(IWireRotationMetadata? item, string project,
        InfisicalRotationAddress? expected)
    {
        if (item is null || item.ProjectId != project || !WireUuidFormat.IsValid(item.Id) ||
            !TryProfile(item.Type, out var profile) || !HasValidMetadata(item) ||
            (expected is not null && !Matches(item, profile, expected)))
            throw new JsonException();
        try
        {
            var address = new InfisicalRotationAddress(projectId: project, environment: item.EnvironmentSlug, path: item.FolderPath, profile, item.Id);
            return new(address, item);
        }
        catch (ArgumentException) { throw new JsonException(); }
    }

    private static bool HasValidMetadata(IWireRotationMetadata item) =>
        ValidText(item.ProjectId) && ValidText(item.EnvironmentSlug) && ValidText(item.FolderPath) &&
        ValidText(item.RotationStatus) && (item.LastRotationJobId is null || ValidText(item.LastRotationJobId));

    private static bool Matches(IWireRotationMetadata item, InfisicalRotationProfile profile,
        InfisicalRotationAddress expected) =>
        item.Id == expected.RotationId && profile == expected.Profile && item.EnvironmentSlug == expected.Environment &&
        item.FolderPath == expected.Folder;

    private static bool ValidText(string text) => !string.IsNullOrWhiteSpace(text) && text.Length <= 1024 && !text.Any(char.IsControl);

    private static bool TryProfile(string wire, out InfisicalRotationProfile profile)
    {
        InfisicalRotationProfile? selected = wire switch
        {
            "auth0-client-secret" => InfisicalRotationProfile.Auth0ClientSecret,
            "aws-iam-user-secret" => InfisicalRotationProfile.AwsIamUserSecret,
            "azure-client-secret" => InfisicalRotationProfile.AzureClientSecret,
            "cloudflare-api-token" => InfisicalRotationProfile.CloudflareApiToken,
            "cloudflare-r2-access-key" => InfisicalRotationProfile.CloudflareR2AccessKey,
            "convex-access-key" => InfisicalRotationProfile.ConvexAccessKey,
            "databricks-service-principal-secret" => InfisicalRotationProfile.DatabricksServicePrincipalSecret,
            "datadog-api-key" => InfisicalRotationProfile.DatadogApiKey,
            "datadog-application-key-secret" => InfisicalRotationProfile.DatadogApplicationKeySecret,
            "dbt-service-token" => InfisicalRotationProfile.DbtServiceToken,
            "fireworks-api-key" => InfisicalRotationProfile.FireworksApiKey,
            "gcp-service-account-key" => InfisicalRotationProfile.GcpServiceAccountKey,
            "hp-ilo-local-account" => InfisicalRotationProfile.HpIloLocalAccount,
            "ldap-password" => InfisicalRotationProfile.LdapPassword,
            "litellm-api-key" => InfisicalRotationProfile.LitellmApiKey,
            "mongodb-credentials" => InfisicalRotationProfile.MongodbCredentials,
            "mssql-credentials" => InfisicalRotationProfile.MssqlCredentials,
            "mysql-credentials" => InfisicalRotationProfile.MysqlCredentials,
            "okta-client-secret" => InfisicalRotationProfile.OktaClientSecret,
            "open-router-api-key" => InfisicalRotationProfile.OpenRouterApiKey,
            "openai-service-account" => InfisicalRotationProfile.OpenaiServiceAccount,
            "oracledb-credentials" => InfisicalRotationProfile.OracledbCredentials,
            "postgres-credentials" => InfisicalRotationProfile.PostgresCredentials,
            "redis-credentials" => InfisicalRotationProfile.RedisCredentials,
            "salesforce-oauth-credentials" => InfisicalRotationProfile.SalesforceOauthCredentials,
            "snowflake-user-key-pair" => InfisicalRotationProfile.SnowflakeUserKeyPair,
            "stripe-api-key" => InfisicalRotationProfile.StripeApiKey,
            "supabase-api-key" => InfisicalRotationProfile.SupabaseApiKey,
            "unix-linux-local-account" => InfisicalRotationProfile.UnixLinuxLocalAccount,
            "windows-local-account" => InfisicalRotationProfile.WindowsLocalAccount,
            _ => null
        };
        profile = selected.GetValueOrDefault();
        return selected.HasValue;
    }

    internal static string WireProfile(InfisicalRotationProfile profile) => profile switch
    {
        InfisicalRotationProfile.Auth0ClientSecret => "auth0-client-secret",
        InfisicalRotationProfile.AwsIamUserSecret => "aws-iam-user-secret",
        InfisicalRotationProfile.AzureClientSecret => "azure-client-secret",
        InfisicalRotationProfile.CloudflareApiToken => "cloudflare-api-token",
        InfisicalRotationProfile.CloudflareR2AccessKey => "cloudflare-r2-access-key",
        InfisicalRotationProfile.ConvexAccessKey => "convex-access-key",
        InfisicalRotationProfile.DatabricksServicePrincipalSecret => "databricks-service-principal-secret",
        InfisicalRotationProfile.DatadogApiKey => "datadog-api-key",
        InfisicalRotationProfile.DatadogApplicationKeySecret => "datadog-application-key-secret",
        InfisicalRotationProfile.DbtServiceToken => "dbt-service-token",
        InfisicalRotationProfile.FireworksApiKey => "fireworks-api-key",
        InfisicalRotationProfile.GcpServiceAccountKey => "gcp-service-account-key",
        InfisicalRotationProfile.HpIloLocalAccount => "hp-ilo-local-account",
        InfisicalRotationProfile.LdapPassword => "ldap-password",
        InfisicalRotationProfile.LitellmApiKey => "litellm-api-key",
        InfisicalRotationProfile.MongodbCredentials => "mongodb-credentials",
        InfisicalRotationProfile.MssqlCredentials => "mssql-credentials",
        InfisicalRotationProfile.MysqlCredentials => "mysql-credentials",
        InfisicalRotationProfile.OktaClientSecret => "okta-client-secret",
        InfisicalRotationProfile.OpenRouterApiKey => "open-router-api-key",
        InfisicalRotationProfile.OpenaiServiceAccount => "openai-service-account",
        InfisicalRotationProfile.OracledbCredentials => "oracledb-credentials",
        InfisicalRotationProfile.PostgresCredentials => "postgres-credentials",
        InfisicalRotationProfile.RedisCredentials => "redis-credentials",
        InfisicalRotationProfile.SalesforceOauthCredentials => "salesforce-oauth-credentials",
        InfisicalRotationProfile.SnowflakeUserKeyPair => "snowflake-user-key-pair",
        InfisicalRotationProfile.StripeApiKey => "stripe-api-key",
        InfisicalRotationProfile.SupabaseApiKey => "supabase-api-key",
        InfisicalRotationProfile.UnixLinuxLocalAccount => "unix-linux-local-account",
        InfisicalRotationProfile.WindowsLocalAccount => "windows-local-account",
        _ => throw new ArgumentException("Invalid native rotation profile.")
    };
}
