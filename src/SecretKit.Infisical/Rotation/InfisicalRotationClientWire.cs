using System.Net.Http.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;
using RotationResult = System.Threading.Tasks.ValueTask<SecretKit.Core.SecretOutcome<SecretKit.Infisical.InfisicalRotationProgress>>;

namespace SecretKit.Infisical.Internal.Rotation;

internal sealed class RotationDetail(InfisicalRotationClient owner, InfisicalRotationAddress address,
    SecretReference target, InfisicalRotationAction? action, InfisicalRotationReceipt? receipt, OperationBudget budget)
{
    internal RotationResult SendAsync() => address.Profile switch
    {
        InfisicalRotationProfile.Auth0ClientSecret => Auth0ClientSecret(),
        InfisicalRotationProfile.AwsIamUserSecret => AwsIamUserSecret(),
        InfisicalRotationProfile.AzureClientSecret => AzureClientSecret(),
        InfisicalRotationProfile.CloudflareApiToken => CloudflareApiToken(),
        InfisicalRotationProfile.CloudflareR2AccessKey => CloudflareR2AccessKey(),
        InfisicalRotationProfile.ConvexAccessKey => ConvexAccessKey(),
        InfisicalRotationProfile.DatabricksServicePrincipalSecret => DatabricksServicePrincipalSecret(),
        InfisicalRotationProfile.DatadogApiKey => DatadogApiKey(),
        InfisicalRotationProfile.DatadogApplicationKeySecret => DatadogApplicationKeySecret(),
        InfisicalRotationProfile.DbtServiceToken => DbtServiceToken(),
        InfisicalRotationProfile.FireworksApiKey => FireworksApiKey(),
        InfisicalRotationProfile.GcpServiceAccountKey => GcpServiceAccountKey(),
        InfisicalRotationProfile.HpIloLocalAccount => HpIloLocalAccount(),
        InfisicalRotationProfile.LdapPassword => LdapPassword(),
        InfisicalRotationProfile.LitellmApiKey => LitellmApiKey(),
        InfisicalRotationProfile.MongodbCredentials => MongodbCredentials(),
        InfisicalRotationProfile.MssqlCredentials => MssqlCredentials(),
        InfisicalRotationProfile.MysqlCredentials => MysqlCredentials(),
        InfisicalRotationProfile.OktaClientSecret => OktaClientSecret(),
        InfisicalRotationProfile.OpenRouterApiKey => OpenRouterApiKey(),
        InfisicalRotationProfile.OpenaiServiceAccount => OpenaiServiceAccount(),
        InfisicalRotationProfile.OracledbCredentials => OracledbCredentials(),
        InfisicalRotationProfile.PostgresCredentials => PostgresCredentials(),
        InfisicalRotationProfile.RedisCredentials => RedisCredentials(),
        InfisicalRotationProfile.SalesforceOauthCredentials => SalesforceOauthCredentials(),
        InfisicalRotationProfile.SnowflakeUserKeyPair => SnowflakeUserKeyPair(),
        InfisicalRotationProfile.StripeApiKey => StripeApiKey(),
        InfisicalRotationProfile.SupabaseApiKey => SupabaseApiKey(),
        InfisicalRotationProfile.UnixLinuxLocalAccount => UnixLinuxLocalAccount(),
        InfisicalRotationProfile.WindowsLocalAccount => WindowsLocalAccount(),
        _ => throw new InvalidOperationException("Unknown rotation profile.")
    };

    private delegate HttpRequestMessage UpdateRotation(string id, bool enabled);

    private RotationResult Select<TGet, TRotate, TUpdate>(
        Func<string, HttpRequestMessage> get, Func<RotationWireContext, JsonTypeInfo<TGet>> getMetadata,
        Func<string, HttpRequestMessage> rotate, Func<RotationWireContext, JsonTypeInfo<TRotate>> rotateMetadata,
        UpdateRotation update, Func<RotationWireContext, JsonTypeInfo<TUpdate>> updateMetadata)
        where TGet : class, IWireRotationResponse
        where TRotate : class, IWireRotationResponse
        where TUpdate : class, IWireRotationResponse
    {
        string id = address.RotationId;
        return action switch
        {
            null => Read(get(id), getMetadata),
            InfisicalRotationAction.RotateSecrets => Read(rotate(id), rotateMetadata),
            InfisicalRotationAction.EnableAutomaticRotation => Read(update(id, enabled: true), updateMetadata),
            InfisicalRotationAction.DisableAutomaticRotation => Read(update(id, enabled: false), updateMetadata),
            _ => throw new InvalidOperationException("Unknown rotation action.")
        };
    }

    private RotationResult Read<TWire>(HttpRequestMessage request, Func<RotationWireContext, JsonTypeInfo<TWire>> metadata)
        where TWire : class, IWireRotationResponse =>
        owner.ReadWireAsync(address, request, target, action, receipt, budget, metadata,
            wire => RotationProjection.Project(wire.Metadata, address.ProjectId, address));

    private RotationResult Auth0ClientSecret() => Select(
        RuntimeWire.GetAuth0ClientSecretRotation, static c => c.GetAuth0ClientSecretRotationResult,
        RuntimeWire.RotateAuth0ClientSecretRotation, static c => c.RotateAuth0ClientSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateAuth0ClientSecretRotation(id,
            JsonContent.Create(new UpdateAuth0ClientSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateAuth0ClientSecretRotationInput)), static c => c.UpdateAuth0ClientSecretRotationResult);

    private RotationResult AwsIamUserSecret() => Select(
        RuntimeWire.GetAWSIAMUserSecretRotation, static c => c.GetAWSIAMUserSecretRotationResult,
        RuntimeWire.RotateAWSIAMUserSecretRotation, static c => c.RotateAWSIAMUserSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateAWSIAMUserSecretRotation(id,
            JsonContent.Create(new UpdateAWSIAMUserSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateAWSIAMUserSecretRotationInput)), static c => c.UpdateAWSIAMUserSecretRotationResult);

    private RotationResult AzureClientSecret() => Select(
        RuntimeWire.GetAzureClientSecretRotation, static c => c.GetAzureClientSecretRotationResult,
        RuntimeWire.RotateAzureClientSecretRotation, static c => c.RotateAzureClientSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateAzureClientSecretRotation(id,
            JsonContent.Create(new UpdateAzureClientSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateAzureClientSecretRotationInput)), static c => c.UpdateAzureClientSecretRotationResult);

    private RotationResult CloudflareApiToken() => Select(
        RuntimeWire.GetCloudflareAPITokenRotation, static c => c.GetCloudflareAPITokenRotationResult,
        RuntimeWire.RotateCloudflareAPITokenRotation, static c => c.RotateCloudflareAPITokenRotationResult,
        static (id, enabled) => RuntimeWire.UpdateCloudflareAPITokenRotation(id,
            JsonContent.Create(new UpdateCloudflareAPITokenRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateCloudflareAPITokenRotationInput)), static c => c.UpdateCloudflareAPITokenRotationResult);

    private RotationResult CloudflareR2AccessKey() => Select(
        RuntimeWire.GetCloudflareR2AccessKeyRotation, static c => c.GetCloudflareR2AccessKeyRotationResult,
        RuntimeWire.RotateCloudflareR2AccessKeyRotation, static c => c.RotateCloudflareR2AccessKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateCloudflareR2AccessKeyRotation(id,
            JsonContent.Create(new UpdateCloudflareR2AccessKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateCloudflareR2AccessKeyRotationInput)), static c => c.UpdateCloudflareR2AccessKeyRotationResult);

    private RotationResult ConvexAccessKey() => Select(
        RuntimeWire.GetConvexAccessKeyRotation, static c => c.GetConvexAccessKeyRotationResult,
        RuntimeWire.RotateConvexAccessKeyRotation, static c => c.RotateConvexAccessKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateConvexAccessKeyRotation(id,
            JsonContent.Create(new UpdateConvexAccessKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateConvexAccessKeyRotationInput)), static c => c.UpdateConvexAccessKeyRotationResult);

    private RotationResult DatabricksServicePrincipalSecret() => Select(
        RuntimeWire.GetDatabricksServicePrincipalSecretRotation, static c => c.GetDatabricksServicePrincipalSecretRotationResult,
        RuntimeWire.RotateDatabricksServicePrincipalSecretRotation, static c => c.RotateDatabricksServicePrincipalSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateDatabricksServicePrincipalSecretRotation(id,
            JsonContent.Create(new UpdateDatabricksServicePrincipalSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateDatabricksServicePrincipalSecretRotationInput)), static c => c.UpdateDatabricksServicePrincipalSecretRotationResult);

    private RotationResult DatadogApiKey() => Select(
        RuntimeWire.GetDatadogAPIKeyRotation, static c => c.GetDatadogAPIKeyRotationResult,
        RuntimeWire.RotateDatadogAPIKeyRotation, static c => c.RotateDatadogAPIKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateDatadogAPIKeyRotation(id,
            JsonContent.Create(new UpdateDatadogAPIKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateDatadogAPIKeyRotationInput)), static c => c.UpdateDatadogAPIKeyRotationResult);

    private RotationResult DatadogApplicationKeySecret() => Select(
        RuntimeWire.GetDatadogApplicationKeyRotation, static c => c.GetDatadogApplicationKeyRotationResult,
        RuntimeWire.RotateDatadogApplicationKeyRotation, static c => c.RotateDatadogApplicationKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateDatadogApplicationKeyRotation(id,
            JsonContent.Create(new UpdateDatadogApplicationKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateDatadogApplicationKeyRotationInput)), static c => c.UpdateDatadogApplicationKeyRotationResult);

    private RotationResult DbtServiceToken() => Select(
        RuntimeWire.GetDBTServiceTokenRotation, static c => c.GetDBTServiceTokenRotationResult,
        RuntimeWire.RotateDBTServiceTokenRotation, static c => c.RotateDBTServiceTokenRotationResult,
        static (id, enabled) => RuntimeWire.UpdateDBTServiceTokenRotation(id,
            JsonContent.Create(new UpdateDBTServiceTokenRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateDBTServiceTokenRotationInput)), static c => c.UpdateDBTServiceTokenRotationResult);

    private RotationResult FireworksApiKey() => Select(
        RuntimeWire.GetFireworksSecretRotation, static c => c.GetFireworksSecretRotationResult,
        RuntimeWire.RotateFireworksSecretRotation, static c => c.RotateFireworksSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateFireworksSecretRotation(id,
            JsonContent.Create(new UpdateFireworksSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateFireworksSecretRotationInput)), static c => c.UpdateFireworksSecretRotationResult);

    private RotationResult GcpServiceAccountKey() => Select(
        RuntimeWire.GetGCPServiceAccountKeyRotation, static c => c.GetGCPServiceAccountKeyRotationResult,
        RuntimeWire.RotateGCPServiceAccountKeyRotation, static c => c.RotateGCPServiceAccountKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateGCPServiceAccountKeyRotation(id,
            JsonContent.Create(new UpdateGCPServiceAccountKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateGCPServiceAccountKeyRotationInput)), static c => c.UpdateGCPServiceAccountKeyRotationResult);

    private RotationResult HpIloLocalAccount() => Select(
        RuntimeWire.GetHPiLOLocalAccountRotation, static c => c.GetHPiLOLocalAccountRotationResult,
        RuntimeWire.RotateHPiLOLocalAccountRotation, static c => c.RotateHPiLOLocalAccountRotationResult,
        static (id, enabled) => RuntimeWire.UpdateHPiLOLocalAccountRotation(id,
            JsonContent.Create(new UpdateHPiLOLocalAccountRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateHPiLOLocalAccountRotationInput)), static c => c.UpdateHPiLOLocalAccountRotationResult);

    private RotationResult LdapPassword() => Select(
        RuntimeWire.GetLDAPPasswordRotation, static c => c.GetLDAPPasswordRotationResult,
        RuntimeWire.RotateLDAPPasswordRotation, static c => c.RotateLDAPPasswordRotationResult,
        static (id, enabled) => RuntimeWire.UpdateLDAPPasswordRotation(id,
            JsonContent.Create(new UpdateLDAPPasswordRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateLDAPPasswordRotationInput)), static c => c.UpdateLDAPPasswordRotationResult);

    private RotationResult LitellmApiKey() => Select(
        RuntimeWire.GetLiteLLMAPIKeyRotation, static c => c.GetLiteLLMAPIKeyRotationResult,
        RuntimeWire.RotateLiteLLMAPIKeyRotation, static c => c.RotateLiteLLMAPIKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateLiteLLMAPIKeyRotation(id,
            JsonContent.Create(new UpdateLiteLLMAPIKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateLiteLLMAPIKeyRotationInput)), static c => c.UpdateLiteLLMAPIKeyRotationResult);

    private RotationResult MongodbCredentials() => Select(
        RuntimeWire.GetMongoDBCredentialsRotation, static c => c.GetMongoDBCredentialsRotationResult,
        RuntimeWire.RotateMongoDBCredentialsRotation, static c => c.RotateMongoDBCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateMongoDBCredentialsRotation(id,
            JsonContent.Create(new UpdateMongoDBCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateMongoDBCredentialsRotationInput)), static c => c.UpdateMongoDBCredentialsRotationResult);

    private RotationResult MssqlCredentials() => Select(
        RuntimeWire.GetMicrosoftSQLServerCredentialsRotation, static c => c.GetMicrosoftSQLServerCredentialsRotationResult,
        RuntimeWire.RotateMicrosoftSQLServerCredentialsRotation, static c => c.RotateMicrosoftSQLServerCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateMicrosoftSQLServerCredentialsRotation(id,
            JsonContent.Create(new UpdateMicrosoftSQLServerCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateMicrosoftSQLServerCredentialsRotationInput)), static c => c.UpdateMicrosoftSQLServerCredentialsRotationResult);

    private RotationResult MysqlCredentials() => Select(
        RuntimeWire.GetMySQLCredentialsRotation, static c => c.GetMySQLCredentialsRotationResult,
        RuntimeWire.RotateMySQLCredentialsRotation, static c => c.RotateMySQLCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateMySQLCredentialsRotation(id,
            JsonContent.Create(new UpdateMySQLCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateMySQLCredentialsRotationInput)), static c => c.UpdateMySQLCredentialsRotationResult);

    private RotationResult OktaClientSecret() => Select(
        RuntimeWire.GetOktaClientSecretRotation, static c => c.GetOktaClientSecretRotationResult,
        RuntimeWire.RotateOktaClientSecretRotation, static c => c.RotateOktaClientSecretRotationResult,
        static (id, enabled) => RuntimeWire.UpdateOktaClientSecretRotation(id,
            JsonContent.Create(new UpdateOktaClientSecretRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateOktaClientSecretRotationInput)), static c => c.UpdateOktaClientSecretRotationResult);

    private RotationResult OpenRouterApiKey() => Select(
        RuntimeWire.GetOpenRouterAPIKeyRotation, static c => c.GetOpenRouterAPIKeyRotationResult,
        RuntimeWire.RotateOpenRouterAPIKeyRotation, static c => c.RotateOpenRouterAPIKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateOpenRouterAPIKeyRotation(id,
            JsonContent.Create(new UpdateOpenRouterAPIKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateOpenRouterAPIKeyRotationInput)), static c => c.UpdateOpenRouterAPIKeyRotationResult);

    private RotationResult OpenaiServiceAccount() => Select(
        RuntimeWire.GetOpenAIServiceAccountRotation, static c => c.GetOpenAIServiceAccountRotationResult,
        RuntimeWire.RotateOpenAIServiceAccountRotation, static c => c.RotateOpenAIServiceAccountRotationResult,
        static (id, enabled) => RuntimeWire.UpdateOpenAIServiceAccountRotation(id,
            JsonContent.Create(new UpdateOpenAIServiceAccountRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateOpenAIServiceAccountRotationInput)), static c => c.UpdateOpenAIServiceAccountRotationResult);

    private RotationResult OracledbCredentials() => Select(
        RuntimeWire.GetOracleDBCredentialsRotation, static c => c.GetOracleDBCredentialsRotationResult,
        RuntimeWire.RotateOracleDBCredentialsRotation, static c => c.RotateOracleDBCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateOracleDBCredentialsRotation(id,
            JsonContent.Create(new UpdateOracleDBCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateOracleDBCredentialsRotationInput)), static c => c.UpdateOracleDBCredentialsRotationResult);

    private RotationResult PostgresCredentials() => Select(
        RuntimeWire.GetPostgreSQLCredentialsRotation, static c => c.GetPostgreSQLCredentialsRotationResult,
        RuntimeWire.RotatePostgreSQLCredentialsRotation, static c => c.RotatePostgreSQLCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdatePostgreSQLCredentialsRotation(id,
            JsonContent.Create(new UpdatePostgreSQLCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdatePostgreSQLCredentialsRotationInput)), static c => c.UpdatePostgreSQLCredentialsRotationResult);

    private RotationResult RedisCredentials() => Select(
        RuntimeWire.GetRedisCredentialsRotation, static c => c.GetRedisCredentialsRotationResult,
        RuntimeWire.RotateRedisCredentialsRotation, static c => c.RotateRedisCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateRedisCredentialsRotation(id,
            JsonContent.Create(new UpdateRedisCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateRedisCredentialsRotationInput)), static c => c.UpdateRedisCredentialsRotationResult);

    private RotationResult SalesforceOauthCredentials() => Select(
        RuntimeWire.GetSalesforceOAuthCredentialsRotation, static c => c.GetSalesforceOAuthCredentialsRotationResult,
        RuntimeWire.RotateSalesforceOAuthCredentialsRotation, static c => c.RotateSalesforceOAuthCredentialsRotationResult,
        static (id, enabled) => RuntimeWire.UpdateSalesforceOAuthCredentialsRotation(id,
            JsonContent.Create(new UpdateSalesforceOAuthCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateSalesforceOAuthCredentialsRotationInput)), static c => c.UpdateSalesforceOAuthCredentialsRotationResult);

    private RotationResult SnowflakeUserKeyPair() => Select(
        RuntimeWire.GetSnowflakeUserKeyPairRotation, static c => c.GetSnowflakeUserKeyPairRotationResult,
        RuntimeWire.RotateSnowflakeUserKeyPairRotation, static c => c.RotateSnowflakeUserKeyPairRotationResult,
        static (id, enabled) => RuntimeWire.UpdateSnowflakeUserKeyPairRotation(id,
            JsonContent.Create(new UpdateSnowflakeUserKeyPairRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateSnowflakeUserKeyPairRotationInput)), static c => c.UpdateSnowflakeUserKeyPairRotationResult);

    private RotationResult StripeApiKey() => Select(
        RuntimeWire.GetStripeAPIKeyRotation, static c => c.GetStripeAPIKeyRotationResult,
        RuntimeWire.RotateStripeAPIKeyRotation, static c => c.RotateStripeAPIKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateStripeAPIKeyRotation(id,
            JsonContent.Create(new UpdateStripeAPIKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateStripeAPIKeyRotationInput)), static c => c.UpdateStripeAPIKeyRotationResult);

    private RotationResult SupabaseApiKey() => Select(
        RuntimeWire.GetSupabaseAPIKeyRotation, static c => c.GetSupabaseAPIKeyRotationResult,
        RuntimeWire.RotateSupabaseAPIKeyRotation, static c => c.RotateSupabaseAPIKeyRotationResult,
        static (id, enabled) => RuntimeWire.UpdateSupabaseAPIKeyRotation(id,
            JsonContent.Create(new UpdateSupabaseAPIKeyRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateSupabaseAPIKeyRotationInput)), static c => c.UpdateSupabaseAPIKeyRotationResult);

    private RotationResult UnixLinuxLocalAccount() => Select(
        RuntimeWire.GetUnixLinuxLocalAccountRotation, static c => c.GetUnixLinuxLocalAccountRotationResult,
        RuntimeWire.RotateUnixLinuxLocalAccountRotation, static c => c.RotateUnixLinuxLocalAccountRotationResult,
        static (id, enabled) => RuntimeWire.UpdateUnixLinuxLocalAccountRotation(id,
            JsonContent.Create(new UpdateUnixLinuxLocalAccountRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateUnixLinuxLocalAccountRotationInput)), static c => c.UpdateUnixLinuxLocalAccountRotationResult);

    private RotationResult WindowsLocalAccount() => Select(
        RuntimeWire.GetWindowsLocalAccountRotation, static c => c.GetWindowsLocalAccountRotationResult,
        RuntimeWire.RotateWindowsLocalAccountRotation, static c => c.RotateWindowsLocalAccountRotationResult,
        static (id, enabled) => RuntimeWire.UpdateWindowsLocalAccountRotation(id,
            JsonContent.Create(new UpdateWindowsLocalAccountRotationInput { IsAutoRotationEnabled = enabled },
                RotationWireContext.Default.UpdateWindowsLocalAccountRotationInput)), static c => c.UpdateWindowsLocalAccountRotationResult);
}
