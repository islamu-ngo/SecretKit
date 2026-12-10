using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

[JsonSerializable(typeof(ListSecretRotationsResult))]
[JsonSerializable(typeof(GetPostgreSQLCredentialsRotationResult))]
[JsonSerializable(typeof(UpdatePostgreSQLCredentialsRotationResult))]
[JsonSerializable(typeof(RotatePostgreSQLCredentialsRotationResult))]
[JsonSerializable(typeof(GetMicrosoftSQLServerCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateMicrosoftSQLServerCredentialsRotationResult))]
[JsonSerializable(typeof(RotateMicrosoftSQLServerCredentialsRotationResult))]
[JsonSerializable(typeof(GetMySQLCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateMySQLCredentialsRotationResult))]
[JsonSerializable(typeof(RotateMySQLCredentialsRotationResult))]
[JsonSerializable(typeof(GetOracleDBCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateOracleDBCredentialsRotationResult))]
[JsonSerializable(typeof(RotateOracleDBCredentialsRotationResult))]
[JsonSerializable(typeof(GetAuth0ClientSecretRotationResult))]
[JsonSerializable(typeof(UpdateAuth0ClientSecretRotationResult))]
[JsonSerializable(typeof(RotateAuth0ClientSecretRotationResult))]
[JsonSerializable(typeof(GetAzureClientSecretRotationResult))]
[JsonSerializable(typeof(UpdateAzureClientSecretRotationResult))]
[JsonSerializable(typeof(RotateAzureClientSecretRotationResult))]
[JsonSerializable(typeof(GetAWSIAMUserSecretRotationResult))]
[JsonSerializable(typeof(UpdateAWSIAMUserSecretRotationResult))]
[JsonSerializable(typeof(RotateAWSIAMUserSecretRotationResult))]
[JsonSerializable(typeof(GetLDAPPasswordRotationResult))]
[JsonSerializable(typeof(UpdateLDAPPasswordRotationResult))]
[JsonSerializable(typeof(RotateLDAPPasswordRotationResult))]
[JsonSerializable(typeof(GetOktaClientSecretRotationResult))]
[JsonSerializable(typeof(UpdateOktaClientSecretRotationResult))]
[JsonSerializable(typeof(RotateOktaClientSecretRotationResult))]
[JsonSerializable(typeof(GetRedisCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateRedisCredentialsRotationResult))]
[JsonSerializable(typeof(RotateRedisCredentialsRotationResult))]
[JsonSerializable(typeof(GetMongoDBCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateMongoDBCredentialsRotationResult))]
[JsonSerializable(typeof(RotateMongoDBCredentialsRotationResult))]
[JsonSerializable(typeof(GetDatabricksServicePrincipalSecretRotationResult))]
[JsonSerializable(typeof(UpdateDatabricksServicePrincipalSecretRotationResult))]
[JsonSerializable(typeof(RotateDatabricksServicePrincipalSecretRotationResult))]
[JsonSerializable(typeof(GetUnixLinuxLocalAccountRotationResult))]
[JsonSerializable(typeof(UpdateUnixLinuxLocalAccountRotationResult))]
[JsonSerializable(typeof(RotateUnixLinuxLocalAccountRotationResult))]
[JsonSerializable(typeof(GetDBTServiceTokenRotationResult))]
[JsonSerializable(typeof(UpdateDBTServiceTokenRotationResult))]
[JsonSerializable(typeof(RotateDBTServiceTokenRotationResult))]
[JsonSerializable(typeof(GetWindowsLocalAccountRotationResult))]
[JsonSerializable(typeof(UpdateWindowsLocalAccountRotationResult))]
[JsonSerializable(typeof(RotateWindowsLocalAccountRotationResult))]
[JsonSerializable(typeof(GetOpenRouterAPIKeyRotationResult))]
[JsonSerializable(typeof(UpdateOpenRouterAPIKeyRotationResult))]
[JsonSerializable(typeof(RotateOpenRouterAPIKeyRotationResult))]
[JsonSerializable(typeof(GetLiteLLMAPIKeyRotationResult))]
[JsonSerializable(typeof(UpdateLiteLLMAPIKeyRotationResult))]
[JsonSerializable(typeof(RotateLiteLLMAPIKeyRotationResult))]
[JsonSerializable(typeof(GetOpenAIServiceAccountRotationResult))]
[JsonSerializable(typeof(UpdateOpenAIServiceAccountRotationResult))]
[JsonSerializable(typeof(RotateOpenAIServiceAccountRotationResult))]
[JsonSerializable(typeof(GetHPiLOLocalAccountRotationResult))]
[JsonSerializable(typeof(UpdateHPiLOLocalAccountRotationResult))]
[JsonSerializable(typeof(RotateHPiLOLocalAccountRotationResult))]
[JsonSerializable(typeof(GetSupabaseAPIKeyRotationResult))]
[JsonSerializable(typeof(UpdateSupabaseAPIKeyRotationResult))]
[JsonSerializable(typeof(RotateSupabaseAPIKeyRotationResult))]
[JsonSerializable(typeof(GetSalesforceOAuthCredentialsRotationResult))]
[JsonSerializable(typeof(UpdateSalesforceOAuthCredentialsRotationResult))]
[JsonSerializable(typeof(RotateSalesforceOAuthCredentialsRotationResult))]
[JsonSerializable(typeof(GetDatadogApplicationKeyRotationResult))]
[JsonSerializable(typeof(UpdateDatadogApplicationKeyRotationResult))]
[JsonSerializable(typeof(RotateDatadogApplicationKeyRotationResult))]
[JsonSerializable(typeof(GetDatadogAPIKeyRotationResult))]
[JsonSerializable(typeof(UpdateDatadogAPIKeyRotationResult))]
[JsonSerializable(typeof(RotateDatadogAPIKeyRotationResult))]
[JsonSerializable(typeof(GetConvexAccessKeyRotationResult))]
[JsonSerializable(typeof(UpdateConvexAccessKeyRotationResult))]
[JsonSerializable(typeof(RotateConvexAccessKeyRotationResult))]
[JsonSerializable(typeof(GetFireworksSecretRotationResult))]
[JsonSerializable(typeof(UpdateFireworksSecretRotationResult))]
[JsonSerializable(typeof(RotateFireworksSecretRotationResult))]
[JsonSerializable(typeof(GetSnowflakeUserKeyPairRotationResult))]
[JsonSerializable(typeof(UpdateSnowflakeUserKeyPairRotationResult))]
[JsonSerializable(typeof(RotateSnowflakeUserKeyPairRotationResult))]
[JsonSerializable(typeof(GetCloudflareAPITokenRotationResult))]
[JsonSerializable(typeof(UpdateCloudflareAPITokenRotationResult))]
[JsonSerializable(typeof(RotateCloudflareAPITokenRotationResult))]
[JsonSerializable(typeof(GetCloudflareR2AccessKeyRotationResult))]
[JsonSerializable(typeof(UpdateCloudflareR2AccessKeyRotationResult))]
[JsonSerializable(typeof(RotateCloudflareR2AccessKeyRotationResult))]
[JsonSerializable(typeof(GetStripeAPIKeyRotationResult))]
[JsonSerializable(typeof(UpdateStripeAPIKeyRotationResult))]
[JsonSerializable(typeof(RotateStripeAPIKeyRotationResult))]
[JsonSerializable(typeof(GetGCPServiceAccountKeyRotationResult))]
[JsonSerializable(typeof(UpdateGCPServiceAccountKeyRotationResult))]
[JsonSerializable(typeof(RotateGCPServiceAccountKeyRotationResult))]
[JsonSerializable(typeof(UpdatePostgreSQLCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateMicrosoftSQLServerCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateMySQLCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateOracleDBCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateAuth0ClientSecretRotationInput))]
[JsonSerializable(typeof(UpdateAzureClientSecretRotationInput))]
[JsonSerializable(typeof(UpdateAWSIAMUserSecretRotationInput))]
[JsonSerializable(typeof(UpdateLDAPPasswordRotationInput))]
[JsonSerializable(typeof(UpdateOktaClientSecretRotationInput))]
[JsonSerializable(typeof(UpdateRedisCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateMongoDBCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateDatabricksServicePrincipalSecretRotationInput))]
[JsonSerializable(typeof(UpdateUnixLinuxLocalAccountRotationInput))]
[JsonSerializable(typeof(UpdateDBTServiceTokenRotationInput))]
[JsonSerializable(typeof(UpdateWindowsLocalAccountRotationInput))]
[JsonSerializable(typeof(UpdateOpenRouterAPIKeyRotationInput))]
[JsonSerializable(typeof(UpdateLiteLLMAPIKeyRotationInput))]
[JsonSerializable(typeof(UpdateOpenAIServiceAccountRotationInput))]
[JsonSerializable(typeof(UpdateHPiLOLocalAccountRotationInput))]
[JsonSerializable(typeof(UpdateSupabaseAPIKeyRotationInput))]
[JsonSerializable(typeof(UpdateSalesforceOAuthCredentialsRotationInput))]
[JsonSerializable(typeof(UpdateDatadogApplicationKeyRotationInput))]
[JsonSerializable(typeof(UpdateDatadogAPIKeyRotationInput))]
[JsonSerializable(typeof(UpdateConvexAccessKeyRotationInput))]
[JsonSerializable(typeof(UpdateFireworksSecretRotationInput))]
[JsonSerializable(typeof(UpdateSnowflakeUserKeyPairRotationInput))]
[JsonSerializable(typeof(UpdateCloudflareAPITokenRotationInput))]
[JsonSerializable(typeof(UpdateCloudflareR2AccessKeyRotationInput))]
[JsonSerializable(typeof(UpdateStripeAPIKeyRotationInput))]
[JsonSerializable(typeof(UpdateGCPServiceAccountKeyRotationInput))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal sealed partial class RotationWireContext : JsonSerializerContext;

public sealed partial class InfisicalRotationClient
{
    private ValueTask<SecretOutcome<InfisicalRotationProgress>> SendDetailAsync(InfisicalRotationAddress address,
        SecretReference target, InfisicalRotationAction? action, InfisicalRotationReceipt? receipt, OperationBudget budget)
    {
        string id = address.RotationId;
        bool enabled = action == InfisicalRotationAction.EnableAutomaticRotation;
        return (address.Profile, action) switch
        {
            (InfisicalRotationProfile.Auth0ClientSecret, null) =>
                Read(RuntimeWire.GetAuth0ClientSecretRotation(id), static c => c.GetAuth0ClientSecretRotationResult),
            (InfisicalRotationProfile.Auth0ClientSecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateAuth0ClientSecretRotation(id), static c => c.RotateAuth0ClientSecretRotationResult),
            (InfisicalRotationProfile.Auth0ClientSecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateAuth0ClientSecretRotation(id,
                    Patch(new UpdateAuth0ClientSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateAuth0ClientSecretRotationInput)), static c => c.UpdateAuth0ClientSecretRotationResult),
            (InfisicalRotationProfile.AwsIamUserSecret, null) =>
                Read(RuntimeWire.GetAWSIAMUserSecretRotation(id), static c => c.GetAWSIAMUserSecretRotationResult),
            (InfisicalRotationProfile.AwsIamUserSecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateAWSIAMUserSecretRotation(id), static c => c.RotateAWSIAMUserSecretRotationResult),
            (InfisicalRotationProfile.AwsIamUserSecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateAWSIAMUserSecretRotation(id,
                    Patch(new UpdateAWSIAMUserSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateAWSIAMUserSecretRotationInput)), static c => c.UpdateAWSIAMUserSecretRotationResult),
            (InfisicalRotationProfile.AzureClientSecret, null) =>
                Read(RuntimeWire.GetAzureClientSecretRotation(id), static c => c.GetAzureClientSecretRotationResult),
            (InfisicalRotationProfile.AzureClientSecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateAzureClientSecretRotation(id), static c => c.RotateAzureClientSecretRotationResult),
            (InfisicalRotationProfile.AzureClientSecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateAzureClientSecretRotation(id,
                    Patch(new UpdateAzureClientSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateAzureClientSecretRotationInput)), static c => c.UpdateAzureClientSecretRotationResult),
            (InfisicalRotationProfile.CloudflareApiToken, null) =>
                Read(RuntimeWire.GetCloudflareAPITokenRotation(id), static c => c.GetCloudflareAPITokenRotationResult),
            (InfisicalRotationProfile.CloudflareApiToken, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateCloudflareAPITokenRotation(id), static c => c.RotateCloudflareAPITokenRotationResult),
            (InfisicalRotationProfile.CloudflareApiToken, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateCloudflareAPITokenRotation(id,
                    Patch(new UpdateCloudflareAPITokenRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateCloudflareAPITokenRotationInput)), static c => c.UpdateCloudflareAPITokenRotationResult),
            (InfisicalRotationProfile.CloudflareR2AccessKey, null) =>
                Read(RuntimeWire.GetCloudflareR2AccessKeyRotation(id), static c => c.GetCloudflareR2AccessKeyRotationResult),
            (InfisicalRotationProfile.CloudflareR2AccessKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateCloudflareR2AccessKeyRotation(id), static c => c.RotateCloudflareR2AccessKeyRotationResult),
            (InfisicalRotationProfile.CloudflareR2AccessKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateCloudflareR2AccessKeyRotation(id,
                    Patch(new UpdateCloudflareR2AccessKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateCloudflareR2AccessKeyRotationInput)), static c => c.UpdateCloudflareR2AccessKeyRotationResult),
            (InfisicalRotationProfile.ConvexAccessKey, null) =>
                Read(RuntimeWire.GetConvexAccessKeyRotation(id), static c => c.GetConvexAccessKeyRotationResult),
            (InfisicalRotationProfile.ConvexAccessKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateConvexAccessKeyRotation(id), static c => c.RotateConvexAccessKeyRotationResult),
            (InfisicalRotationProfile.ConvexAccessKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateConvexAccessKeyRotation(id,
                    Patch(new UpdateConvexAccessKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateConvexAccessKeyRotationInput)), static c => c.UpdateConvexAccessKeyRotationResult),
            (InfisicalRotationProfile.DatabricksServicePrincipalSecret, null) =>
                Read(RuntimeWire.GetDatabricksServicePrincipalSecretRotation(id), static c => c.GetDatabricksServicePrincipalSecretRotationResult),
            (InfisicalRotationProfile.DatabricksServicePrincipalSecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateDatabricksServicePrincipalSecretRotation(id), static c => c.RotateDatabricksServicePrincipalSecretRotationResult),
            (InfisicalRotationProfile.DatabricksServicePrincipalSecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateDatabricksServicePrincipalSecretRotation(id,
                    Patch(new UpdateDatabricksServicePrincipalSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateDatabricksServicePrincipalSecretRotationInput)), static c => c.UpdateDatabricksServicePrincipalSecretRotationResult),
            (InfisicalRotationProfile.DatadogApiKey, null) =>
                Read(RuntimeWire.GetDatadogAPIKeyRotation(id), static c => c.GetDatadogAPIKeyRotationResult),
            (InfisicalRotationProfile.DatadogApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateDatadogAPIKeyRotation(id), static c => c.RotateDatadogAPIKeyRotationResult),
            (InfisicalRotationProfile.DatadogApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateDatadogAPIKeyRotation(id,
                    Patch(new UpdateDatadogAPIKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateDatadogAPIKeyRotationInput)), static c => c.UpdateDatadogAPIKeyRotationResult),
            (InfisicalRotationProfile.DatadogApplicationKeySecret, null) =>
                Read(RuntimeWire.GetDatadogApplicationKeyRotation(id), static c => c.GetDatadogApplicationKeyRotationResult),
            (InfisicalRotationProfile.DatadogApplicationKeySecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateDatadogApplicationKeyRotation(id), static c => c.RotateDatadogApplicationKeyRotationResult),
            (InfisicalRotationProfile.DatadogApplicationKeySecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateDatadogApplicationKeyRotation(id,
                    Patch(new UpdateDatadogApplicationKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateDatadogApplicationKeyRotationInput)), static c => c.UpdateDatadogApplicationKeyRotationResult),
            (InfisicalRotationProfile.DbtServiceToken, null) =>
                Read(RuntimeWire.GetDBTServiceTokenRotation(id), static c => c.GetDBTServiceTokenRotationResult),
            (InfisicalRotationProfile.DbtServiceToken, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateDBTServiceTokenRotation(id), static c => c.RotateDBTServiceTokenRotationResult),
            (InfisicalRotationProfile.DbtServiceToken, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateDBTServiceTokenRotation(id,
                    Patch(new UpdateDBTServiceTokenRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateDBTServiceTokenRotationInput)), static c => c.UpdateDBTServiceTokenRotationResult),
            (InfisicalRotationProfile.FireworksApiKey, null) =>
                Read(RuntimeWire.GetFireworksSecretRotation(id), static c => c.GetFireworksSecretRotationResult),
            (InfisicalRotationProfile.FireworksApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateFireworksSecretRotation(id), static c => c.RotateFireworksSecretRotationResult),
            (InfisicalRotationProfile.FireworksApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateFireworksSecretRotation(id,
                    Patch(new UpdateFireworksSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateFireworksSecretRotationInput)), static c => c.UpdateFireworksSecretRotationResult),
            (InfisicalRotationProfile.GcpServiceAccountKey, null) =>
                Read(RuntimeWire.GetGCPServiceAccountKeyRotation(id), static c => c.GetGCPServiceAccountKeyRotationResult),
            (InfisicalRotationProfile.GcpServiceAccountKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateGCPServiceAccountKeyRotation(id), static c => c.RotateGCPServiceAccountKeyRotationResult),
            (InfisicalRotationProfile.GcpServiceAccountKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateGCPServiceAccountKeyRotation(id,
                    Patch(new UpdateGCPServiceAccountKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateGCPServiceAccountKeyRotationInput)), static c => c.UpdateGCPServiceAccountKeyRotationResult),
            (InfisicalRotationProfile.HpIloLocalAccount, null) =>
                Read(RuntimeWire.GetHPiLOLocalAccountRotation(id), static c => c.GetHPiLOLocalAccountRotationResult),
            (InfisicalRotationProfile.HpIloLocalAccount, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateHPiLOLocalAccountRotation(id), static c => c.RotateHPiLOLocalAccountRotationResult),
            (InfisicalRotationProfile.HpIloLocalAccount, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateHPiLOLocalAccountRotation(id,
                    Patch(new UpdateHPiLOLocalAccountRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateHPiLOLocalAccountRotationInput)), static c => c.UpdateHPiLOLocalAccountRotationResult),
            (InfisicalRotationProfile.LdapPassword, null) =>
                Read(RuntimeWire.GetLDAPPasswordRotation(id), static c => c.GetLDAPPasswordRotationResult),
            (InfisicalRotationProfile.LdapPassword, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateLDAPPasswordRotation(id), static c => c.RotateLDAPPasswordRotationResult),
            (InfisicalRotationProfile.LdapPassword, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateLDAPPasswordRotation(id,
                    Patch(new UpdateLDAPPasswordRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateLDAPPasswordRotationInput)), static c => c.UpdateLDAPPasswordRotationResult),
            (InfisicalRotationProfile.LitellmApiKey, null) =>
                Read(RuntimeWire.GetLiteLLMAPIKeyRotation(id), static c => c.GetLiteLLMAPIKeyRotationResult),
            (InfisicalRotationProfile.LitellmApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateLiteLLMAPIKeyRotation(id), static c => c.RotateLiteLLMAPIKeyRotationResult),
            (InfisicalRotationProfile.LitellmApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateLiteLLMAPIKeyRotation(id,
                    Patch(new UpdateLiteLLMAPIKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateLiteLLMAPIKeyRotationInput)), static c => c.UpdateLiteLLMAPIKeyRotationResult),
            (InfisicalRotationProfile.MongodbCredentials, null) =>
                Read(RuntimeWire.GetMongoDBCredentialsRotation(id), static c => c.GetMongoDBCredentialsRotationResult),
            (InfisicalRotationProfile.MongodbCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateMongoDBCredentialsRotation(id), static c => c.RotateMongoDBCredentialsRotationResult),
            (InfisicalRotationProfile.MongodbCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateMongoDBCredentialsRotation(id,
                    Patch(new UpdateMongoDBCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateMongoDBCredentialsRotationInput)), static c => c.UpdateMongoDBCredentialsRotationResult),
            (InfisicalRotationProfile.MssqlCredentials, null) =>
                Read(RuntimeWire.GetMicrosoftSQLServerCredentialsRotation(id), static c => c.GetMicrosoftSQLServerCredentialsRotationResult),
            (InfisicalRotationProfile.MssqlCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateMicrosoftSQLServerCredentialsRotation(id), static c => c.RotateMicrosoftSQLServerCredentialsRotationResult),
            (InfisicalRotationProfile.MssqlCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateMicrosoftSQLServerCredentialsRotation(id,
                    Patch(new UpdateMicrosoftSQLServerCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateMicrosoftSQLServerCredentialsRotationInput)), static c => c.UpdateMicrosoftSQLServerCredentialsRotationResult),
            (InfisicalRotationProfile.MysqlCredentials, null) =>
                Read(RuntimeWire.GetMySQLCredentialsRotation(id), static c => c.GetMySQLCredentialsRotationResult),
            (InfisicalRotationProfile.MysqlCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateMySQLCredentialsRotation(id), static c => c.RotateMySQLCredentialsRotationResult),
            (InfisicalRotationProfile.MysqlCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateMySQLCredentialsRotation(id,
                    Patch(new UpdateMySQLCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateMySQLCredentialsRotationInput)), static c => c.UpdateMySQLCredentialsRotationResult),
            (InfisicalRotationProfile.OktaClientSecret, null) =>
                Read(RuntimeWire.GetOktaClientSecretRotation(id), static c => c.GetOktaClientSecretRotationResult),
            (InfisicalRotationProfile.OktaClientSecret, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateOktaClientSecretRotation(id), static c => c.RotateOktaClientSecretRotationResult),
            (InfisicalRotationProfile.OktaClientSecret, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateOktaClientSecretRotation(id,
                    Patch(new UpdateOktaClientSecretRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateOktaClientSecretRotationInput)), static c => c.UpdateOktaClientSecretRotationResult),
            (InfisicalRotationProfile.OpenRouterApiKey, null) =>
                Read(RuntimeWire.GetOpenRouterAPIKeyRotation(id), static c => c.GetOpenRouterAPIKeyRotationResult),
            (InfisicalRotationProfile.OpenRouterApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateOpenRouterAPIKeyRotation(id), static c => c.RotateOpenRouterAPIKeyRotationResult),
            (InfisicalRotationProfile.OpenRouterApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateOpenRouterAPIKeyRotation(id,
                    Patch(new UpdateOpenRouterAPIKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateOpenRouterAPIKeyRotationInput)), static c => c.UpdateOpenRouterAPIKeyRotationResult),
            (InfisicalRotationProfile.OpenaiServiceAccount, null) =>
                Read(RuntimeWire.GetOpenAIServiceAccountRotation(id), static c => c.GetOpenAIServiceAccountRotationResult),
            (InfisicalRotationProfile.OpenaiServiceAccount, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateOpenAIServiceAccountRotation(id), static c => c.RotateOpenAIServiceAccountRotationResult),
            (InfisicalRotationProfile.OpenaiServiceAccount, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateOpenAIServiceAccountRotation(id,
                    Patch(new UpdateOpenAIServiceAccountRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateOpenAIServiceAccountRotationInput)), static c => c.UpdateOpenAIServiceAccountRotationResult),
            (InfisicalRotationProfile.OracledbCredentials, null) =>
                Read(RuntimeWire.GetOracleDBCredentialsRotation(id), static c => c.GetOracleDBCredentialsRotationResult),
            (InfisicalRotationProfile.OracledbCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateOracleDBCredentialsRotation(id), static c => c.RotateOracleDBCredentialsRotationResult),
            (InfisicalRotationProfile.OracledbCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateOracleDBCredentialsRotation(id,
                    Patch(new UpdateOracleDBCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateOracleDBCredentialsRotationInput)), static c => c.UpdateOracleDBCredentialsRotationResult),
            (InfisicalRotationProfile.PostgresCredentials, null) =>
                Read(RuntimeWire.GetPostgreSQLCredentialsRotation(id), static c => c.GetPostgreSQLCredentialsRotationResult),
            (InfisicalRotationProfile.PostgresCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotatePostgreSQLCredentialsRotation(id), static c => c.RotatePostgreSQLCredentialsRotationResult),
            (InfisicalRotationProfile.PostgresCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdatePostgreSQLCredentialsRotation(id,
                    Patch(new UpdatePostgreSQLCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdatePostgreSQLCredentialsRotationInput)), static c => c.UpdatePostgreSQLCredentialsRotationResult),
            (InfisicalRotationProfile.RedisCredentials, null) =>
                Read(RuntimeWire.GetRedisCredentialsRotation(id), static c => c.GetRedisCredentialsRotationResult),
            (InfisicalRotationProfile.RedisCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateRedisCredentialsRotation(id), static c => c.RotateRedisCredentialsRotationResult),
            (InfisicalRotationProfile.RedisCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateRedisCredentialsRotation(id,
                    Patch(new UpdateRedisCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateRedisCredentialsRotationInput)), static c => c.UpdateRedisCredentialsRotationResult),
            (InfisicalRotationProfile.SalesforceOauthCredentials, null) =>
                Read(RuntimeWire.GetSalesforceOAuthCredentialsRotation(id), static c => c.GetSalesforceOAuthCredentialsRotationResult),
            (InfisicalRotationProfile.SalesforceOauthCredentials, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateSalesforceOAuthCredentialsRotation(id), static c => c.RotateSalesforceOAuthCredentialsRotationResult),
            (InfisicalRotationProfile.SalesforceOauthCredentials, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateSalesforceOAuthCredentialsRotation(id,
                    Patch(new UpdateSalesforceOAuthCredentialsRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateSalesforceOAuthCredentialsRotationInput)), static c => c.UpdateSalesforceOAuthCredentialsRotationResult),
            (InfisicalRotationProfile.SnowflakeUserKeyPair, null) =>
                Read(RuntimeWire.GetSnowflakeUserKeyPairRotation(id), static c => c.GetSnowflakeUserKeyPairRotationResult),
            (InfisicalRotationProfile.SnowflakeUserKeyPair, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateSnowflakeUserKeyPairRotation(id), static c => c.RotateSnowflakeUserKeyPairRotationResult),
            (InfisicalRotationProfile.SnowflakeUserKeyPair, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateSnowflakeUserKeyPairRotation(id,
                    Patch(new UpdateSnowflakeUserKeyPairRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateSnowflakeUserKeyPairRotationInput)), static c => c.UpdateSnowflakeUserKeyPairRotationResult),
            (InfisicalRotationProfile.StripeApiKey, null) =>
                Read(RuntimeWire.GetStripeAPIKeyRotation(id), static c => c.GetStripeAPIKeyRotationResult),
            (InfisicalRotationProfile.StripeApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateStripeAPIKeyRotation(id), static c => c.RotateStripeAPIKeyRotationResult),
            (InfisicalRotationProfile.StripeApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateStripeAPIKeyRotation(id,
                    Patch(new UpdateStripeAPIKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateStripeAPIKeyRotationInput)), static c => c.UpdateStripeAPIKeyRotationResult),
            (InfisicalRotationProfile.SupabaseApiKey, null) =>
                Read(RuntimeWire.GetSupabaseAPIKeyRotation(id), static c => c.GetSupabaseAPIKeyRotationResult),
            (InfisicalRotationProfile.SupabaseApiKey, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateSupabaseAPIKeyRotation(id), static c => c.RotateSupabaseAPIKeyRotationResult),
            (InfisicalRotationProfile.SupabaseApiKey, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateSupabaseAPIKeyRotation(id,
                    Patch(new UpdateSupabaseAPIKeyRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateSupabaseAPIKeyRotationInput)), static c => c.UpdateSupabaseAPIKeyRotationResult),
            (InfisicalRotationProfile.UnixLinuxLocalAccount, null) =>
                Read(RuntimeWire.GetUnixLinuxLocalAccountRotation(id), static c => c.GetUnixLinuxLocalAccountRotationResult),
            (InfisicalRotationProfile.UnixLinuxLocalAccount, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateUnixLinuxLocalAccountRotation(id), static c => c.RotateUnixLinuxLocalAccountRotationResult),
            (InfisicalRotationProfile.UnixLinuxLocalAccount, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateUnixLinuxLocalAccountRotation(id,
                    Patch(new UpdateUnixLinuxLocalAccountRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateUnixLinuxLocalAccountRotationInput)), static c => c.UpdateUnixLinuxLocalAccountRotationResult),
            (InfisicalRotationProfile.WindowsLocalAccount, null) =>
                Read(RuntimeWire.GetWindowsLocalAccountRotation(id), static c => c.GetWindowsLocalAccountRotationResult),
            (InfisicalRotationProfile.WindowsLocalAccount, InfisicalRotationAction.RotateSecrets) =>
                Read(RuntimeWire.RotateWindowsLocalAccountRotation(id), static c => c.RotateWindowsLocalAccountRotationResult),
            (InfisicalRotationProfile.WindowsLocalAccount, InfisicalRotationAction.EnableAutomaticRotation or InfisicalRotationAction.DisableAutomaticRotation) =>
                Read(RuntimeWire.UpdateWindowsLocalAccountRotation(id,
                    Patch(new UpdateWindowsLocalAccountRotationInput { IsAutoRotationEnabled = enabled }, RotationWireContext.Default.UpdateWindowsLocalAccountRotationInput)), static c => c.UpdateWindowsLocalAccountRotationResult),
            _ => throw new ArgumentOutOfRangeException(nameof(action))
        };

        ValueTask<SecretOutcome<InfisicalRotationProgress>> Read<TWire>(HttpRequestMessage request,
            Func<RotationWireContext, JsonTypeInfo<TWire>> metadata) where TWire : class, IWireRotationResponse =>
            ReadWireAsync(address, request, target, action, receipt, budget, metadata,
                wire => Project(wire.Metadata, address.ProjectId, address));
    }

    private static JsonContent Patch<T>(T input, JsonTypeInfo<T> metadata) => JsonContent.Create(input, metadata);

    private async ValueTask<SecretOutcome<T>> ReadWireAsync<TWire, T>(InfisicalNativeAddress address,
        HttpRequestMessage request, SecretReference target, InfisicalRotationAction? action,
        InfisicalRotationReceipt? receipt, OperationBudget budget,
        Func<RotationWireContext, JsonTypeInfo<TWire>> metadata, Func<TWire, T> project)
        where TWire : class, IWireResponse where T : notnull
    {
        var sent = await SendConstructedAsync(address, request, target, action, receipt, budget).ConfigureAwait(false);
        if (!sent.IsSuccess) return sent.ConvertFailure<T>();
        using var responseCallbacks = InfisicalDiagnostics.CaptureHostCallbacks(budget.CallbackObservations);
        using var response = sent.Value;
        using var custody = new WireMaterialScope(32);
        var context = new RotationWireContext(new JsonSerializerOptions(custody.Context.Options));
        try
        {
            var wire = await WireMaterialScope.ReadAsync(response, _transport.ResponseLimit, metadata(context), budget.Token)
                .ConfigureAwait(false);
            budget.Check();
            return wire is null
                ? SecretOutcome<T>.Failure(action is null ? SecretStatus.Invalid : SecretStatus.Unknown,
                    reason: SecretFailureReason.ResponseTooLarge)
                : SecretOutcome<T>.Success(project(wire));
        }
        catch (Exception exception) when (exception is JsonException or IOException or HttpRequestException or OperationCanceledException)
        {
            budget.Check();
            return SecretOutcome<T>.Failure(SecretStatus.Unknown, reason: exception is JsonException
                ? SecretFailureReason.InvalidResponse : SecretFailureReason.TransportFailure);
        }
    }
}
