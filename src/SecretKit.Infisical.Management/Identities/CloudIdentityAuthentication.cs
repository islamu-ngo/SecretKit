using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Host-selected configuration administration with whole-body intent grants.</summary>
public static class CloudIdentityAuthenticationOperations
{
    /// <summary>Builds independently approved AWS attachment or update intent from the complete input body.</summary>
    public static ManagementTarget AwsAuthConfigurationTarget(string organizationId, string identityId,
        AwsAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.Aws, update, input.Write);
    }
    /// <summary>Builds independently approved Azure attachment or update intent; attachment requires tenant and resource presence.</summary>
    public static ManagementTarget AzureAuthConfigurationTarget(string organizationId, string identityId,
        AzureAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.Azure, update, input.Write);
    }
    /// <summary>Builds independent GCP configuration intent; attachment requires an explicit IAM or GCE type.</summary>
    public static ManagementTarget GcpAuthConfigurationTarget(string organizationId, string identityId,
        GcpAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.Gcp, update, input.Write);
    }
    /// <summary>Builds independent AliCloud configuration intent including required allowed ARNs.</summary>
    public static ManagementTarget AliCloudAuthConfigurationTarget(string organizationId, string identityId,
        AliCloudAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.AliCloud, update, input.Write);
    }

    /// <summary>Builds a disposable AWS authentication attachment request, not a cloud login.</summary>
    public static ManagementRequest<AwsAuthConfiguration> AttachAwsAuth(string organizationId, string identityId,
        AwsAuthConfigurationInput input) => Configuration<AttachAwsAuthEvidence, AwsAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.AttachAwsAuth, AuthenticationStrategy.Aws, identityId,
            body => ManagementWire.AttachAwsAuth(identityId, body!),
            AwsAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            wire => new(wire.Require(identityId).IdentityAwsAuth));
    /// <summary>Builds an AWS configuration update preserving omitted fields.</summary>
    public static ManagementRequest<AwsAuthConfiguration> UpdateAwsAuth(string organizationId, string identityId,
        AwsAuthConfigurationInput input) => Configuration<UpdateAwsAuthEvidence, AwsAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.UpdateAwsAuth, AuthenticationStrategy.Aws, identityId,
            body => ManagementWire.UpdateAwsAuth(identityId, body!),
            AwsAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            wire => new(wire.Require(identityId).IdentityAwsAuth));
    /// <summary>Builds an AWS configuration metadata lookup for the selected identity.</summary>
    public static ManagementRequest<AwsAuthConfiguration> GetAwsAuth(string organizationId, string identityId) =>
        Configuration<GetAwsAuthEvidence, AwsAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.GetAwsAuth, AuthenticationStrategy.Aws, identityId,
            _ => ManagementWire.GetAwsAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAwsAuth));
    /// <summary>Builds removal of AWS authentication configuration; retain a receipt during execution.</summary>
    public static ManagementRequest<AwsAuthConfiguration> DeleteAwsAuth(string organizationId, string identityId) =>
        Configuration<DeleteAwsAuthEvidence, AwsAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.DeleteAwsAuth, AuthenticationStrategy.Aws, identityId,
            _ => ManagementWire.DeleteAwsAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAwsAuth));

    /// <summary>Builds Azure authentication attachment with explicit tenant and resource selection.</summary>
    public static ManagementRequest<AzureAuthConfiguration> AttachAzureAuth(string organizationId, string identityId,
        AzureAuthConfigurationInput input) => Configuration<AttachAzureAuthEvidence, AzureAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.AttachAzureAuth, AuthenticationStrategy.Azure, identityId,
            body => ManagementWire.AttachAzureAuth(identityId, body!),
            AzureAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            wire => new(wire.Require(identityId).IdentityAzureAuth));
    /// <summary>Builds an Azure configuration update; null input fields remain omitted.</summary>
    public static ManagementRequest<AzureAuthConfiguration> UpdateAzureAuth(string organizationId, string identityId,
        AzureAuthConfigurationInput input) => Configuration<UpdateAzureAuthEvidence, AzureAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.UpdateAzureAuth, AuthenticationStrategy.Azure, identityId,
            body => ManagementWire.UpdateAzureAuth(identityId, body!),
            AzureAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            wire => new(wire.Require(identityId).IdentityAzureAuth));
    /// <summary>Builds an Azure configuration metadata lookup, not permission validation.</summary>
    public static ManagementRequest<AzureAuthConfiguration> GetAzureAuth(string organizationId, string identityId) =>
        Configuration<GetAzureAuthEvidence, AzureAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.GetAzureAuth, AuthenticationStrategy.Azure, identityId,
            _ => ManagementWire.GetAzureAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAzureAuth));
    /// <summary>Builds removal of the selected identity's Azure authentication configuration.</summary>
    public static ManagementRequest<AzureAuthConfiguration> DeleteAzureAuth(string organizationId, string identityId) =>
        Configuration<DeleteAzureAuthEvidence, AzureAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.DeleteAzureAuth, AuthenticationStrategy.Azure, identityId,
            _ => ManagementWire.DeleteAzureAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAzureAuth));

    /// <summary>Builds GCP authentication attachment with an explicit configuration type.</summary>
    public static ManagementRequest<GcpAuthConfiguration> AttachGcpAuth(string organizationId, string identityId,
        GcpAuthConfigurationInput input) => Configuration<AttachGcpAuthEvidence, GcpAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.AttachGcpAuth, AuthenticationStrategy.Gcp, identityId,
            body => ManagementWire.AttachGcpAuth(identityId, body!),
            GcpAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            wire => new(wire.Require(identityId).IdentityGcpAuth));
    /// <summary>Builds a GCP configuration update without inferring omitted settings.</summary>
    public static ManagementRequest<GcpAuthConfiguration> UpdateGcpAuth(string organizationId, string identityId,
        GcpAuthConfigurationInput input) => Configuration<UpdateGcpAuthEvidence, GcpAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.UpdateGcpAuth, AuthenticationStrategy.Gcp, identityId,
            body => ManagementWire.UpdateGcpAuth(identityId, body!),
            GcpAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            wire => new(wire.Require(identityId).IdentityGcpAuth));
    /// <summary>Builds a GCP configuration metadata lookup for one identity.</summary>
    public static ManagementRequest<GcpAuthConfiguration> GetGcpAuth(string organizationId, string identityId) =>
        Configuration<GetGcpAuthEvidence, GcpAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.GetGcpAuth, AuthenticationStrategy.Gcp, identityId,
            _ => ManagementWire.GetGcpAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityGcpAuth));
    /// <summary>Builds removal of the selected GCP authentication configuration.</summary>
    public static ManagementRequest<GcpAuthConfiguration> DeleteGcpAuth(string organizationId, string identityId) =>
        Configuration<DeleteGcpAuthEvidence, GcpAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.DeleteGcpAuth, AuthenticationStrategy.Gcp, identityId,
            _ => ManagementWire.DeleteGcpAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityGcpAuth));

    /// <summary>Builds AliCloud authentication attachment with selected allowed ARNs.</summary>
    public static ManagementRequest<AliCloudAuthConfiguration> AttachAliCloudAuth(string organizationId, string identityId,
        AliCloudAuthConfigurationInput input) => Configuration<AttachAlicloudAuthEvidence, AliCloudAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.AttachAliCloudAuth, AuthenticationStrategy.AliCloud, identityId,
            body => ManagementWire.AttachAlicloudAuth(identityId, body!),
            AliCloudAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            wire => new(wire.Require(identityId).IdentityAliCloudAuth));
    /// <summary>Builds an AliCloud configuration update retaining required allowed ARNs.</summary>
    public static ManagementRequest<AliCloudAuthConfiguration> UpdateAliCloudAuth(string organizationId, string identityId,
        AliCloudAuthConfigurationInput input) => Configuration<UpdateAlicloudAuthEvidence, AliCloudAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.UpdateAliCloudAuth, AuthenticationStrategy.AliCloud, identityId,
            body => ManagementWire.UpdateAlicloudAuth(identityId, body!),
            AliCloudAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            wire => new(wire.Require(identityId).IdentityAliCloudAuth));
    /// <summary>Builds an AliCloud configuration metadata lookup, not a credential probe.</summary>
    public static ManagementRequest<AliCloudAuthConfiguration> GetAliCloudAuth(string organizationId, string identityId) =>
        Configuration<GetAlicloudAuthEvidence, AliCloudAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.GetAliCloudAuth, AuthenticationStrategy.AliCloud, identityId,
            _ => ManagementWire.GetAlicloudAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAliCloudAuth));
    /// <summary>Builds removal of the selected AliCloud authentication configuration.</summary>
    public static ManagementRequest<AliCloudAuthConfiguration> DeleteAliCloudAuth(string organizationId, string identityId) =>
        Configuration<DeleteAlicloudAuthEvidence, AliCloudAuthConfiguration>(ManagementDescriptors.CloudIdentityAuthenticationOperations.DeleteAliCloudAuth, AuthenticationStrategy.AliCloud, identityId,
            _ => ManagementWire.DeleteAlicloudAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            wire => new(wire.Require(identityId).IdentityAliCloudAuth));

    private static ManagementTarget Intent(string organizationId, string identityId, AuthenticationStrategy strategy, bool update,
        Action<Utf8JsonWriter> fields) => AuthenticationJson.Intent(organizationId, resourceId: identityId,
            action: strategy.ActionName(update), writer => Write(writer, fields));
    private static ManagementRequest<T> Configuration<TWire, T>(ManagementDescriptor<T, TWire> descriptor, AuthenticationStrategy strategy, string identityId,
        Func<HttpContent?, HttpRequestMessage> build, ManagementTarget target, Action<Utf8JsonWriter>? fields,
        Func<TWire, T> project) where TWire : class, IWireResponse where T : notnull =>
        ManagementRequest<T>.Create<TWire>(descriptor, build, strategy.IdentityPath(identityId), target,
            fields is null ? null : writer => Write(writer, fields), (wire, _) => project(wire));
    private static void Write(Utf8JsonWriter writer, Action<Utf8JsonWriter> fields)
    {
        writer.WriteStartObject();
        fields(writer);
        writer.WriteEndObject();
    }
}
