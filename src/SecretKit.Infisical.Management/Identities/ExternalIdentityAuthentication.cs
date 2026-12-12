using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>External identity configuration administration with independently approved whole-change targets.</summary>
public static class ExternalIdentityAuthenticationOperations
{
    /// <summary>Builds independent LDAP approval intent; the input must match attachment versus update selection.</summary>
    public static ManagementTarget LdapAuthConfigurationTarget(string organizationId, string identityId,
        LdapAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.IsUpdate != update) throw new ArgumentException("LDAP input does not match the selected operation.");
        return Intent(organizationId, identityId, AuthenticationStrategy.Ldap, update, input.Write);
    }
    /// <summary>Builds independent OCI approval intent from tenancy, nullable username and policy selections.</summary>
    public static ManagementTarget OciAuthConfigurationTarget(string organizationId, string identityId,
        OciAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) ExternalAuthJson.AttachPolicy(input.Policy);
        return Intent(organizationId, identityId, AuthenticationStrategy.Oci, update, input.Write);
    }
    /// <summary>Builds independent SPIFFE approval intent; attachment requires complete trust and distribution settings.</summary>
    public static ManagementTarget SpiffeAuthConfigurationTarget(string organizationId, string identityId,
        SpiffeAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.Spiffe, update, input.Write);
    }
    /// <summary>Builds independent TLS-certificate approval intent including copied CA and nullable selectors.</summary>
    public static ManagementTarget TlsCertAuthConfigurationTarget(string organizationId, string identityId,
        TlsCertAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, AuthenticationStrategy.TlsCert, update, input.Write);
    }
    /// <summary>Builds disposable LDAP attachment from the selected template or connection input.</summary>
    public static ManagementRequest<LdapAuthConfiguration> AttachLdapAuth(string organizationId, string identityId,
        LdapAuthConfigurationInput input) => Configuration<AttachLdapAuthEvidence, LdapAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.AttachLdapAuth, AuthenticationStrategy.Ldap, identityId,
            body => ManagementWire.AttachLdapAuth(identityId, body!),
            LdapAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityLdapAuth));
    /// <summary>Builds LDAP update; null input fields remain omitted.</summary>
    public static ManagementRequest<LdapAuthConfiguration> UpdateLdapAuth(string organizationId, string identityId,
        LdapAuthConfigurationInput input) => Configuration<UpdateLdapAuthEvidence, LdapAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.UpdateLdapAuth, AuthenticationStrategy.Ldap, identityId,
            body => ManagementWire.UpdateLdapAuth(identityId, body!),
            LdapAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityLdapAuth));
    /// <summary>Builds LDAP inspection; dispose the successful result if it contains CA material.</summary>
    public static ManagementRequest<LdapAuthConfiguration> GetLdapAuth(string organizationId, string identityId) =>
        Configuration<GetLdapAuthEvidence, LdapAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.GetLdapAuth, AuthenticationStrategy.Ldap, identityId,
            _ => ManagementWire.GetLdapAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentityLdapAuth, scope));
    /// <summary>Builds LDAP configuration deletion, not a directory-account deletion.</summary>
    public static ManagementRequest<LdapAuthConfiguration> DeleteLdapAuth(string organizationId, string identityId) =>
        Configuration<DeleteLdapAuthEvidence, LdapAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.DeleteLdapAuth, AuthenticationStrategy.Ldap, identityId,
            _ => ManagementWire.DeleteLdapAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityLdapAuth));
    /// <summary>Builds explicit LDAP lockout clearing; no credential retry follows automatically.</summary>
    public static ManagementRequest<LdapAuthLockoutResult> ClearLdapAuthLockouts(string organizationId, string identityId) =>
        ManagementRequest<LdapAuthLockoutResult>.Create<ClearLdapAuthLockoutsResult>(
            ManagementDescriptors.ExternalIdentityAuthenticationOperations.ClearLdapAuthLockouts,
            _ => ManagementWire.ClearLdapAuthLockouts(identityId),
            AuthenticationStrategy.Ldap.IdentityPath(identityId) + "/clear-lockouts",
            new(organizationId, resourceId: identityId), null,
            static (wire, _) => new(wire.Deleted));

    /// <summary>Builds OCI authentication configuration attachment, not workload login.</summary>
    public static ManagementRequest<OciAuthConfiguration> AttachOciAuth(string organizationId, string identityId,
        OciAuthConfigurationInput input) => Configuration<AttachOciAuthEvidence, OciAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.AttachOciAuth, AuthenticationStrategy.Oci, identityId,
            body => ManagementWire.AttachOciAuth(identityId, body!),
            OciAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityOciAuth));
    /// <summary>Builds OCI configuration update with required tenancy selection.</summary>
    public static ManagementRequest<OciAuthConfiguration> UpdateOciAuth(string organizationId, string identityId,
        OciAuthConfigurationInput input) => Configuration<UpdateOciAuthEvidence, OciAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.UpdateOciAuth, AuthenticationStrategy.Oci, identityId,
            body => ManagementWire.UpdateOciAuth(identityId, body!),
            OciAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityOciAuth));
    /// <summary>Builds OCI configuration metadata inspection.</summary>
    public static ManagementRequest<OciAuthConfiguration> GetOciAuth(string organizationId, string identityId) =>
        Configuration<GetOciAuthEvidence, OciAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.GetOciAuth, AuthenticationStrategy.Oci, identityId,
            _ => ManagementWire.GetOciAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityOciAuth));
    /// <summary>Builds removal of the selected OCI authentication configuration.</summary>
    public static ManagementRequest<OciAuthConfiguration> DeleteOciAuth(string organizationId, string identityId) =>
        Configuration<DeleteOciAuthEvidence, OciAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.DeleteOciAuth, AuthenticationStrategy.Oci, identityId,
            _ => ManagementWire.DeleteOciAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityOciAuth));

    /// <summary>Builds SPIFFE configuration attachment from host-supplied trust settings.</summary>
    public static ManagementRequest<SpiffeAuthConfiguration> AttachSpiffeAuth(string organizationId, string identityId,
        SpiffeAuthConfigurationInput input) => Configuration<AttachSpiffeAuthEvidence, SpiffeAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.AttachSpiffeAuth, AuthenticationStrategy.Spiffe, identityId,
            body => ManagementWire.AttachSpiffeAuth(identityId, body!),
            SpiffeAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentitySpiffeAuth, scope));
    /// <summary>Builds SPIFFE configuration update preserving omitted fields.</summary>
    public static ManagementRequest<SpiffeAuthConfiguration> UpdateSpiffeAuth(string organizationId, string identityId,
        SpiffeAuthConfigurationInput input) => Configuration<UpdateSpiffeAuthEvidence, SpiffeAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.UpdateSpiffeAuth, AuthenticationStrategy.Spiffe, identityId,
            body => ManagementWire.UpdateSpiffeAuth(identityId, body!),
            SpiffeAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentitySpiffeAuth, scope));
    /// <summary>Builds SPIFFE inspection; successful results own bundle material and require disposal.</summary>
    public static ManagementRequest<SpiffeAuthConfiguration> GetSpiffeAuth(string organizationId, string identityId) =>
        Configuration<GetSpiffeAuthEvidence, SpiffeAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.GetSpiffeAuth, AuthenticationStrategy.Spiffe, identityId,
            _ => ManagementWire.GetSpiffeAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentitySpiffeAuth, scope));
    /// <summary>Builds SPIFFE configuration removal; retain the receipt during uncertain execution.</summary>
    public static ManagementRequest<SpiffeAuthConfiguration> DeleteSpiffeAuth(string organizationId, string identityId) =>
        Configuration<DeleteSpiffeAuthEvidence, SpiffeAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.DeleteSpiffeAuth, AuthenticationStrategy.Spiffe, identityId,
            _ => ManagementWire.DeleteSpiffeAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentitySpiffeAuth, scope));
    /// <summary>Builds an explicit provider bundle-refresh request; the SDK starts no hidden refresh worker.</summary>
    public static ManagementRequest<SpiffeAuthConfiguration> RefreshSpiffeBundle(string organizationId, string identityId) =>
        Configuration<RefreshSpiffeBundleEvidence, SpiffeAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.RefreshSpiffeBundle, AuthenticationStrategy.Spiffe, identityId,
            _ => ManagementWire.RefreshSpiffeBundle(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentitySpiffeAuth, scope), "refresh-bundle");

    /// <summary>Builds TLS-certificate authentication attachment with a supplied CA copy.</summary>
    public static ManagementRequest<TlsCertAuthConfiguration> AttachTlsCertAuth(string organizationId, string identityId,
        TlsCertAuthConfigurationInput input) => Configuration<AttachTlsCertAuthEvidence, TlsCertAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.AttachTlsCertAuth, AuthenticationStrategy.TlsCert, identityId,
            body => ManagementWire.AttachTlsCertAuth(identityId, body!),
            TlsCertAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentityTlsCertAuth, scope));
    /// <summary>Builds TLS-certificate configuration update, preserving nullable name and SAN intent.</summary>
    public static ManagementRequest<TlsCertAuthConfiguration> UpdateTlsCertAuth(string organizationId, string identityId,
        TlsCertAuthConfigurationInput input) => Configuration<UpdateTlsCertAuthEvidence, TlsCertAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.UpdateTlsCertAuth, AuthenticationStrategy.TlsCert, identityId,
            body => ManagementWire.UpdateTlsCertAuth(identityId, body!),
            TlsCertAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentityTlsCertAuth, scope));
    /// <summary>Builds TLS-certificate inspection; dispose returned CA material after use.</summary>
    public static ManagementRequest<TlsCertAuthConfiguration> GetTlsCertAuth(string organizationId, string identityId) =>
        Configuration<GetTlsCertAuthEvidence, TlsCertAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.GetTlsCertAuth, AuthenticationStrategy.TlsCert, identityId,
            _ => ManagementWire.GetTlsCertAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentityTlsCertAuth, scope));
    /// <summary>Builds TLS-certificate configuration removal, not certificate revocation.</summary>
    public static ManagementRequest<TlsCertAuthConfiguration> DeleteTlsCertAuth(string organizationId, string identityId) =>
        Configuration<DeleteTlsCertAuthEvidence, TlsCertAuthConfiguration>(ManagementDescriptors.ExternalIdentityAuthenticationOperations.DeleteTlsCertAuth, AuthenticationStrategy.TlsCert, identityId,
            _ => ManagementWire.DeleteTlsCertAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentityTlsCertAuth, scope));

    private static ManagementTarget Intent(string organizationId, string identityId, AuthenticationStrategy strategy, bool update,
        Action<Utf8JsonWriter> fields) => AuthenticationJson.Intent(organizationId, resourceId: identityId,
            action: strategy.ActionName(update), writer => Write(writer, fields));
    private static ManagementRequest<T> Configuration<TWire, T>(ManagementDescriptor<T, TWire> descriptor, AuthenticationStrategy strategy, string identityId,
        Func<HttpContent?, HttpRequestMessage> build, ManagementTarget target, Action<Utf8JsonWriter>? fields,
        Func<TWire, WireMaterialScope, T> project, string? auxiliary = null) where TWire : class, IWireResponse where T : notnull =>
        ManagementRequest<T>.Create<TWire>(descriptor, build, strategy.IdentityPath(identityId) +
            (auxiliary is null ? "" : "/" + auxiliary), target,
            fields is null ? null : writer => Write(writer, fields), project);
    private static void Write(Utf8JsonWriter writer, Action<Utf8JsonWriter> fields)
    {
        writer.WriteStartObject();
        fields(writer);
        writer.WriteEndObject();
    }
}
