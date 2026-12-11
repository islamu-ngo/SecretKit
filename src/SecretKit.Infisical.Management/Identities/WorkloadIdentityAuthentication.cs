using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Configuration administration only, using host-supplied settings and whole-change grants.</summary>
public static class WorkloadIdentityAuthenticationOperations
{
    /// <summary>Builds independent JWT attachment or update approval; attachment requires explicit bound claims.</summary>
    public static ManagementTarget JwtAuthConfigurationTarget(string organizationId, string identityId,
        JwtAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, "jwt", update, input.Write);
    }
    /// <summary>Builds independent OIDC attachment or update approval; attachment rejects an explicit null template.</summary>
    public static ManagementTarget OidcAuthConfigurationTarget(string organizationId, string identityId,
        OidcAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, "oidc", update, input.Write);
    }
    /// <summary>Builds independent Kubernetes configuration approval including reviewer and nullable-field intent.</summary>
    public static ManagementTarget KubernetesAuthConfigurationTarget(string organizationId, string identityId,
        KubernetesAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (!update) input.ValidateAttach();
        return Intent(organizationId, identityId, "kubernetes", update, input.Write);
    }

    /// <summary>Builds disposable JWT configuration attachment; does not authenticate a workload.</summary>
    public static ManagementRequest<JwtAuthConfiguration> AttachJwtAuth(string organizationId, string identityId,
        JwtAuthConfigurationInput input) => Configuration<AttachJwtAuthEvidence, JwtAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.AttachJwtAuth, "jwt", identityId,
            body => ManagementWire.AttachJwtAuth(identityId, body!),
            JwtAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityJwtAuth));
    /// <summary>Builds JWT configuration update with exact copied settings.</summary>
    public static ManagementRequest<JwtAuthConfiguration> UpdateJwtAuth(string organizationId, string identityId,
        JwtAuthConfigurationInput input) => Configuration<UpdateJwtAuthEvidence, JwtAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.UpdateJwtAuth, "jwt", identityId,
            body => ManagementWire.UpdateJwtAuth(identityId, body!),
            JwtAuthConfigurationTarget(organizationId, identityId, input, true), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityJwtAuth));
    /// <summary>Builds JWT configuration inspection, not a token or permission probe.</summary>
    public static ManagementRequest<JwtAuthConfiguration> GetJwtAuth(string organizationId, string identityId) =>
        Configuration<GetJwtAuthEvidence, JwtAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.GetJwtAuth, "jwt", identityId,
            _ => ManagementWire.GetJwtAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityJwtAuth));
    /// <summary>Builds JWT configuration removal; returned deletion metadata omits key material fields.</summary>
    public static ManagementRequest<JwtAuthConfiguration> DeleteJwtAuth(string organizationId, string identityId) =>
        Configuration<DeleteJwtAuthEvidence, JwtAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.DeleteJwtAuth, "jwt", identityId,
            _ => ManagementWire.DeleteJwtAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityJwtAuth));

    /// <summary>Builds OIDC attachment with explicit bound-claim selection.</summary>
    public static ManagementRequest<OidcAuthConfiguration> AttachOidcAuth(string organizationId, string identityId,
        OidcAuthConfigurationInput input) => Configuration<AttachOidcAuthEvidence, OidcAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.AttachOidcAuth, "oidc", identityId,
            body => ManagementWire.AttachOidcAuth(identityId, body!),
            OidcAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityOidcAuth));
    /// <summary>Builds OIDC update preserving omitted versus explicit null template intent.</summary>
    public static ManagementRequest<OidcAuthConfiguration> UpdateOidcAuth(string organizationId, string identityId,
        OidcAuthConfigurationInput input) => Configuration<UpdateOidcAuthEvidence, OidcAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.UpdateOidcAuth, "oidc", identityId,
            body => ManagementWire.UpdateOidcAuth(identityId, body!),
            OidcAuthConfigurationTarget(organizationId, identityId, input, true), input.Write,
            (wire, _) => new(wire.Require(identityId).IdentityOidcAuth));
    /// <summary>Builds OIDC configuration inspection without effective-permission claims.</summary>
    public static ManagementRequest<OidcAuthConfiguration> GetOidcAuth(string organizationId, string identityId) =>
        Configuration<GetOidcAuthEvidence, OidcAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.GetOidcAuth, "oidc", identityId,
            _ => ManagementWire.GetOidcAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityOidcAuth));
    /// <summary>Builds OIDC configuration removal; deletion responses omit CA material.</summary>
    public static ManagementRequest<OidcAuthConfiguration> DeleteOidcAuth(string organizationId, string identityId) =>
        Configuration<DeleteOidcAuthEvidence, OidcAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.DeleteOidcAuth, "oidc", identityId,
            _ => ManagementWire.DeleteOidcAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityOidcAuth));

    /// <summary>Builds Kubernetes attachment from explicit names, namespaces and reviewer settings.</summary>
    public static ManagementRequest<KubernetesAuthConfiguration> AttachKubernetesAuth(string organizationId, string identityId,
        KubernetesAuthConfigurationInput input) => Configuration<AttachKubernetesAuthEvidence, KubernetesAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.AttachKubernetesAuth, "kubernetes", identityId,
            body => ManagementWire.AttachKubernetesAuth(identityId, body!),
            KubernetesAuthConfigurationTarget(organizationId, identityId, input), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentityKubernetesAuth, scope));
    /// <summary>Builds Kubernetes update including explicit reviewer clearing when selected.</summary>
    public static ManagementRequest<KubernetesAuthConfiguration> UpdateKubernetesAuth(string organizationId, string identityId,
        KubernetesAuthConfigurationInput input) => Configuration<UpdateKubernetesAuthEvidence, KubernetesAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.UpdateKubernetesAuth, "kubernetes", identityId,
            body => ManagementWire.UpdateKubernetesAuth(identityId, body!),
            KubernetesAuthConfigurationTarget(organizationId, identityId, input, true), input.Write,
            (wire, scope) => new(wire.Require(identityId).IdentityKubernetesAuth, scope));
    /// <summary>Builds Kubernetes configuration inspection; dispose the successful reviewer-bearing result.</summary>
    public static ManagementRequest<KubernetesAuthConfiguration> GetKubernetesAuth(string organizationId, string identityId) =>
        Configuration<GetKubernetesAuthEvidence, KubernetesAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.GetKubernetesAuth, "kubernetes", identityId,
            _ => ManagementWire.GetKubernetesAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, scope) => new(wire.Require(identityId).IdentityKubernetesAuth, scope));
    /// <summary>Builds Kubernetes configuration removal; retain the mutation receipt if execution is uncertain.</summary>
    public static ManagementRequest<KubernetesAuthConfiguration> DeleteKubernetesAuth(string organizationId, string identityId) =>
        Configuration<DeleteKubernetesAuthEvidence, KubernetesAuthConfiguration>(ManagementDescriptors.WorkloadIdentityAuthenticationOperations.DeleteKubernetesAuth, "kubernetes", identityId,
            _ => ManagementWire.DeleteKubernetesAuth(identityId),
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(wire.Require(identityId).IdentityKubernetesAuth));

    private static ManagementTarget Intent(string organizationId, string identityId, string strategy, bool update,
        Action<Utf8JsonWriter> fields) => AuthenticationJson.Intent(organizationId, identityId,
            (update ? "patch-" : "attach-") + strategy, writer => Write(writer, fields));
    private static ManagementRequest<T> Configuration<TWire, T>(ManagementDescriptor<T, TWire> descriptor, string strategy, string identityId,
        Func<HttpContent?, HttpRequestMessage> build, ManagementTarget target, Action<Utf8JsonWriter>? fields,
        Func<TWire, WireMaterialScope, T> project) where TWire : class, IWireResponse where T : notnull =>
        ManagementRequest<T>.Create<TWire>(descriptor, build, $"/api/v1/auth/{strategy}-auth/identities/" + ManagementJson.Escape(identityId), target,
            fields is null ? null : writer => Write(writer, fields), project);
    private static void Write(Utf8JsonWriter writer, Action<Utf8JsonWriter> fields)
    {
        writer.WriteStartObject();
        fields(writer);
        writer.WriteEndObject();
    }
}
