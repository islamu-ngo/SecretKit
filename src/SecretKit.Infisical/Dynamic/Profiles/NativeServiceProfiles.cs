namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned GitHub application/installation selectors and private-key input.</summary>
public sealed class NativeGithubDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Validates positive native IDs and copies the private key without minting a GitHub token.</summary>
    public NativeGithubDefinitionProfile(long applicationId, long installationId, string privateKey)
        : base(InfisicalDynamicProvider.Github)
    {
        Number("appId", value: applicationId, minimum: 1, maximum: long.MaxValue); Number("installationId", value: installationId, minimum: 1, maximum: long.MaxValue);
        Text(field: "privateKey", value: privateKey);
    }
}
/// <summary>Owned RabbitMQ connection and virtual-host permission inputs, not a local authorization policy.</summary>
public sealed class NativeRabbitDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies credentials, explicit configure/write/read permissions, tags and optional CA.</summary>
    public NativeRabbitDefinitionProfile(string host, int port, string username, string password,
        string virtualHost, string configurePermission, string writePermission, string readPermission,
        IReadOnlyList<string>? tags = null, string? ca = null) : base(InfisicalDynamicProvider.RabbitMq)
    {
        Text(field: "host", value: host); Number("port", value: port, minimum: 1, maximum: 65535); Text(field: "username", value: username); Text(field: "password", value: password);
        Text(field: "virtualHost.name", value: virtualHost); Text(field: "virtualHost.permissions.configure", value: configurePermission);
        Text(field: "virtualHost.permissions.write", value: writePermission); Text(field: "virtualHost.permissions.read", value: readPermission);
        Optional(field: "ca", value: ca); if (tags is not null) { Strings("tags", tags, allowEmptyArray: true); }
    }
}
/// <summary>The native Kubernetes role type selected for a dynamic credential.</summary>
public enum NativeKubernetesRoleScope
{
    /// <summary>A namespaced Role.</summary>
    Namespace,
    /// <summary>A ClusterRole.</summary>
    Cluster
}

/// <summary>Owned Kubernetes definition inputs for explicit static-service-account or dynamic-role selection.</summary>
public sealed class NativeKubernetesDefinitionProfile : InfisicalDynamicProfile
{
    private NativeKubernetesDefinitionProfile(string nameSpace, string serviceAccountName,
        IReadOnlyList<string> audiences, string? clusterToken, string? url, string? ca,
        NativeKubernetesAuthentication? authentication, NativeGatewayOptions? gateway, bool? sslEnabled, Uri? trustedEndpointOrigin)
        : base(InfisicalDynamicProvider.Kubernetes)
    {
        Text(field: "credentialType", value: "static"); Text(field: "namespace", value: nameSpace); Text(field: "serviceAccountName", value: serviceAccountName);
        Strings("audiences", audiences, allowEmptyArray: true); ClusterAuthority(clusterToken, url, authentication, gateway, sslEnabled, trustedEndpointOrigin);
        Optional(field: "ca", value: ca); Flag("sslRejectUnauthorized", value: true);
    }
    /// <summary>Copies service-account/audience and optional cluster/gateway/TLS inputs without reading host cluster credentials.</summary>
    public static NativeKubernetesDefinitionProfile ForStaticAccount(string nameSpace, string serviceAccountName,
        IReadOnlyList<string> audiences, string? clusterToken = null, string? url = null, string? ca = null,
        NativeKubernetesAuthentication? authentication = null, NativeGatewayOptions? gateway = null, bool? sslEnabled = null,
        Uri? trustedEndpointOrigin = null) =>
        new(nameSpace, serviceAccountName, audiences, clusterToken, url, ca, authentication, gateway, sslEnabled, trustedEndpointOrigin);
    /// <summary>Copies dynamic role or cluster-role selectors and explicit native authentication inputs.</summary>
    public NativeKubernetesDefinitionProfile(string nameSpace, string role, NativeKubernetesRoleScope roleScope,
        IReadOnlyList<string> audiences, string? clusterToken = null, string? url = null, string? ca = null,
        NativeKubernetesAuthentication? authentication = null, NativeGatewayOptions? gateway = null, bool? sslEnabled = null,
        Uri? trustedEndpointOrigin = null)
        : base(InfisicalDynamicProvider.Kubernetes)
    {
        string roleType = roleScope switch
        {
            NativeKubernetesRoleScope.Namespace => "role",
            NativeKubernetesRoleScope.Cluster => "cluster-role",
            _ => throw new ArgumentOutOfRangeException(nameof(roleScope))
        };
        Text(field: "credentialType", value: "dynamic"); Text(field: "namespace", value: nameSpace); Text(field: "role", value: role);
        Text(field: "roleType", value: roleType); Strings("audiences", audiences, allowEmptyArray: true);
        ClusterAuthority(clusterToken, url, authentication, gateway, sslEnabled, trustedEndpointOrigin); Optional(field: "ca", value: ca);
        Flag("sslRejectUnauthorized", value: true);
    }
    private void ClusterAuthority(string? clusterToken, string? url, NativeKubernetesAuthentication? authentication,
        NativeGatewayOptions? gateway, bool? sslEnabled, Uri? trustedEndpointOrigin)
    {
        if (authentication is { } invalid && !Enum.IsDefined(invalid))
        {
            Dispose(); throw new ArgumentException("Unknown native Kubernetes authentication.");
        }
        if (authentication is { } method)
            Text(field: "authMethod", value: method switch
            {
                NativeKubernetesAuthentication.Api => "api",
                NativeKubernetesAuthentication.Gateway => "gateway",
                _ => throw new ArgumentException("Unknown native Kubernetes authentication.")
            });
        Optional(field: "clusterToken", value: clusterToken);
        Endpoint(field: "url", value: url, trustedEndpointOrigin, optional: true);
        Options(gateway);
        if (sslEnabled is { } enabled) Flag("sslEnabled", enabled);
    }
}
/// <summary>Owned SSH principal and optional key-algorithm inputs; no local key generation or issuance.</summary>
public sealed class NativeSshDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Validates closed algorithms and copies a bounded nonempty principal list.</summary>
    public NativeSshDefinitionProfile(IReadOnlyList<string> principals, NativeSshKeyAlgorithm? keyAlgorithm = null,
        NativeSshKeyAlgorithm? caKeyAlgorithm = null) : base(InfisicalDynamicProvider.Ssh)
    {
        // Validate both enum values before allocating protected principals.
        string? key = keyAlgorithm is { } algorithm ? Algorithm(algorithm) : null;
        string? ca = caKeyAlgorithm is { } caAlgorithm ? Algorithm(caAlgorithm) : null;
        Strings("principals", principals); Optional(field: "keyAlgorithm", value: key); Optional(field: "caKeyAlgorithm", value: ca);
    }
    private static string Algorithm(NativeSshKeyAlgorithm value) => value switch
    {
        NativeSshKeyAlgorithm.Rsa2048 => "RSA_2048",
        NativeSshKeyAlgorithm.Rsa4096 => "RSA_4096",
        NativeSshKeyAlgorithm.EcPrime256v1 => "EC_prime256v1",
        NativeSshKeyAlgorithm.EcSecp384r1 => "EC_secp384r1",
        NativeSshKeyAlgorithm.Ed25519 => "ED25519",
        _ => throw new ArgumentException("Unknown native SSH key algorithm.")
    };
}
/// <summary>Owned IBM API Connect authority and resource selectors with optional copied gateway options.</summary>
public sealed class NativeIbmApiDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies API/client credentials and explicit organization/catalog/application coordinates without I/O.</summary>
    public NativeIbmApiDefinitionProfile(string apiKey, string applicationId, string clientId, string clientSecret,
        string organizationId, string catalogId, string consumerOrganizationId, string instanceUrl,
        NativeGatewayOptions? gateway = null, Uri? trustedEndpointOrigin = null)
        : base(InfisicalDynamicProvider.IbmApiConnect)
    {
        Text(field: "apiKey", value: apiKey); Text(field: "appId", value: applicationId); Text(field: "clientId", value: clientId); Text(field: "clientSecret", value: clientSecret);
        Text(field: "orgId", value: organizationId); Text(field: "catalogId", value: catalogId); Text(field: "consumerOrgId", value: consumerOrganizationId);
        Endpoint(field: "instanceUrl", value: instanceUrl, trustedEndpointOrigin);
        Options(gateway);
    }
}
/// <summary>Owned Tailscale inputs with explicit authority and auth-key, federated-key or OAuth-key branches.</summary>
public sealed class NativeTailscaleDefinitionProfile : InfisicalDynamicProfile
{
    private enum KeyKind { Auth, Federated, OAuth }

    private NativeTailscaleDefinitionProfile(KeyKind kind, string? apiKey, string? clientId,
        string? clientSecret, string? issuer, string? subject, IReadOnlyList<string>? scopes, NativeTailscaleOptions? options)
        : base(InfisicalDynamicProvider.Tailscale)
    {
        ValidateBranch(kind, issuer, subject, scopes, options);
        Text(field: "authType", value: kind switch
        {
            KeyKind.Auth => "auth_keys",
            KeyKind.Federated => "federated_keys",
            KeyKind.OAuth => "oauth_keys",
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        });
        if (apiKey is not null)
        {
            Text(field: "auth.method", value: "api_key"); Text(field: "auth.apiKey", value: apiKey);
        }
        else
        {
            Text(field: "auth.method", value: "oauth"); Text("auth.clientId", clientId!); Text("auth.clientSecret", clientSecret!);
        }
        if (issuer is not null) { Text(field: "issuer", value: issuer); }
        if (subject is not null) { Text(field: "subject", value: subject); }
        if (scopes is not null) { Strings("scopes", scopes); }
        Options(options);
    }

    private static void ValidateBranch(KeyKind kind, string? issuer, string? subject,
        IReadOnlyList<string>? scopes, NativeTailscaleOptions? options)
    {
        if (options is { HasAuthKeyFlags: true } && kind != KeyKind.Auth ||
            options is { HasAudience: true } && kind != KeyKind.Federated)
            throw new ArgumentException("Unsupported native Tailscale branch options.");
        if ((kind != KeyKind.Auth && scopes is null) ||
            (kind == KeyKind.Federated && (issuer is null || subject is null)))
            throw new ArgumentException("Required native Tailscale fields are missing.");
    }
    /// <summary>Copies OAuth authority for native auth-key creation, including optional auth-key flags.</summary>
    public static NativeTailscaleDefinitionProfile ForOAuthAuthority(string clientId, string clientSecret,
        NativeTailscaleOptions? options = null) =>
        new(KeyKind.Auth, null, clientId, clientSecret, issuer: null, subject: null, scopes: null, options);
    /// <summary>Copies API-key authority and explicit issuer/subject/scopes for native federated keys.</summary>
    public static NativeTailscaleDefinitionProfile ForFederatedApiKey(string apiKey, string issuer, string subject,
        IReadOnlyList<string> scopes, NativeTailscaleOptions? options = null) =>
        new(KeyKind.Federated, apiKey, clientId: null, clientSecret: null, issuer, subject, scopes, options);
    /// <summary>Copies OAuth authority and issuer/subject/scopes for native federated keys.</summary>
    public static NativeTailscaleDefinitionProfile ForFederatedOAuth(string clientId, string clientSecret,
        string issuer, string subject, IReadOnlyList<string> scopes, NativeTailscaleOptions? options = null) =>
        new(KeyKind.Federated, null, clientId, clientSecret, issuer, subject, scopes, options);
    /// <summary>Copies API-key authority and scopes for native OAuth-key creation.</summary>
    public static NativeTailscaleDefinitionProfile ForOAuthKeyApiKey(string apiKey, IReadOnlyList<string> scopes,
        NativeTailscaleOptions? options = null) =>
        new(KeyKind.OAuth, apiKey, clientId: null, clientSecret: null, issuer: null, subject: null, scopes, options);
    /// <summary>Copies OAuth authority and scopes for native OAuth-key creation.</summary>
    public static NativeTailscaleDefinitionProfile ForOAuthKeyOAuth(string clientId, string clientSecret,
        IReadOnlyList<string> scopes, NativeTailscaleOptions? options = null) =>
        new(KeyKind.OAuth, null, clientId, clientSecret, issuer: null, subject: null, scopes, options);
    /// <summary>Copies API-key authority and explicit auth-key selectors/flags; no key is created by construction.</summary>
    /// <remarks>The direct API-key profile sends false for each unspecified auth-key setting.</remarks>
    public NativeTailscaleDefinitionProfile(string apiKey, string? tailnet = null, NativeTailscaleKeySettings settings = default,
        IReadOnlyList<string>? tags = null, string? description = null)
        : base(InfisicalDynamicProvider.Tailscale)
    {
        Text(field: "authType", value: "auth_keys"); Text(field: "auth.method", value: "api_key"); Text(field: "auth.apiKey", value: apiKey);
        Optional(field: "tailnet", value: tailnet);
        Flag("reusable", settings.Reusable ?? false);
        Flag("preauthorized", settings.Preauthorized ?? false);
        Optional(field: "description", value: description, 50); if (tags is not null) { Strings("tags", tags, allowEmptyArray: true); }
    }
}
