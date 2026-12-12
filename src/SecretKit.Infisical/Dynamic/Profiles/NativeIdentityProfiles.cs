namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned LDAP definition inputs with distinct static rotation and dynamic lifecycle forms.</summary>
public sealed class NativeLdapDefinitionProfile : InfisicalDynamicProfile
{
    private NativeLdapDefinitionProfile(string url, string bindDn, string bindPassword,
        string rotationLdif, string? ca) : base(InfisicalDynamicProvider.Ldap)
    {
        Text(field: "credentialType", value: "static"); Text(field: "url", value: url); Text(field: "binddn", value: bindDn);
        Text(field: "bindpass", value: bindPassword); Text(field: "rotationLdif", value: rotationLdif); Optional(field: "ca", value: ca);
    }
    /// <summary>Copies static-account bind credentials and rotation LDIF; LDIF is not executed locally.</summary>
    public static NativeLdapDefinitionProfile ForStaticAccount(string url, string bindDn, string bindPassword,
        string rotationLdif, string? ca = null) => new(url, bindDn, bindPassword, rotationLdif, ca);
    /// <summary>Copies dynamic-account creation/revocation and optional rollback LDIF plus bind/TLS inputs.</summary>
    public NativeLdapDefinitionProfile(string url, string bindDn, string bindPassword, string creationLdif,
        string revocationLdif, string? rollbackLdif = null, string? ca = null) : base(InfisicalDynamicProvider.Ldap)
    {
        Text(field: "credentialType", value: "dynamic"); Text(field: "url", value: url); Text(field: "binddn", value: bindDn); Text(field: "bindpass", value: bindPassword);
        Text(field: "creationLdif", value: creationLdif); Text(field: "revocationLdif", value: revocationLdif);
        Optional(field: "rollbackLdif", value: rollbackLdif); Optional(field: "ca", value: ca);
    }
}
/// <summary>Closed native TOTP digest selection; the SDK does not generate an OTP locally.</summary>
public enum NativeTotpAlgorithm { /** <summary>SHA-1.</summary> */ Sha1, /** <summary>SHA-256.</summary> */ Sha256, /** <summary>SHA-512.</summary> */ Sha512 }
/// <summary>Owned TOTP definition inputs using an explicit manual secret or provisioning URL.</summary>
public sealed class NativeTotpDefinitionProfile : InfisicalDynamicProfile
{
    private NativeTotpDefinitionProfile(string secret, NativeTotpAlgorithm algorithm, int? digits, int? period)
        : base(InfisicalDynamicProvider.Totp)
    {
        string wireAlgorithm = algorithm switch
        {
            NativeTotpAlgorithm.Sha1 => "sha1",
            NativeTotpAlgorithm.Sha256 => "sha256",
            NativeTotpAlgorithm.Sha512 => "sha512",
            _ => throw new ArgumentException("Unknown native TOTP algorithm.")
        };
        Text(field: "configType", value: "manual"); Text(field: "secret", value: secret); Text(field: "algorithm", value: wireAlgorithm);
        if (digits is { } digitCount) { Number("digits", value: digitCount, minimum: 1, maximum: int.MaxValue); }
        if (period is { } seconds) { Number("period", value: seconds, minimum: 1, maximum: int.MaxValue); }
    }
    /// <summary>Copies a manual secret and selected digest, with optional positive digit count and period.</summary>
    public static NativeTotpDefinitionProfile ForManualSecret(string secret,
        NativeTotpAlgorithm algorithm = NativeTotpAlgorithm.Sha1, int? digits = null, int? period = null) =>
        new(secret, algorithm, digits, period);
    /// <summary>Copies protected otpauth TOTP provisioning data verbatim; no endpoint is contacted.</summary>
    public NativeTotpDefinitionProfile(string provisioningUrl) : base(InfisicalDynamicProvider.Totp)
    {
        if (provisioningUrl is null || provisioningUrl.Length > 2048 ||
            !Uri.TryCreate(provisioningUrl, UriKind.Absolute, out var uri) || !uri.IsWellFormedOriginalString() ||
            !ValidProvisioningUri(uri))
            throw new ArgumentException("Invalid protected TOTP provisioning URI.");
        Text(field: "configType", value: "url"); Text(field: "url", value: provisioningUrl, 2048);
    }

    private static bool ValidProvisioningUri(Uri uri) =>
        uri.Scheme == "otpauth" && uri.Authority == "totp" && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0 &&
        uri.AbsolutePath.Length >= 2 && uri.AbsolutePath.IndexOf('/', 1) < 0 && HasProvisioningSecret(uri.Query.AsSpan());

    private static bool HasProvisioningSecret(ReadOnlySpan<char> query)
    {
        if (query.IsEmpty) return false;
        query = query[1..];
        bool found = false;
        foreach (var range in query.Split('&'))
        {
            var pair = query[range];
            int separator = pair.IndexOf('=');
            var key = separator < 0 ? pair : pair[..separator];
            if (!Uri.UnescapeDataString(key.ToString()).Equals("secret", StringComparison.Ordinal)) continue;
            if (found || separator < 0 || separator == pair.Length - 1) return false;
            found = true;
        }
        return found;
    }
}
/// <summary>Explicit native OAuth client-secret authentication method.</summary>
public enum NativeOauthClientAuthentication { /** <summary>Client secret via HTTP Basic.</summary> */ Basic, /** <summary>Client secret in POST fields.</summary> */ Post }
/// <summary>Owned native client-credentials OAuth definition, not a host-side OAuth client.</summary>
public sealed class NativeOauthDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies client authority, absolute token/revocation URLs and at most 20 typed extra parameters.</summary>
    public NativeOauthDefinitionProfile(string clientId, string clientSecret, NativeOauthClientAuthentication method,
        string tokenUrl, string revocationUrl, string? scope = null,
        IReadOnlyList<NativeOauthExtraParameter>? extraParameters = null, Uri? trustedEndpointOrigin = null) : base(InfisicalDynamicProvider.Oauth2)
    {
        if (!Enum.IsDefined(method))
        {
            throw new ArgumentException("Unknown native OAuth client authentication.");
        }
        Text(field: "grantType", value: "client-credentials"); Text(field: "clientId", value: clientId, 1024);
        Text(field: "clientAuth.clientSecret", value: clientSecret, 4096); Text(field: "clientAuth.method", value: method switch
        {
            NativeOauthClientAuthentication.Basic => "client_secret_basic",
            NativeOauthClientAuthentication.Post => "client_secret_post",
            _ => throw new ArgumentException("Unknown native OAuth client authentication.")
        });
        Endpoint(field: "tokenUrl", value: tokenUrl, trustedEndpointOrigin); Endpoint(field: "revocationUrl", value: revocationUrl, trustedEndpointOrigin);
        Optional(field: "scope", value: scope, 2048);
        ObjectOptions("extraParams", extraParameters, 20);
    }
}
