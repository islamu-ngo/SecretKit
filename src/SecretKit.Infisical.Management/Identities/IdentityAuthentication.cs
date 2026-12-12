using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Credential administration uses independently selected grants and caller-held receipts.</summary>
public static class IdentityAuthenticationOperations
{
    private const string Universal = "/api/v1/auth/universal-auth";
    private const string Token = "/api/v1/auth/token-auth";
    private const string UniversalId = "v1.auth.universal.auth.identities.by.identityId";
    private const string TokenId = "v1.auth.token.auth.identities.by.identityId";

    /// <summary>Builds independent approval intent for the complete Universal Auth attach or update body.</summary>
    public static ManagementTarget UniversalAuthConfigurationTarget(string organizationId, string identityId,
        UniversalAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (update) AuthenticationJson.Number(input.AccessTokenPeriod, minimum: 0, maximum: 315360000);
        return AuthenticationJson.Intent(organizationId, resourceId: identityId, action: update ? "patch-universal" : "attach-universal",
            writer => Write(writer, input.Write));
    }
    /// <summary>Builds independent approval intent for Token Auth attachment or update.</summary>
    public static ManagementTarget TokenAuthConfigurationTarget(string organizationId, string identityId,
        TokenAuthConfigurationInput input, bool update = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        return AuthenticationJson.Intent(organizationId, resourceId: identityId, action: update ? "patch-token" : "attach-token",
            writer => Write(writer, input.Write));
    }
    /// <summary>Builds independent client-secret issuance intent; null description, use limit and TTL are omitted.</summary>
    public static ManagementTarget ClientSecretCreateTarget(string organizationId, string identityId,
        string? description = null, double? numUsesLimit = null, double? ttl = null)
    {
        ValidateSecretCreate(description, uses: numUsesLimit, ttl);
        return AuthenticationJson.Intent(organizationId, resourceId: identityId, action: "create-client-secret",
            writer => SecretCreate(writer, description, uses: numUsesLimit, ttl));
    }
    /// <summary>Builds independent token issuance intent including optional name and organization slug.</summary>
    public static ManagementTarget TokenCreateTarget(string organizationId, string identityId,
        string? name = null, string? organizationSlug = null)
    {
        ValidateTokenCreate(name, slug: organizationSlug);
        return AuthenticationJson.Intent(organizationId, resourceId: identityId, action: "create-token",
            writer => TokenCreate(writer, name, slug: organizationSlug));
    }
    /// <summary>Builds independent token metadata-change intent; null name produces an empty body.</summary>
    public static ManagementTarget TokenRenameTarget(string organizationId, string tokenId, string? name = null)
    {
        AuthenticationJson.OptionalText(name, 1024);
        return AuthenticationJson.Intent(organizationId, resourceId: tokenId, action: "rename-token",
            writer => Rename(writer, name));
    }

    /// <summary>Builds Universal Auth attachment, not login or token acquisition.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> AttachUniversalAuth(string organizationId,
        string identityId, UniversalAuthConfigurationInput input) =>
        Configuration<AttachUniversalAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.AttachUniversalAuth, identityId, universal: true,
            body => ManagementWire.AttachUniversalAuth(identityId, body!),
            UniversalAuthConfigurationTarget(organizationId, identityId, input), input.Write, wire => new(wire.Require(identityId).IdentityUniversalAuth));
    /// <summary>Builds a Universal Auth configuration update with omitted fields preserved.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> UpdateUniversalAuth(string organizationId,
        string identityId, UniversalAuthConfigurationInput input) =>
        Configuration<UpdateUniversalAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.UpdateUniversalAuth, identityId, universal: true,
            body => ManagementWire.UpdateUniversalAuth(identityId, body!),
            UniversalAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write, wire => new(wire.Require(identityId).IdentityUniversalAuth));
    /// <summary>Builds Universal Auth configuration inspection without granting runtime access.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> GetUniversalAuth(string organizationId, string identityId) =>
        Configuration<GetUniversalAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.GetUniversalAuth, identityId, universal: true,
            _ => ManagementWire.GetUniversalAuth(identityId),
            new(organizationId, resourceId: identityId), null, wire => new(wire.Require(identityId).IdentityUniversalAuth));
    /// <summary>Deletes the identity's Universal Auth configuration, not an individual client secret.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> DeleteUniversalAuth(string organizationId, string identityId) =>
        Configuration<DeleteUniversalAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.DeleteUniversalAuth, identityId, universal: true,
            _ => ManagementWire.DeleteUniversalAuth(identityId),
            new(organizationId, resourceId: identityId), null, wire => new(wire.Require(identityId).IdentityUniversalAuth));

    /// <summary>Builds Token Auth attachment for the selected identity.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> AttachTokenAuth(string organizationId,
        string identityId, TokenAuthConfigurationInput input) =>
        Configuration<AttachTokenAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.AttachTokenAuth, identityId, universal: false,
            body => ManagementWire.AttachTokenAuth(identityId, body!),
            TokenAuthConfigurationTarget(organizationId, identityId, input), input.Write, wire => new(wire.Require(identityId).IdentityTokenAuth));
    /// <summary>Builds a Token Auth configuration update preserving native zero and omitted fields.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> UpdateTokenAuth(string organizationId,
        string identityId, TokenAuthConfigurationInput input) =>
        Configuration<UpdateTokenAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.UpdateTokenAuth, identityId, universal: false,
            body => ManagementWire.UpdateTokenAuth(identityId, body!),
            TokenAuthConfigurationTarget(organizationId, identityId, input, update: true), input.Write, wire => new(wire.Require(identityId).IdentityTokenAuth));
    /// <summary>Builds Token Auth configuration inspection, not a usable-token export.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> GetTokenAuth(string organizationId, string identityId) =>
        Configuration<GetTokenAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.GetTokenAuth, identityId, universal: false,
            _ => ManagementWire.GetTokenAuth(identityId),
            new(organizationId, resourceId: identityId), null, wire => new(wire.Require(identityId).IdentityTokenAuth));
    /// <summary>Deletes the identity's Token Auth configuration, not an individual token.</summary>
    public static ManagementRequest<IdentityAuthenticationConfiguration> DeleteTokenAuth(string organizationId, string identityId) =>
        Configuration<DeleteTokenAuthEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.DeleteTokenAuth, identityId, universal: false,
            _ => ManagementWire.DeleteTokenAuth(identityId),
            new(organizationId, resourceId: identityId), null, wire => new(wire.Require(identityId).IdentityTokenAuth));

    /// <summary>Builds client-secret issuance; dispose the successful material-bearing result and retain the mutation receipt.</summary>
    public static ManagementRequest<UniversalAuthClientSecretCreation> CreateUniversalClientSecret(string organizationId,
        string identityId, string? description = null, double? numUsesLimit = null, double? ttl = null) =>
        ManagementRequest<UniversalAuthClientSecretCreation>.Create<CreateUniversalAuthClientSecretResult>(ManagementDescriptors.IdentityAuthenticationOperations.CreateUniversalClientSecret,
            body => ManagementWire.CreateUniversalAuthClientSecret(identityId, body!), IdentityPath(strategy: Universal, identityId) + "/client-secrets",
            ClientSecretCreateTarget(organizationId, identityId, description, numUsesLimit, ttl),
            writer => SecretCreate(writer, description, uses: numUsesLimit, ttl), (wire, scope) => new(wire, scope));
    /// <summary>Builds bounded client-secret metadata inventory without usable secret material.</summary>
    public static ManagementRequest<ManagementPage<UniversalAuthClientSecret>> ListUniversalClientSecrets(
        string organizationId, string identityId) =>
        ManagementRequest<ManagementPage<UniversalAuthClientSecret>>.Create<ListUniversalAuthClientSecretsResult>(ManagementDescriptors.IdentityAuthenticationOperations.ListUniversalClientSecrets,
            _ => ManagementWire.ListUniversalAuthClientSecrets(identityId), IdentityPath(strategy: Universal, identityId) + "/client-secrets",
            new(organizationId, resourceId: identityId), null,
            static (wire, _) => new(AuthenticationJson.Page(wire.ClientSecretData, static row => new UniversalAuthClientSecret(row)), isComplete: true));
    /// <summary>Builds exact client-secret metadata lookup scoped to the selected identity.</summary>
    public static ManagementRequest<UniversalAuthClientSecret> GetUniversalClientSecret(string organizationId,
        string identityId, string clientSecretId) => ClientSecret<GetUniversalAuthClientSecretEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.GetUniversalClientSecret, organizationId, identityId, clientSecretId, revoke: false,
            _ => ManagementWire.GetUniversalAuthClientSecret(identityId, clientSecretId), wire => new(wire.Require(clientSecretId).ClientSecretData, clientSecretId));
    /// <summary>Builds revocation of one client secret; uncertain execution is retained in the caller receipt.</summary>
    public static ManagementRequest<UniversalAuthClientSecret> RevokeUniversalClientSecret(string organizationId,
        string identityId, string clientSecretId) => ClientSecret<RevokeUniversalAuthClientSecretEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.RevokeUniversalClientSecret, organizationId, identityId, clientSecretId, revoke: true,
            _ => ManagementWire.RevokeUniversalAuthClientSecret(identityId, clientSecretId), wire => new(wire.Require(clientSecretId).ClientSecretData, clientSecretId));
    /// <summary>Builds lockout clearing for the selected identity; no automatic retry or login follows.</summary>
    public static ManagementRequest<IdentityAuthenticationAcknowledgement> ClearUniversalAuthLockouts(
        string organizationId, string identityId) =>
        ManagementRequest<IdentityAuthenticationAcknowledgement>.Create<ClearUniversalAuthLockoutsResult>(
            ManagementDescriptors.IdentityAuthenticationOperations.ClearUniversalAuthLockouts,
            _ => ManagementWire.ClearUniversalAuthLockouts(identityId), IdentityPath(strategy: Universal, identityId) + "/clear-lockouts",
            new(organizationId, resourceId: identityId), null, static (wire, _) => new(wire.Deleted));

    /// <summary>Builds token issuance; successful results own disposable material and deliberate reveal creates plaintext.</summary>
    public static ManagementRequest<TokenAuthTokenCreation> CreateToken(string organizationId, string identityId,
        string? name = null, string? organizationSlug = null) =>
        ManagementRequest<TokenAuthTokenCreation>.Create<CreateTokenAuthTokenEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.CreateToken,
            body => ManagementWire.CreateTokenAuthToken(identityId, body!), IdentityPath(strategy: Token, identityId) + "/tokens",
            TokenCreateTarget(organizationId, identityId, name, organizationSlug),
            writer => TokenCreate(writer, name, slug: organizationSlug), (wire, scope) => new(wire.Require(identityId), identityId, scope));
    /// <summary>Builds token metadata inventory for the selected identity, not token-material retrieval.</summary>
    public static ManagementRequest<ManagementPage<TokenAuthToken>> ListTokens(string organizationId, string identityId) =>
        ManagementRequest<ManagementPage<TokenAuthToken>>.Create<GetTokenAuthTokensEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.ListTokens,
            _ => ManagementWire.GetTokenAuthTokens(identityId, offset: null, limit: null), IdentityPath(strategy: Token, identityId) + "/tokens",
            new(organizationId, resourceId: identityId), null,
            (wire, _) => new(AuthenticationJson.Page(wire.Require(identityId).Tokens, row => new TokenAuthToken(row, identityId)), isComplete: true));
    /// <summary>Builds metadata lookup of one token, not an export of its bearer material.</summary>
    public static ManagementRequest<TokenAuthToken> GetToken(string organizationId, string tokenId) =>
        ManagementRequest<TokenAuthToken>.Create<GetTokenAuthTokenByIdEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.GetToken,
            _ => ManagementWire.GetTokenAuthTokenById(tokenId), TokenPath(tokenId),
            new(organizationId, resourceId: tokenId), null,
            (wire, _) => new(wire.Require(tokenId).Token, tokenId: tokenId));
    /// <summary>Native metadata PATCH; an omitted name emits an empty object, not an explicit null or a persistence promise.</summary>
    public static ManagementRequest<TokenAuthToken> RenameToken(string organizationId, string tokenId, string? name = null) =>
        ManagementRequest<TokenAuthToken>.Create<UpdateTokenAuthTokenEvidence>(ManagementDescriptors.IdentityAuthenticationOperations.RenameToken,
            body => ManagementWire.UpdateTokenAuthToken(tokenId, body!), TokenPath(tokenId),
            TokenRenameTarget(organizationId, tokenId, name), writer => Rename(writer, name),
            (wire, _) => new(wire.Require(tokenId).Token, tokenId: tokenId));
    /// <summary>Builds explicit token revocation; retain the receipt when cancellation or a lost response leaves uncertainty.</summary>
    public static ManagementRequest<IdentityAuthenticationAcknowledgement> RevokeToken(string organizationId, string tokenId) =>
        ManagementRequest<IdentityAuthenticationAcknowledgement>.Create<RevokeTokenAuthTokenResult>(
            ManagementDescriptors.IdentityAuthenticationOperations.RevokeToken,
            _ => ManagementWire.RevokeTokenAuthToken(tokenId), TokenPath(tokenId) + "/revoke",
            new(organizationId, resourceId: tokenId), null, static (wire, _) => new(wire.Message));

    private static ManagementRequest<IdentityAuthenticationConfiguration> Configuration<TWire>(ManagementDescriptor<IdentityAuthenticationConfiguration, TWire> descriptor, string identityId,
        bool universal, Func<HttpContent?, HttpRequestMessage> build,
        ManagementTarget target, Action<Utf8JsonWriter>? fields, Func<TWire, IdentityAuthenticationConfiguration> project)
        where TWire : class, IWireResponse => ManagementRequest<IdentityAuthenticationConfiguration>.Create<TWire>(descriptor, build, IdentityPath(strategy: universal ? Universal : Token, identityId), target,
            fields is null ? null : writer => Write(writer, fields), (wire, _) => project(wire));

    private static ManagementRequest<UniversalAuthClientSecret> ClientSecret<TWire>(ManagementDescriptor<UniversalAuthClientSecret, TWire> descriptor, string organizationId, string identityId,
        string clientSecretId, bool revoke, Func<HttpContent?, HttpRequestMessage> build, Func<TWire, UniversalAuthClientSecret> project)
        where TWire : class, IWireResponse => ManagementRequest<UniversalAuthClientSecret>.Create<TWire>(descriptor, build, IdentityPath(strategy: Universal, identityId) + "/client-secrets/" +
                ManagementJson.Escape(clientSecretId) + (revoke ? "/revoke" : ""),
            new(organizationId, resourceId: identityId, secondaryId: clientSecretId), null, (wire, _) => project(wire));
    private static string IdentityPath(string strategy, string identityId) => strategy + "/identities/" + ManagementJson.Escape(identityId);
    private static string TokenPath(string tokenId) => Token + "/tokens/" + ManagementJson.Escape(tokenId);
    private static void Write(Utf8JsonWriter writer, Action<Utf8JsonWriter> fields)
    {
        writer.WriteStartObject();
        fields(writer);
        writer.WriteEndObject();
    }
    private static void ValidateSecretCreate(string? description, double? uses, double? ttl)
    {
        AuthenticationJson.OptionalText(description, 1024);
        AuthenticationJson.Number(uses, minimum: 0, maximum: double.MaxValue);
        AuthenticationJson.Number(ttl, minimum: 0, maximum: 315360000);
    }
    private static void SecretCreate(Utf8JsonWriter writer, string? description, double? uses, double? ttl) =>
        Write(writer, json =>
        {
            if (description is not null) json.WriteString(propertyName: "description", value: description);
            AuthenticationJson.Number(json, "numUsesLimit", uses);
            AuthenticationJson.Number(json, "ttl", ttl);
        });
    private static void ValidateTokenCreate(string? name, string? slug)
    {
        AuthenticationJson.OptionalText(name, 1024);
        if (slug is not null) ManagementJson.Text(slug, 64);
    }
    private static void TokenCreate(Utf8JsonWriter writer, string? name, string? slug) =>
        Write(writer, json =>
        {
            if (name is not null) json.WriteString(propertyName: "name", value: name);
            if (slug is not null) json.WriteString(propertyName: "organizationSlug", value: slug);
        });
    private static void Rename(Utf8JsonWriter writer, string? name) => Write(writer, json =>
    {
        if (name is not null) json.WriteString(propertyName: "name", value: name);
    });
}
