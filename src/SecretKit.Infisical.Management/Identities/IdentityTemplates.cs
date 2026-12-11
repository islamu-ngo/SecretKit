using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native authentication methods supported by typed identity templates.</summary>
public enum IdentityTemplateAuthMethod
{
    /// <summary>Directory authentication template.</summary>
    Ldap,
    /// <summary>Kubernetes token-review template.</summary>
    Kubernetes,
    /// <summary>OpenID Connect authentication template.</summary>
    Oidc
}

/// <summary>OIDC creation fields. Null optional arguments omit fields; empty strings are explicit values.</summary>
public sealed class IdentityTemplateOidcFields : IdentityTemplateFields
{
    /// <summary>Captures full OIDC creation fields; optional null fields are omitted rather than cleared.</summary>
    public IdentityTemplateOidcFields(string discoveryUrl, string boundIssuer,
        string? boundAudiences = null, string? caCertificate = null) : base("oidc")
    {
        ManagementJson.Text(discoveryUrl, 2048);
        ManagementJson.Text(boundIssuer, 2048);
        if (!Uri.TryCreate(discoveryUrl, UriKind.Absolute, out _))
            throw new ArgumentException("Invalid identity template discovery URL.");
        DiscoveryUrl = discoveryUrl;
        BoundIssuer = boundIssuer;
        IdentityTemplateWire.Text(boundAudiences, 2048);
        IdentityTemplateWire.Text(caCertificate, 102400);
        BoundAudiences = boundAudiences;
        CaCertificate = caCertificate;
    }

    /// <summary>Gets the explicit discovery URL.</summary>
    [JsonIgnore] public string DiscoveryUrl { get; }
    /// <summary>Gets the explicit issuer constraint.</summary>
    [JsonIgnore] public string BoundIssuer { get; }
    /// <summary>Gets audience constraints, or null when omitted.</summary>
    [JsonIgnore] public string? BoundAudiences { get; }
    /// <summary>Gets CA certificate text, or null when omitted.</summary>
    [JsonIgnore] public string? CaCertificate { get; }
    internal override void Write(Utf8JsonWriter writer)
    {
        writer.WriteString("oidcDiscoveryUrl", DiscoveryUrl);
        writer.WriteString("boundIssuer", BoundIssuer);
        IdentityTemplateWire.String(writer, "boundAudiences", BoundAudiences);
        IdentityTemplateWire.String(writer, "caCert", CaCertificate);
    }
    /// <summary>Returns a marker without OIDC configuration.</summary>
    public override string ToString() => "[IdentityTemplateOidcFields]";
}

/// <summary>Protected settings and metadata, not stored credential material or effective-permission evidence.</summary>
public sealed class IdentityTemplateSummary
{
    internal string NativeMethod { get; }

    internal IdentityTemplateSummary(GetIdentityAuthTemplateResult wire)
    {
        if (wire.Variant1 is { } ldap)
        {
            (Id, OrganizationId, Name, NativeMethod, CreatedAt, UpdatedAt) =
                (ldap.Id, ldap.OrgId, CloudAuthJson.Text(ldap.Name), ldap.AuthMethod, ldap.CreatedAt, ldap.UpdatedAt);
            AuthMethod = IdentityTemplateAuthMethod.Ldap;
            Configuration = new(ldap.TemplateFields);
            HasStoredCredential = ldap.TemplateFields.HasBindPass;
        }
        else if (wire.Variant2 is { } kubernetes)
        {
            (Id, OrganizationId, Name, NativeMethod, CreatedAt, UpdatedAt) =
                (kubernetes.Id, kubernetes.OrgId, CloudAuthJson.Text(kubernetes.Name), kubernetes.AuthMethod, kubernetes.CreatedAt, kubernetes.UpdatedAt);
            AuthMethod = IdentityTemplateAuthMethod.Kubernetes;
            Configuration = new(kubernetes.TemplateFields);
            HasStoredCredential = kubernetes.TemplateFields.HasTokenReviewerJwt;
        }
        else if (wire.Variant3 is { } oidc)
        {
            (Id, OrganizationId, Name, NativeMethod, CreatedAt, UpdatedAt) =
                (oidc.Id, oidc.OrgId, CloudAuthJson.Text(oidc.Name), oidc.AuthMethod, oidc.CreatedAt, oidc.UpdatedAt);
            AuthMethod = IdentityTemplateAuthMethod.Oidc;
            Configuration = new(oidc.TemplateFields);
        }
        else throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    /// <summary>Gets the returned template identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned organization coordinate matched to selection.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets the returned template name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned native authentication method.</summary>
    [JsonIgnore] public IdentityTemplateAuthMethod AuthMethod { get; }
    /// <summary>Gets stored-credential presence for LDAP or Kubernetes; OIDC leaves this null and no credential is exported.</summary>
    [JsonIgnore] public bool? HasStoredCredential { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets protected stored settings without bind-password or reviewer-token material.</summary>
    [JsonIgnore] public IdentityTemplateConfigurationSummary Configuration { get; }
    /// <summary>Returns a marker without template settings or coordinates.</summary>
    public override string ToString() => "[IdentityTemplateSummary]";
}

/// <summary>Protected association metadata. Usage responses do not attest organization, template, permissions or delivery.</summary>
public sealed class IdentityTemplateUsage
{
    internal IdentityTemplateUsage(string identity, string name, string? auth)
    {
        IdentityId = CloudAuthJson.Text(identity);
        IdentityName = CloudAuthJson.Text(name);
        AuthId = auth is null ? null : CloudAuthJson.Text(auth);
        if (string.IsNullOrWhiteSpace(identity) || auth is not null && string.IsNullOrWhiteSpace(auth))
            throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    /// <summary>Gets the returned associated identity identifier.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the returned identity display name.</summary>
    [JsonIgnore] public string IdentityName { get; }
    /// <summary>Gets the returned authentication identifier for unlink results; usage listings leave it null.</summary>
    [JsonIgnore] public string? AuthId { get; }
    /// <summary>Returns a marker without association details.</summary>
    public override string ToString() => "[IdentityTemplateUsage]";
}

/// <summary>Native deletion acknowledgement only; the response has no scope coordinates.</summary>
public sealed class IdentityTemplateDeletion
{
    internal IdentityTemplateDeletion(string message)
    {
        if (message.Length > 16384) throw new ManagementContractException(SecretErrorCode.Unknown);
        Message = message;
    }
    /// <summary>Gets the native deletion acknowledgement message; it carries no scope attestation.</summary>
    [JsonIgnore] public string Message { get; }
    /// <summary>Returns a marker without the native acknowledgement message.</summary>
    public override string ToString() => "[IdentityTemplateDeletion]";
}

/// <summary>
/// Typed native identity-template operations. Results are metadata, never
/// effective permission, configuration persistence or delivery proof.
/// </summary>
public static partial class IdentityTemplateOperations
{
    /// <summary>Builds a bounded method-filtered template inventory request.</summary>
    public static ManagementRequest<ManagementPage<IdentityTemplateSummary>> ListIdentityTemplates(
        string organizationId, IdentityTemplateAuthMethod authMethod)
    {
        string method = NativeMethod(authMethod);
        return ManagementRequest<ManagementPage<IdentityTemplateSummary>>.Create<ListIdentityAuthTemplatesEvidence>(
            ManagementDescriptors.IdentityTemplateOperations.ListIdentityTemplates, _ => ManagementWire.ListIdentityAuthTemplates(method), "/api/v1/identity-templates?authMethod=" + method, new(organizationId, secondaryId: method), null,
            (wire, _) => wire.Body.List(organizationId, method));
    }

    /// <summary>Builds count-validated template search with exact optional search and paging intent.</summary>
    public static ManagementRequest<ManagementPage<IdentityTemplateSummary>> SearchIdentityTemplates(
        string organizationId, string? search = null, int offset = 0, int limit = 5)
    {
        string query = TemplateSearchQuery(search, offset, limit);
        return ManagementRequest<ManagementPage<IdentityTemplateSummary>>.Create<SearchIdentityAuthTemplatesEvidence>(
            ManagementDescriptors.IdentityTemplateOperations.SearchIdentityTemplates, _ => ManagementWire.SearchIdentityAuthTemplates(
                offset: offset.ToString(System.Globalization.CultureInfo.InvariantCulture),
                limit: limit.ToString(System.Globalization.CultureInfo.InvariantCulture), search: search), "/api/v1/identity-templates/search?" + query, InventorySelectorWire.Intent(organizationId, null, query),
            null, (wire, _) => wire.Body.Search(organizationId, offset, limit));
    }

    /// <summary>Independently approved whole template search, including paging.</summary>
    public static ManagementTarget IdentityTemplateSearchTarget(string organizationId,
        string? search = null, int offset = 0, int limit = 5) =>
        InventorySelectorWire.Intent(organizationId, null, TemplateSearchQuery(search, offset, limit));

    private static string TemplateSearchQuery(string? search, int offset, int limit)
    {
        string query = ManagementJson.Paging(offset, limit);
        if (search is not null)
        {
            ManagementJson.Text(search);
            query += "&search=" + ManagementJson.Escape(search);
        }
        return query;
    }

    /// <summary>Builds an exact template lookup under the selected organization.</summary>
    public static ManagementRequest<IdentityTemplateSummary> GetIdentityTemplate(string organizationId, string templateId) =>
        ManagementRequest<IdentityTemplateSummary>.Create<GetIdentityAuthTemplateEvidence>(
            ManagementDescriptors.IdentityTemplateOperations.GetIdentityTemplate, _ => ManagementWire.GetIdentityAuthTemplate(templateId), TemplatePath(templateId), new(organizationId, resourceId: templateId), null,
            (wire, _) => wire.Body.Single(organizationId, templateId));

    /// <summary>Builds OIDC template creation using complete typed fields.</summary>
    public static ManagementRequest<IdentityTemplateSummary> CreateIdentityTemplate(string organizationId,
        string name, IdentityTemplateOidcFields fields)
        => Create(ManagementDescriptors.IdentityTemplateOperations.CreateIdentityTemplate, organizationId, name, fields);

    /// <summary>Builds a name-only template update; null name emits no name field.</summary>
    public static ManagementRequest<IdentityTemplateSummary> UpdateIdentityTemplate(string organizationId,
        string templateId, string? name = null)
        => Update(ManagementDescriptors.IdentityTemplateOperations.UpdateIdentityTemplate, organizationId, templateId, name, null);

    /// <summary>Builds template deletion; retain the caller receipt across cancellation or unknown outcomes.</summary>
    public static ManagementRequest<IdentityTemplateDeletion> DeleteIdentityTemplate(string organizationId, string templateId) =>
        ManagementRequest<IdentityTemplateDeletion>.Create<DeleteIdentityAuthTemplateResult>(
            ManagementDescriptors.IdentityTemplateOperations.DeleteIdentityTemplate,
            _ => ManagementWire.DeleteIdentityAuthTemplate(templateId), TemplatePath(templateId),
            new(organizationId, resourceId: templateId), null, static (wire, _) => new(wire.Message));

    /// <summary>Builds template association inventory; usage does not attest delivery or effective permissions.</summary>
    public static ManagementRequest<ManagementPage<IdentityTemplateUsage>> GetIdentityTemplateUsage(
        string organizationId, string templateId) =>
        ManagementRequest<ManagementPage<IdentityTemplateUsage>>.Create<GetIdentityAuthTemplateUsageEvidence>(
            ManagementDescriptors.IdentityTemplateOperations.GetIdentityTemplateUsage, _ => ManagementWire.GetIdentityAuthTemplateUsage(templateId), TemplatePath(templateId) + "/usage", new(organizationId, resourceId: templateId), null,
            static (wire, _) => wire.Body.Usage());

    /// <summary>Unlinks exactly one caller-selected identity with a full change-intent grant and single-use receipt.</summary>
    public static ManagementRequest<ManagementPage<IdentityTemplateUsage>> DeleteIdentityTemplateUsage(
        string organizationId, string templateId, string identityId)
        => DeleteUsages(ManagementDescriptors.IdentityTemplateOperations.DeleteIdentityTemplateUsage,
            organizationId, templateId, [identityId]);

    private static string TemplatePath(string templateId) => "/api/v1/identity-templates/" + ManagementJson.Escape(templateId);

    private static string NativeMethod(IdentityTemplateAuthMethod method) => method switch
    {
        IdentityTemplateAuthMethod.Ldap => "ldap",
        IdentityTemplateAuthMethod.Kubernetes => "kubernetes",
        IdentityTemplateAuthMethod.Oidc => "oidc",
        _ => throw new ArgumentOutOfRangeException(nameof(method))
    };
}
