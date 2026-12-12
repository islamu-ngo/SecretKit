using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Method-specific native fields; construction does not attest provider acceptance.</summary>
public abstract class IdentityTemplateFields
{
    private protected IdentityTemplateFields(IdentityTemplateAuthMethod method) => Method = method;
    internal IdentityTemplateAuthMethod Method { get; }
    internal abstract void Write(Utf8JsonWriter writer);
    internal virtual void ValidateCreate() { }
    /// <summary>Returns a marker without method-specific fields or material.</summary>
    public override string ToString() => "[IdentityTemplateFields]";
}

/// <summary>Explicit nullable native text. A null argument omits; Null emits JSON null.</summary>
public sealed class IdentityTemplateNullableText
{
    private IdentityTemplateNullableText(string? value) => Value = value;
    internal string? Value { get; }
    /// <summary>Selects explicit JSON null.</summary>
    public static IdentityTemplateNullableText Null() => new(null);
    /// <summary>Selects a validated nonempty native string value.</summary>
    public static IdentityTemplateNullableText FromValue(string value)
    {
        ManagementJson.Text(value);
        return new(value);
    }
    /// <summary>Returns a marker without the selected value.</summary>
    public override string ToString() => "[IdentityTemplateNullableText]";
}

/// <summary>Partial OIDC patch. Null arguments omit; empty optional strings are explicit.</summary>
public sealed class IdentityTemplateOidcPatch : IdentityTemplateFields
{
    private readonly string? _discovery;
    private readonly string? _issuer;
    private readonly string? _audiences;
    private readonly string? _ca;
    /// <summary>Captures partial OIDC changes. Null omits a field.</summary>
    public IdentityTemplateOidcPatch(string? discoveryUrl = null, string? boundIssuer = null,
        string? boundAudiences = null, string? caCertificate = null) : base(IdentityTemplateAuthMethod.Oidc)
    {
        if (discoveryUrl is not null)
        {
            ManagementJson.Text(discoveryUrl, 2048);
            if (!Uri.TryCreate(discoveryUrl, UriKind.Absolute, out _))
                throw new ArgumentException("Invalid identity template discovery URL.");
        }
        if (boundIssuer is not null) ManagementJson.Text(boundIssuer, 2048);
        IdentityTemplateWire.Text(boundAudiences, 2048);
        IdentityTemplateWire.Text(caCertificate, 102400);
        _discovery = discoveryUrl;
        _issuer = boundIssuer;
        _audiences = boundAudiences;
        _ca = caCertificate;
    }
    internal override void ValidateCreate() => throw new ArgumentException("Creation requires full OIDC fields.");
    internal override void Write(Utf8JsonWriter writer)
    {
        IdentityTemplateWire.String(writer, name: "oidcDiscoveryUrl", value: _discovery);
        IdentityTemplateWire.String(writer, name: "boundIssuer", value: _issuer);
        IdentityTemplateWire.String(writer, name: "boundAudiences", value: _audiences);
        IdentityTemplateWire.String(writer, name: "caCert", value: _ca);
    }
}

/// <summary>LDAP create or partial patch fields. Owns a copy of supplied password material.</summary>
public sealed class IdentityTemplateLdapFields : IdentityTemplateFields, IDisposable
{
    private readonly string? _url;
    private readonly string? _dn;
    private readonly string? _base;
    private readonly string? _ca;
    private readonly SecretMaterial? _password;
    /// <summary>Copies optional LDAP bind material. Creation requires URL, DN, password and search base.</summary>
    public IdentityTemplateLdapFields(string? url = null, string? bindDn = null,
        SecretMaterial? bindPassword = null, string? searchBase = null, string? caCertificate = null) : base(IdentityTemplateAuthMethod.Ldap)
    {
        foreach (string? value in new[] { url, bindDn, searchBase })
            if (value is not null) ManagementJson.Text(value, 16384);
        IdentityTemplateWire.Text(caCertificate, 102400);
        if (bindPassword is not null) IdentityTemplateWire.ValidateSecret(bindPassword, 65536, allowEmpty: false);
        _url = url;
        _dn = bindDn;
        _base = searchBase;
        _ca = caCertificate;
        _password = bindPassword?.Copy();
    }
    internal override void ValidateCreate()
    {
        if (_url is null || _dn is null || _base is null || _password is null)
            throw new ArgumentException("LDAP creation requires URL, bind DN, password and search base.");
    }
    internal override void Write(Utf8JsonWriter writer)
    {
        IdentityTemplateWire.String(writer, name: "url", value: _url);
        IdentityTemplateWire.String(writer, name: "bindDN", value: _dn);
        IdentityTemplateWire.Secret(writer, "bindPass", _password);
        IdentityTemplateWire.String(writer, name: "searchBase", value: _base);
        IdentityTemplateWire.String(writer, name: "ldapCaCertificate", value: _ca);
    }
    /// <summary>Disposes the independent bind-password copy.</summary>
    public void Dispose() => _password?.Dispose();
}

/// <summary>Native Kubernetes template token-review routing.</summary>
public enum IdentityTemplateTokenReviewMode
{
    /// <summary>Selects direct Kubernetes API token review.</summary>
    Api,
    /// <summary>Selects gateway token review.</summary>
    Gateway
}

/// <summary>Kubernetes create or partial patch. Omitted values never become client-authored defaults.</summary>
public sealed class IdentityTemplateKubernetesFields : IdentityTemplateFields, IDisposable
{
    private readonly IdentityTemplateTokenReviewMode? _mode;
    private readonly IdentityTemplateNullableText? _host;
    private readonly IdentityTemplateNullableText? _gateway;
    private readonly IdentityTemplateNullableText? _pool;
    private readonly string? _ca;
    private readonly string? _audience;
    private readonly bool? _tls;
    private readonly SecretMaterial? _jwt;
    /// <summary>Copies the optional reviewer JWT and captures nullable host and gateway fields.</summary>
    public IdentityTemplateKubernetesFields(IdentityTemplateTokenReviewMode? tokenReviewMode = null,
        IdentityTemplateNullableText? kubernetesHost = null, string? caCertificate = null,
        bool? verifyTlsCertificate = null, SecretMaterial? tokenReviewerJwt = null,
        IdentityTemplateNullableText? gatewayId = null, IdentityTemplateNullableText? gatewayPoolId = null,
        string? allowedAudience = null) : base(IdentityTemplateAuthMethod.Kubernetes)
    {
        if (tokenReviewMode is { } mode && !Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(tokenReviewMode));
        if (kubernetesHost?.Value is { } host) ManagementJson.Text(host, 255);
        CheckGateway(gatewayId);
        CheckGateway(gatewayPoolId);
        IdentityTemplateWire.Text(caCertificate, 102400);
        IdentityTemplateWire.Text(allowedAudience, 1000);
        if (tokenReviewerJwt is not null) IdentityTemplateWire.ValidateSecret(tokenReviewerJwt, 65536, allowEmpty: true);
        _mode = tokenReviewMode;
        _host = kubernetesHost;
        _gateway = gatewayId;
        _pool = gatewayPoolId;
        _ca = caCertificate;
        _audience = allowedAudience;
        _tls = verifyTlsCertificate;
        _jwt = tokenReviewerJwt?.Copy();
    }

    private static void CheckGateway(IdentityTemplateNullableText? coordinate)
    {
        if (coordinate?.Value is { } value && !WireUuidFormat.IsValid(value))
            throw new ArgumentException("Invalid identity template gateway coordinate.");
    }

    internal override void Write(Utf8JsonWriter writer)
    {
        if (_mode is { } mode) writer.WriteString(propertyName: "tokenReviewMode", value: mode == IdentityTemplateTokenReviewMode.Api ? "api" : "gateway");
        IdentityTemplateWire.Nullable(writer, "kubernetesHost", _host);
        IdentityTemplateWire.String(writer, name: "caCert", value: _ca);
        if (_tls is { } tls) writer.WriteBoolean("verifyTlsCertificate", tls);
        IdentityTemplateWire.Secret(writer, "tokenReviewerJwt", _jwt);
        IdentityTemplateWire.Nullable(writer, "gatewayId", _gateway);
        IdentityTemplateWire.Nullable(writer, "gatewayPoolId", _pool);
        IdentityTemplateWire.String(writer, name: "allowedAudience", value: _audience);
    }
    /// <summary>Disposes the independent reviewer JWT copy.</summary>
    public void Dispose() => _jwt?.Dispose();
}

public static partial class IdentityTemplateOperations
{
    /// <summary>Builds a disposable LDAP template creation request after validating the required fields.</summary>
    public static ManagementRequest<IdentityTemplateSummary> CreateLdapIdentityTemplate(
        string organizationId, string name, IdentityTemplateLdapFields fields) => Create(ManagementDescriptors.IdentityTemplateOperations.CreateLdapIdentityTemplate, organizationId, name, fields);

    /// <summary>Builds a disposable Kubernetes template creation request using the supplied fields.</summary>
    public static ManagementRequest<IdentityTemplateSummary> CreateKubernetesIdentityTemplate(
        string organizationId, string name, IdentityTemplateKubernetesFields fields) => Create(ManagementDescriptors.IdentityTemplateOperations.CreateKubernetesIdentityTemplate, organizationId, name, fields);

    /// <summary>Builds a template configuration update. Omit the name to retain it.</summary>
    public static ManagementRequest<IdentityTemplateSummary> UpdateIdentityTemplateConfiguration(
        string organizationId, string templateId, IdentityTemplateFields fields, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(fields);
        return Update(ManagementDescriptors.IdentityTemplateOperations.UpdateIdentityTemplateConfiguration, organizationId, templateId, name, fields);
    }

    /// <summary>Build from independently approved fields, never from an untrusted request's Target.</summary>
    public static ManagementTarget IdentityTemplateCreateTarget(string organizationId, string name, IdentityTemplateFields fields)
    {
        ManagementJson.Text(name, 64);
        ArgumentNullException.ThrowIfNull(fields);
        fields.ValidateCreate();
        return IdentityTemplateWire.Intent(organizationId, resourceId: name, fields.Method, writer => WriteChange(writer, name, fields, create: true));
    }

    /// <summary>Builds independent approval for the selected name and configuration changes.</summary>
    public static ManagementTarget IdentityTemplateUpdateTarget(string organizationId, string templateId,
        string? name = null, IdentityTemplateFields? fields = null)
    {
        ManagementJson.Text(templateId);
        if (name is not null) ManagementJson.Text(name, 64);
        return IdentityTemplateWire.Intent(organizationId, resourceId: templateId, method: fields?.Method, writer => WriteChange(writer, name, fields, create: false));
    }

    /// <summary>Builds independent approval for the exact ordered identity unlink selection.</summary>
    public static ManagementTarget IdentityTemplateUnlinkTarget(string organizationId, string templateId, IReadOnlyList<string> identityIds)
    {
        string[] identities = CopyIdentities(identityIds);
        ManagementJson.Text(templateId);
        return IdentityTemplateWire.Intent(organizationId, resourceId: templateId, null, writer => WriteUnlink(writer, identities));
    }

    /// <summary>Builds a bounded unlink request. Returned rows do not prove runtime delivery.</summary>
    public static ManagementRequest<ManagementPage<IdentityTemplateUsage>> DeleteIdentityTemplateUsages(
        string organizationId, string templateId, IReadOnlyList<string> identityIds) =>
        DeleteUsages(ManagementDescriptors.IdentityTemplateOperations.DeleteIdentityTemplateUsages,
            organizationId, templateId, identityIds);

    private static ManagementRequest<ManagementPage<IdentityTemplateUsage>> DeleteUsages(
        ManagementDescriptor<ManagementPage<IdentityTemplateUsage>, DeleteIdentityAuthTemplateUsageEvidence> descriptor,
        string organizationId, string templateId, IReadOnlyList<string> identityIds)
    {
        string[] identities = CopyIdentities(identityIds);
        return ManagementRequest<ManagementPage<IdentityTemplateUsage>>.Create<DeleteIdentityAuthTemplateUsageEvidence>(
            descriptor, body => ManagementWire.DeleteIdentityAuthTemplateUsage(templateId, body!), TemplatePath(templateId) + "/delete-usage", IdentityTemplateUnlinkTarget(organizationId, templateId, identities),
            writer => WriteUnlink(writer, identities), (wire, _) => wire.Body.Usage(identities));
    }

    private static ManagementRequest<IdentityTemplateSummary> Create(ManagementDescriptor<IdentityTemplateSummary, CreateIdentityAuthTemplateEvidence> descriptor, string organizationId, string name, IdentityTemplateFields fields) =>
        ManagementRequest<IdentityTemplateSummary>.Create<CreateIdentityAuthTemplateEvidence>(descriptor, body => ManagementWire.CreateIdentityAuthTemplate(body!), "/api/v1/identity-templates", IdentityTemplateCreateTarget(organizationId, name, fields),
            writer => WriteChange(writer, name, fields, create: true), (wire, _) => wire.Body.Single(org: organizationId, name: name, method: fields.Method));

    private static ManagementRequest<IdentityTemplateSummary> Update(ManagementDescriptor<IdentityTemplateSummary, UpdateIdentityAuthTemplateEvidence> descriptor, string organizationId, string templateId,
        string? name, IdentityTemplateFields? fields) =>
        ManagementRequest<IdentityTemplateSummary>.Create<UpdateIdentityAuthTemplateEvidence>(descriptor, body => ManagementWire.UpdateIdentityAuthTemplate(templateId, body!), TemplatePath(templateId), IdentityTemplateUpdateTarget(organizationId, templateId, name, fields),
            writer => WriteChange(writer, name, fields, create: false), (wire, _) => wire.Body.Single(org: organizationId, id: templateId, name, method: fields?.Method));

    private static void WriteChange(Utf8JsonWriter writer, string? name, IdentityTemplateFields? fields, bool create)
    {
        writer.WriteStartObject();
        if (name is not null) writer.WriteString(propertyName: "name", value: name);
        if (create) writer.WriteString(propertyName: "authMethod", value: IdentityTemplateWire.NativeMethod(fields!.Method));
        if (fields is not null)
        {
            writer.WriteStartObject("templateFields");
            fields.Write(writer);
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }

    private static string[] CopyIdentities(IReadOnlyList<string> identityIds)
    {
        ArgumentNullException.ThrowIfNull(identityIds);
        if (identityIds.Count > 1000) throw new ArgumentException("Identity selection exceeds its local budget.");
        string[] identities = identityIds.ToArray();
        foreach (string identity in identities) ManagementJson.Text(identity);
        if (identities.Distinct(StringComparer.Ordinal).Count() != identities.Length)
            throw new ArgumentException("Duplicate identity selection.");
        return identities;
    }

    private static void WriteUnlink(Utf8JsonWriter writer, string[] identities)
    {
        writer.WriteStartObject();
        writer.WriteStartArray("identityIds");
        foreach (string identity in identities) writer.WriteStringValue(identity);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
}
