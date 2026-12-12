using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Gateways;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native proxy credential placement strategy.</summary>
public enum ProxiedServiceCredentialRole { /** <summary>Rewrites a selected outgoing header.</summary> */ HeaderRewrite, /** <summary>Substitutes selected credential placeholders.</summary> */ CredentialSubstitution }

/// <summary>Native purpose of a rewritten credential header.</summary>
public enum ProxiedServiceHeaderPurpose { /** <summary>Places the username component.</summary> */ Username, /** <summary>Places the password component.</summary> */ Password }

/// <summary>Explicit request surfaces admitted for native substitution.</summary>
public enum ProxiedServiceSubstitutionSurface { /** <summary>Substitutes within request headers.</summary> */ Header, /** <summary>Substitutes within the URL path.</summary> */ Path, /** <summary>Substitutes within URL query fields.</summary> */ Query, /** <summary>Substitutes within the request body.</summary> */ Body }

/// <summary>Immutable copied protected credential selectors; no secret retrieval or principal acquisition.</summary>
public sealed class ProxiedServiceCredentialInput : IDisposable
{
    private readonly Lock _gate = new();
    private byte[]? _body;
    /// <summary>Copies bounded credential selectors and optional placeholder material into an owned body; acquires no secret.</summary>
    public ProxiedServiceCredentialInput(ProxiedServiceCredentialRole role, string? dynamicSecretField = null,
        string? dynamicSecretName = null, string? headerName = null, string? headerPrefix = null,
        ProxiedServiceHeaderPurpose? headerPurpose = null, string? placeholderKey = null,
        SecretMaterial? placeholderValue = null, string? secretKey = null,
        IEnumerable<ProxiedServiceSubstitutionSurface>? substitutionSurfaces = null)
    {
        string wireRole = RoleName(role);
        foreach (string? value in new[] { dynamicSecretField, dynamicSecretName, headerName, placeholderKey, secretKey })
            GatewayJson.InputText(value, maximum: 255, minimum: 1);
        GatewayJson.InputText(headerPrefix, 255);
        string? purpose = PurposeName(headerPurpose);
        string[]? surfaces = CopySurfaces(substitutionSurfaces);
        using SecretMaterial? ownedPlaceholder = placeholderValue?.Copy();
        ownedPlaceholder?.Use(static characters =>
        {
            if (characters.Length is 0 or > 255) throw new ArgumentException("Invalid proxied service placeholder budget.");
        });
        _body = GatewayJson.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "role", value: wireRole);
            GatewayJson.WriteOptionalText(writer, property: "dynamicSecretField", text: dynamicSecretField);
            GatewayJson.WriteOptionalText(writer, property: "dynamicSecretName", text: dynamicSecretName);
            GatewayJson.WriteOptionalText(writer, property: "headerName", text: headerName);
            GatewayJson.WriteOptionalText(writer, property: "headerPrefix", text: headerPrefix);
            GatewayJson.WriteOptionalText(writer, property: "headerPurpose", text: purpose);
            GatewayJson.WriteOptionalText(writer, property: "placeholderKey", text: placeholderKey);
            ownedPlaceholder?.Use(writer, static (characters, w) => w.WriteString("placeholderValue", characters));
            GatewayJson.WriteOptionalText(writer, property: "secretKey", text: secretKey);
            WriteSurfaces(writer, surfaces);
            writer.WriteEndObject();
        });
    }

    private static string RoleName(ProxiedServiceCredentialRole role) => role switch
    {
        ProxiedServiceCredentialRole.HeaderRewrite => "header-rewrite",
        ProxiedServiceCredentialRole.CredentialSubstitution => "credential-substitution",
        _ => throw new ArgumentException("Invalid proxied service credential role.")
    };

    private static string? PurposeName(ProxiedServiceHeaderPurpose? purpose) => purpose switch
    {
        null => null,
        ProxiedServiceHeaderPurpose.Username => "username",
        ProxiedServiceHeaderPurpose.Password => "password",
        _ => throw new ArgumentException("Invalid proxied service header purpose.")
    };

    private static string[]? CopySurfaces(IEnumerable<ProxiedServiceSubstitutionSurface>? selection)
    {
        string[]? surfaces = selection?.Take(1001).Select(value => value switch
        {
            ProxiedServiceSubstitutionSurface.Header => "header",
            ProxiedServiceSubstitutionSurface.Path => "path",
            ProxiedServiceSubstitutionSurface.Query => "query",
            ProxiedServiceSubstitutionSurface.Body => "body",
            _ => throw new ArgumentException("Invalid proxied service substitution surface.")
        }).ToArray();
        if (surfaces?.Length is 0 or > 1000) throw new ArgumentException("Invalid proxied service substitution count.");
        return surfaces;
    }

    private static void WriteSurfaces(Utf8JsonWriter writer, string[]? surfaces)
    {
        if (surfaces is null) return;
        writer.WriteStartArray("substitutionSurfaces");
        foreach (string surface in surfaces) writer.WriteStringValue(surface);
        writer.WriteEndArray();
    }

    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_body is null, this);
            writer.WriteRawValue(_body);
        }
    }
    /// <summary>Clears the owned serialized selector/material body and prevents further serialization.</summary>
    public void Dispose() { lock (_gate) { if (_body is not null) CryptographicOperations.ZeroMemory(_body); _body = null; } }
    /// <summary>Returns a marker without credential selectors or placeholder material.</summary>
    public override string ToString() => "[ProxiedServiceCredentialInput]";
}

/// <summary>Owns an immutable credential/body copy; disposal performs no remote cleanup.</summary>
public sealed class ProxiedServiceCreation : IDisposable
{
    private readonly Lock _gate = new();
    private byte[]? _body;
    /// <summary>Gets the selected proxy service name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the selected project identifier.</summary>
    [JsonIgnore] public string ProjectId { get; }
    /// <summary>Copies one to 1000 credential inputs into its independent body; caller retains ownership of inputs.</summary>
    public ProxiedServiceCreation(string projectId, string environment, string name, string hostPattern,
        IEnumerable<ProxiedServiceCredentialInput> credentials, string? secretPath = null, bool? isEnabled = null)
    {
        ManagementJson.Text(projectId);
        ManagementJson.Text(environment);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(hostPattern);
        GatewayJson.InputText(name, maximum: 64, minimum: 1);
        GatewayJson.InputText(hostPattern, maximum: 255, minimum: 1);
        GatewayJson.InputText(secretPath, 16384);
        Name = name;
        ProjectId = projectId;
        ProxiedServiceCredentialInput[] copy = ProxiedServiceInput.Copy(credentials);
        _body = GatewayJson.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectId", value: projectId);
            writer.WriteString(propertyName: "environment", value: environment);
            writer.WriteString(propertyName: "name", value: name);
            writer.WriteString(propertyName: "hostPattern", value: hostPattern);
            ProxiedServiceInput.WriteCredentials(writer, copy);
            if (secretPath is not null) writer.WriteString(propertyName: "secretPath", value: secretPath);
            if (isEnabled is { } enabled) writer.WriteBoolean("isEnabled", enabled);
            writer.WriteEndObject();
        });
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate) { ObjectDisposedException.ThrowIf(_body is null, this); writer.WriteRawValue(_body); }
    }
    /// <summary>Clears the owned creation body without deleting provider configuration.</summary>
    public void Dispose() { lock (_gate) { if (_body is not null) CryptographicOperations.ZeroMemory(_body); _body = null; } }
    /// <summary>Returns a marker without creation settings or credential selectors.</summary>
    public override string ToString() => "[ProxiedServiceCreation]";
}

/// <summary>Owned optional proxy patch body; null fields remain omitted rather than cleared.</summary>
public sealed class ProxiedServiceUpdate : IDisposable
{
    private readonly Lock _gate = new();
    private byte[]? _body;
    /// <summary>Copies optional credential inputs into an owned body; null credentials omit the field and explicit arrays must be nonempty.</summary>
    public ProxiedServiceUpdate(string? name = null, string? hostPattern = null, bool? isEnabled = null,
        IEnumerable<ProxiedServiceCredentialInput>? credentials = null)
    {
        GatewayJson.InputText(name, maximum: 64, minimum: 1);
        GatewayJson.InputText(hostPattern, maximum: 255, minimum: 1);
        ProxiedServiceCredentialInput[]? copy = credentials is null ? null : ProxiedServiceInput.Copy(credentials);
        _body = GatewayJson.Serialize(writer =>
        {
            writer.WriteStartObject();
            if (name is not null) writer.WriteString(propertyName: "name", value: name);
            if (hostPattern is not null) writer.WriteString(propertyName: "hostPattern", value: hostPattern);
            if (isEnabled is { } enabled) writer.WriteBoolean("isEnabled", enabled);
            if (copy is not null) ProxiedServiceInput.WriteCredentials(writer, copy);
            writer.WriteEndObject();
        });
    }
    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate) { ObjectDisposedException.ThrowIf(_body is null, this); writer.WriteRawValue(_body); }
    }
    /// <summary>Clears the owned patch body and prevents further serialization.</summary>
    public void Dispose() { lock (_gate) { if (_body is not null) CryptographicOperations.ZeroMemory(_body); _body = null; } }
    /// <summary>Returns a marker without patch contents.</summary>
    public override string ToString() => "[ProxiedServiceUpdate]";
}

/// <summary>Native credential metadata; open response role/purpose/surface strings are not restricted to input enums.</summary>
public sealed class ProxiedServiceCredentialSummary : IDisposable
{
    internal ProxiedServiceCredentialSummary(GatewayResponseFields value, string serviceId, bool access)
    {
        Id = GatewayJson.Uuid(value.Id);
        ServiceId = GatewayJson.Uuid(value.ServiceId);
        MembershipWireRow.Equal(value.ServiceId, serviceId);
        Role = value.Role.Required;
        CallerCanLease = access ? value.CallerCanLease.Field() : default;
        DynamicSecretField = value.DynamicSecretField.Field(nullable: true);
        DynamicSecretName = value.DynamicSecretName.Field(nullable: true);
        HeaderName = value.HeaderName.Field(nullable: true);
        HeaderPrefix = value.HeaderPrefix.Field(nullable: true);
        HeaderPurpose = value.HeaderPurpose.Field(nullable: true);
        PlaceholderKey = value.PlaceholderKey.Field(nullable: true);
        SecretKey = value.SecretKey.Field(nullable: true);
        SubstitutionSurfaces = MembershipWireRow.Collection(value.SubstitutionSurfaces, nullable: true);
        PlaceholderValue = value.PlaceholderValue.Field(nullable: true);
    }
    /// <summary>Gets the returned credential configuration UUID.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the owning service UUID verified against the returned service.</summary>
    [JsonIgnore] public string ServiceId { get; }
    /// <summary>Gets the open native placement-role string without constraining it to input enums.</summary>
    [JsonIgnore] public string Role { get; }
    /// <summary>Gets the provider-authored lease affordance when returned, not independently verified capability.</summary>
    [JsonIgnore] public ProjectField<bool> CallerCanLease { get; }
    /// <summary>Gets the dynamic-secret field selector, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DynamicSecretField { get; }
    /// <summary>Gets the dynamic-secret name, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DynamicSecretName { get; }
    /// <summary>Gets the header name, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> HeaderName { get; }
    /// <summary>Gets the header prefix; empty remains distinct from null.</summary>
    [JsonIgnore] public ProjectField<string> HeaderPrefix { get; }
    /// <summary>Gets open native header-purpose text, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> HeaderPurpose { get; }
    /// <summary>Gets the placeholder key, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> PlaceholderKey { get; }
    /// <summary>Gets the placeholder field. Read <c>Value</c> only when <c>IsPresent</c> is true and <c>IsNull</c> is false. Dispose this summary to clear the owned material.</summary>
    [JsonIgnore] public ProjectField<SecretMaterial> PlaceholderValue { get; }
    /// <summary>Gets the secret key selector, not a secret value.</summary>
    [JsonIgnore] public ProjectField<string> SecretKey { get; }
    /// <summary>Gets open native surface strings; null differs from an explicit empty collection.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<string>> SubstitutionSurfaces { get; }
    /// <summary>Disposes owned placeholder material without changing proxy configuration.</summary>
    public void Dispose()
    {
        if (PlaceholderValue.IsPresent && !PlaceholderValue.IsNull) PlaceholderValue.Value.Dispose();
    }
    /// <summary>Returns a marker without placeholder material or credential selectors.</summary>
    public override string ToString() => "[ProxiedServiceCredentialSummary]";
}

/// <summary>Owned proxy metadata and credential projections; dispose to release every placeholder buffer.</summary>
public sealed class ProxiedServiceSummary : IDisposable
{
    internal ProxiedServiceSummary(GatewayResponseFields value, ProxiedServiceProjection projection,
        string? id = null, string? name = null)
    {
        if (id is not null) MembershipWireRow.Equal(value.Id, id);
        if (name is not null) MembershipWireRow.Equal(value.Name, name);
        Id = GatewayJson.Uuid(value.Id);
        Name = value.Name.Required;
        FolderId = GatewayJson.Uuid(value.FolderId);
        HostPattern = value.HostPattern.Required;
        CreatedAt = GatewayJson.Timestamp(value.CreatedAt);
        UpdatedAt = GatewayJson.Timestamp(value.UpdatedAt);
        IsEnabled = value.IsEnabled.Field();
        LastUsedAt = GatewayJson.OptionalTimestamp(value.LastUsedAt);
        if (projection == ProxiedServiceProjection.Deleted) return;
        bool includeAccess = projection switch
        {
            ProxiedServiceProjection.Read => true,
            ProxiedServiceProjection.CreatedOrUpdated => false,
            _ => throw new ManagementContractException(SecretErrorCode.Unknown)
        };
        if (includeAccess) CanProxy = value.CanProxy.Required;
        Credentials = ProjectField<IReadOnlyList<ProxiedServiceCredentialSummary>>.Present(
            Array.AsReadOnly(value.Credentials.Required.Select(credential =>
                new ProxiedServiceCredentialSummary(credential, Id, includeAccess)).ToArray()));
    }
    /// <summary>Gets the returned service UUID.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned service name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned folder UUID without inventing broader scope attestation.</summary>
    [JsonIgnore] public string FolderId { get; }
    /// <summary>Gets the protected backend host pattern, not an active backend connection.</summary>
    [JsonIgnore] public string HostPattern { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets the enabled switch. When <c>IsPresent</c> is false, the response omitted the switch; it did not report that the service is disabled.</summary>
    [JsonIgnore] public ProjectField<bool> IsEnabled { get; }
    /// <summary>Gets the reported last-use timestamp, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> LastUsedAt { get; }
    /// <summary>Gets the provider-authored proxy affordance for read results; mutation results leave it null.</summary>
    [JsonIgnore] public bool? CanProxy { get; }
    /// <summary>Gets owned credential summaries; a present empty list differs from omission.</summary>
    [JsonIgnore] public ProjectField<IReadOnlyList<ProxiedServiceCredentialSummary>> Credentials { get; }
    /// <summary>Disposes all owned credential placeholder material without remote cleanup.</summary>
    public void Dispose()
    {
        if (Credentials.IsPresent)
            foreach (var credential in Credentials.Value) credential.Dispose();
    }
    /// <summary>Returns a marker without proxy configuration or credentials.</summary>
    public override string ToString() => "[ProxiedServiceSummary]";
}

/// <summary>Owned proxy-service inventory response with protected project-slug metadata.</summary>
public sealed class ProxiedServiceList : IDisposable
{
    internal ProxiedServiceList(GatewayResponseFields value)
    {
        ProjectSlug = value.ProjectSlug.Required;
        Services = Array.AsReadOnly(value.Services.Required.Select(service =>
            new ProxiedServiceSummary(service, ProxiedServiceProjection.Read)).ToArray());
    }
    /// <summary>Gets the native returned project slug.</summary>
    [JsonIgnore] public string ProjectSlug { get; }
    /// <summary>Gets owned returned service summaries; dispose the list after inspection.</summary>
    [JsonIgnore] public IReadOnlyList<ProxiedServiceSummary> Services { get; }
    /// <summary>Disposes every owned returned service summary.</summary>
    public void Dispose() { foreach (var service in Services) service.Dispose(); }
    /// <summary>Returns a marker without service inventory contents.</summary>
    public override string ToString() => "[ProxiedServiceList]";
}
