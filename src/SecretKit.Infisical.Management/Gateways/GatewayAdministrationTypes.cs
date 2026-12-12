using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Gateways;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native GCP gateway authentication strategy.</summary>
public enum GatewayGcpType { /** <summary>Selects Compute Engine proof.</summary> */ Gce, /** <summary>Selects IAM proof.</summary> */ Iam }
/// <summary>Native Kubernetes gateway token-review route.</summary>
public enum GatewayTokenReviewMode { /** <summary>Uses direct API token review.</summary> */ Api, /** <summary>Uses gateway token review.</summary> */ Gateway }
/// <summary>Known gateway authentication response branches; identity is response-only in this input surface.</summary>
public enum GatewayAuthenticationMethod { /** <summary>AWS authentication configuration.</summary> */ Aws, /** <summary>GCP authentication configuration.</summary> */ Gcp, /** <summary>Kubernetes authentication configuration.</summary> */ Kubernetes, /** <summary>Enrollment-token authentication configuration.</summary> */ Token, /** <summary>Returned existing identity association.</summary> */ Identity }

/// <summary>Supplied nullable UUID. No wrapper means omission, not JSON null.</summary>
public sealed class GatewayNullableId
{
    /// <summary>Captures an explicit nullable UUID; no wrapper means omission.</summary>
    public GatewayNullableId(string? value)
    {
        if (value is not null) GatewayJson.UuidInput(value);
        Value = value;
    }
    /// <summary>Gets the selected UUID or explicit null.</summary>
    [JsonIgnore] public string? Value { get; }
    /// <summary>Returns a marker without UUID coordinates.</summary>
    public override string ToString() => "[GatewayNullableId]";
}

/// <summary>Copied, disposable, typed gateway authentication input. No identity request branch is published.</summary>
public sealed class GatewayAuthenticationInput : IDisposable
{
    private readonly Lock _gate = new();
    private byte[]? _body;
    private GatewayAuthenticationInput(Action<Utf8JsonWriter> write) => _body = GatewayJson.Serialize(write);

    // field-17354/17358 permit empty strings and omission independently; no SDK defaults.
    /// <summary>Copies AWS selector configuration; null omits and empty strings remain explicit.</summary>
    public static GatewayAuthenticationInput Aws(string? allowedAccountIds = null, string? allowedPrincipalArns = null)
    {
        GatewayJson.InputText(allowedAccountIds, 4096);
        GatewayJson.InputText(allowedPrincipalArns, 4096);
        return new(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "method", value: "aws");
            if (allowedAccountIds is not null) writer.WriteString(propertyName: "allowedAccountIds", value: allowedAccountIds);
            if (allowedPrincipalArns is not null) writer.WriteString(propertyName: "allowedPrincipalArns", value: allowedPrincipalArns);
            writer.WriteEndObject();
        });
    }

    /// <summary>Copies GCP selectors and optional type without credential discovery.</summary>
    public static GatewayAuthenticationInput Gcp(string? allowedProjects = null, string? allowedServiceAccounts = null,
        string? allowedZones = null, GatewayGcpType? type = null)
    {
        foreach (string? value in new[] { allowedProjects, allowedServiceAccounts, allowedZones }) GatewayJson.InputText(value, 1024);
        string? wireType = type switch
        {
            null => null,
            GatewayGcpType.Gce => "gce",
            GatewayGcpType.Iam => "iam",
            _ => throw new ArgumentException("Invalid gateway GCP type.")
        };
        return new(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "method", value: "gcp");
            if (allowedProjects is not null) writer.WriteString(propertyName: "allowedProjects", value: allowedProjects);
            if (allowedServiceAccounts is not null) writer.WriteString(propertyName: "allowedServiceAccounts", value: allowedServiceAccounts);
            if (allowedZones is not null) writer.WriteString(propertyName: "allowedZones", value: allowedZones);
            if (wireType is not null) writer.WriteString(propertyName: "type", value: wireType);
            writer.WriteEndObject();
        });
    }

    private static string? ReviewMode(GatewayTokenReviewMode? mode) => mode switch
    {
        null => null,
        GatewayTokenReviewMode.Api => "api",
        GatewayTokenReviewMode.Gateway => "gateway",
        _ => throw new ArgumentException("Invalid gateway token review mode.")
    };

    /// <summary>Copies Kubernetes reviewer material into the owned serialized body; caller retains the original token.</summary>
    public static GatewayAuthenticationInput Kubernetes(string allowedNames, string allowedNamespaces,
        string? allowedAudience = null, string? caCertificate = null, GatewayNullableId? gatewayId = null,
        GatewayNullableId? gatewayPoolId = null, string? kubernetesHost = null, SecretMaterial? tokenReviewerJwt = null,
        GatewayTokenReviewMode? tokenReviewMode = null, bool? verifyTlsCertificate = null)
    {
        ArgumentNullException.ThrowIfNull(allowedNames);
        ArgumentNullException.ThrowIfNull(allowedNamespaces);
        GatewayJson.InputText(allowedNames, 1024);
        GatewayJson.InputText(allowedNamespaces, 1024);
        GatewayJson.InputText(allowedAudience, 255);
        GatewayJson.InputText(caCertificate, 10240);
        GatewayJson.InputText(kubernetesHost, maximum: 255, minimum: 1);
        string? mode = ReviewMode(tokenReviewMode);
        using SecretMaterial? ownedJwt = tokenReviewerJwt?.Copy();
        ownedJwt?.Use(static characters =>
        {
            if (characters.Length > 8192) throw new ArgumentException("Invalid gateway JWT budget.");
        });
        return new(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "method", value: "kubernetes");
            writer.WriteString(propertyName: "allowedNames", value: allowedNames);
            writer.WriteString(propertyName: "allowedNamespaces", value: allowedNamespaces);
            GatewayJson.WriteOptionalText(writer, property: "allowedAudience", text: allowedAudience);
            GatewayJson.WriteOptionalText(writer, property: "caCertificate", text: caCertificate);
            if (gatewayId is not null) writer.WriteString(propertyName: "gatewayId", gatewayId.Value);
            if (gatewayPoolId is not null) writer.WriteString(propertyName: "gatewayPoolId", gatewayPoolId.Value);
            GatewayJson.WriteOptionalText(writer, property: "kubernetesHost", text: kubernetesHost);
            ownedJwt?.Use(writer, static (characters, w) => w.WriteString("tokenReviewerJwt", characters));
            GatewayJson.WriteOptionalText(writer, property: "tokenReviewMode", text: mode);
            if (verifyTlsCertificate is { } verify) writer.WriteBoolean("verifyTlsCertificate", verify);
            writer.WriteEndObject();
        });
    }

    /// <summary>Selects native token authentication without issuing an enrollment token.</summary>
    public static GatewayAuthenticationInput Token() => new(writer =>
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "method", value: "token");
        writer.WriteEndObject();
    });

    internal void Write(Utf8JsonWriter writer)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_body is null, this);
            writer.WritePropertyName("authMethod");
            writer.WriteRawValue(_body);
        }
    }
    /// <summary>Clears the owned serialized authentication body and prevents further serialization.</summary>
    public void Dispose() { lock (_gate) { if (_body is not null) CryptographicOperations.ZeroMemory(_body); _body = null; } }
    /// <summary>Returns a marker without authentication settings or material.</summary>
    public override string ToString() => "[GatewayAuthenticationInput]";
}

/// <summary>Gateway creation settings borrowing an explicitly selected authentication input.</summary>
public sealed class GatewayCreation
{
    private readonly GatewayAuthenticationInput _authentication;
    /// <summary>Gets the selected gateway name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Captures the name and borrowed authentication input; keep it alive through request construction.</summary>
    public GatewayCreation(string name, GatewayAuthenticationInput authentication)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(authentication);
        GatewayJson.InputText(name, maximum: 64, minimum: 1);
        Name = name;
        _authentication = authentication;
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "name", value: Name);
        _authentication.Write(writer);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without gateway creation settings.</summary>
    public override string ToString() => "[GatewayCreation]";
}

/// <summary>Optional native gateway patch fields; omitted fields remain omitted.</summary>
public sealed class GatewayUpdate
{
    private readonly string? _name;
    private readonly GatewayAuthenticationInput? _authentication;
    /// <summary>Captures an optional name and borrowed authentication input; null omits each field.</summary>
    public GatewayUpdate(string? name = null, GatewayAuthenticationInput? authentication = null)
    {
        GatewayJson.InputText(name, maximum: 64, minimum: 1);
        _name = name;
        _authentication = authentication;
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        if (_name is not null) writer.WriteString(propertyName: "name", value: _name);
        _authentication?.Write(writer);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without patch settings.</summary>
    public override string ToString() => "[GatewayUpdate]";
}

/// <summary>Independently published success configuration. Open response strings remain strings, not input enums.</summary>
public sealed class GatewayAuthenticationSummary
{
    internal GatewayAuthenticationSummary(GatewayResponseFields value)
    {
        Method = value.Method.Required switch
        {
            "aws" => GatewayAuthenticationMethod.Aws,
            "gcp" => GatewayAuthenticationMethod.Gcp,
            "kubernetes" => GatewayAuthenticationMethod.Kubernetes,
            "token" => GatewayAuthenticationMethod.Token,
            "identity" => GatewayAuthenticationMethod.Identity,
            _ => throw new ManagementContractException(SecretErrorCode.Unknown)
        };
        GatewayResponseFields config = value.Config.Required;
        if (Method is GatewayAuthenticationMethod.Aws or GatewayAuthenticationMethod.Gcp or GatewayAuthenticationMethod.Kubernetes)
        {
            Id = GatewayJson.Uuid(config.Id);
            CreatedAt = GatewayJson.Timestamp(config.CreatedAt);
            UpdatedAt = GatewayJson.Timestamp(config.UpdatedAt);
        }
        if (Method == GatewayAuthenticationMethod.Aws)
        {
            AllowedAccountIds = config.AllowedAccountIds.Required;
            AllowedPrincipalArns = config.AllowedPrincipalArns.Required;
        }
        if (Method == GatewayAuthenticationMethod.Gcp)
        {
            AllowedProjects = config.AllowedProjects.Required;
            AllowedServiceAccounts = config.AllowedServiceAccounts.Required;
            AllowedZones = config.AllowedZones.Required;
            Type = config.Type.Required;
        }
        if (Method == GatewayAuthenticationMethod.Identity)
        {
            IdentityId = config.IdentityId.Required;
            IdentityName = GatewayJson.RequiredNullableText(config.IdentityName);
        }
        if (Method == GatewayAuthenticationMethod.Kubernetes)
        {
            AllowedAudience = config.AllowedAudience.Required;
            AllowedNames = config.AllowedNames.Required;
            AllowedNamespaces = config.AllowedNamespaces.Required;
            CaCertificate = config.CaCertificate.Required;
            GatewayId = GatewayJson.RequiredNullableText(config.GatewayId);
            GatewayPoolId = GatewayJson.RequiredNullableText(config.GatewayPoolId);
            HasTokenReviewerJwt = config.HasTokenReviewerJwt.Required;
            KubernetesHost = config.KubernetesHost.Required;
            TokenReviewMode = config.TokenReviewMode.Required;
            VerifyTlsCertificate = config.VerifyTlsCertificate.Required;
        }
    }
    /// <summary>Gets the native returned authentication branch.</summary>
    [JsonIgnore] public GatewayAuthenticationMethod Method { get; }
    /// <summary>Gets configuration UUID for AWS, GCP or Kubernetes; other branches leave it null.</summary>
    [JsonIgnore] public string? Id { get; }
    /// <summary>Gets returned configuration creation time, or null when this branch has none.</summary>
    [JsonIgnore] public string? CreatedAt { get; }
    /// <summary>Gets returned configuration update time, or null when this branch has none.</summary>
    [JsonIgnore] public string? UpdatedAt { get; }
    /// <summary>Gets AWS account selectors; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedAccountIds { get; }
    /// <summary>Gets AWS principal ARN selectors; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedPrincipalArns { get; }
    /// <summary>Gets GCP project selectors; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedProjects { get; }
    /// <summary>Gets GCP service-account selectors; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedServiceAccounts { get; }
    /// <summary>Gets GCP zone selectors; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedZones { get; }
    /// <summary>Gets open native GCP type text without narrowing it to input enums.</summary>
    [JsonIgnore] public string? Type { get; }
    /// <summary>Gets returned identity coordinate for the identity branch.</summary>
    [JsonIgnore] public string? IdentityId { get; }
    /// <summary>Gets returned identity name, or null when absent or for another branch.</summary>
    [JsonIgnore] public string? IdentityName { get; }
    /// <summary>Gets Kubernetes audience constraint; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedAudience { get; }
    /// <summary>Gets Kubernetes service-account name constraints; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedNames { get; }
    /// <summary>Gets Kubernetes namespace constraints; other branches leave this null.</summary>
    [JsonIgnore] public string? AllowedNamespaces { get; }
    /// <summary>Gets Kubernetes CA certificate text; other branches leave this null.</summary>
    [JsonIgnore] public string? CaCertificate { get; }
    /// <summary>Gets returned Kubernetes gateway coordinate, or null for explicit null or another branch.</summary>
    [JsonIgnore] public string? GatewayId { get; }
    /// <summary>Gets returned Kubernetes gateway-pool coordinate, or null for explicit null or another branch.</summary>
    [JsonIgnore] public string? GatewayPoolId { get; }
    /// <summary>Gets reviewer-token presence metadata for Kubernetes; no token material is exported.</summary>
    [JsonIgnore] public bool? HasTokenReviewerJwt { get; }
    /// <summary>Gets Kubernetes host text; other branches leave this null.</summary>
    [JsonIgnore] public string? KubernetesHost { get; }
    /// <summary>Gets open native review-mode text; other branches leave this null.</summary>
    [JsonIgnore] public string? TokenReviewMode { get; }
    /// <summary>Gets reported provider-side TLS-verification state; other branches leave this null.</summary>
    [JsonIgnore] public bool? VerifyTlsCertificate { get; }
    /// <summary>Returns a marker without authentication configuration.</summary>
    public override string ToString() => "[GatewayAuthenticationSummary]";
}

/// <summary>Returned gateway configuration and heartbeat metadata, not deployment or current connectivity proof.</summary>
public sealed class GatewaySummary
{
    internal GatewaySummary(GatewayResponseFields value, string? id = null, string? name = null)
    {
        if (id is not null) MembershipWireRow.Equal(value.Id, id);
        if (name is not null) MembershipWireRow.Equal(value.Name, name);
        Id = GatewayJson.Uuid(value.Id);
        Name = value.Name.Required;
        CreatedAt = GatewayJson.Timestamp(value.CreatedAt);
        UpdatedAt = GatewayJson.Timestamp(value.UpdatedAt);
        CanRevoke = value.CanRevoke.Required;
        Authentication = new(value.AuthMethod.Required);
        DirectAddress = value.DirectAddress.Field(nullable: true);
        DirectHeartbeat = GatewayJson.OptionalTimestamp(value.DirectHeartbeat);
        Heartbeat = GatewayJson.OptionalTimestamp(value.Heartbeat);
        HeartbeatTTL = value.HeartbeatTTL.Field(nullable: true);
        _ = GatewayJson.OptionalUuid(value.IdentityId);
        IdentityId = value.IdentityId.Field(nullable: true);
        _ = GatewayJson.OptionalUuid(value.RelayId);
        RelayId = value.RelayId.Field(nullable: true);
    }
    /// <summary>Gets the returned gateway UUID matched to selection when requested.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned gateway name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned gateway creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned gateway update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets the provider-authored revoke affordance; not an independent permission probe.</summary>
    [JsonIgnore] public bool CanRevoke { get; }
    /// <summary>Gets the typed returned authentication configuration.</summary>
    [JsonIgnore] public GatewayAuthenticationSummary Authentication { get; }
    /// <summary>Gets direct-address text, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> DirectAddress { get; }
    /// <summary>Gets direct-heartbeat time; it does not establish current reachability.</summary>
    [JsonIgnore] public ProjectField<string> DirectHeartbeat { get; }
    /// <summary>Gets reported heartbeat time, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> Heartbeat { get; }
    /// <summary>Gets native heartbeat TTL without deriving a local liveness guarantee.</summary>
    [JsonIgnore] public ProjectField<double> HeartbeatTTL { get; }
    /// <summary>Gets returned identity UUID, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> IdentityId { get; }
    /// <summary>Gets returned relay UUID, preserving omission and explicit null.</summary>
    [JsonIgnore] public ProjectField<string> RelayId { get; }
    /// <summary>Returns a marker without heartbeat or address details.</summary>
    public override string ToString() => "[GatewaySummary]";
}

/// <summary>Caller-owned enrollment material; disposal does not revoke it or enroll an agent.</summary>
public sealed class GatewayEnrollmentToken : IDisposable
{
    internal GatewayEnrollmentToken(GatewayResponseFields value)
    {
        ExpiresAt = GatewayJson.Timestamp(value.ExpiresAt);
        Material = value.Token.Required;
    }
    /// <summary>Gets the provider-reported enrollment expiry timestamp.</summary>
    [JsonIgnore] public string ExpiresAt { get; }
    /// <summary>Gets owned enrollment material; revealing it creates ordinary plaintext.</summary>
    [JsonIgnore] public SecretMaterial Material { get; }
    /// <summary>Disposes enrollment material without revoking it or enrolling an agent.</summary>
    public void Dispose() => Material.Dispose();
    /// <summary>Returns a marker without enrollment material.</summary>
    public override string ToString() => "[GatewayEnrollmentToken]";
}
