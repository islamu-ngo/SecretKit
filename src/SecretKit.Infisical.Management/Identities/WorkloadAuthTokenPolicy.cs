using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A null argument omits; Null sends explicit JSON null.</summary>
public sealed class WorkloadAuthNullableText
{
    private WorkloadAuthNullableText(string? value) => Value = value;
    internal string? Value { get; }
    /// <summary>Selects an explicit JSON null rather than omission.</summary>
    public static WorkloadAuthNullableText Null() => new(null);
    /// <summary>Selects an explicit bounded string value, including an empty string when admitted.</summary>
    public static WorkloadAuthNullableText FromValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        WorkloadAuthJson.Text(value);
        return new(value);
    }
    /// <summary>Returns a marker without nullable input contents.</summary>
    public override string ToString() => "[WorkloadAuthNullableText]";
}

/// <summary>Native optional policy. Empty trusted-IP arrays and zero values remain explicit.</summary>
public sealed class WorkloadAuthTokenPolicy
{
    /// <summary>Copies optional token policy; null omits fields and an empty trusted-IP array stays explicit.</summary>
    public WorkloadAuthTokenPolicy(int? accessTokenTTL = null, int? accessTokenMaxTTL = null,
        long? accessTokenNumUsesLimit = null, IEnumerable<IdentityTrustedIp>? accessTokenTrustedIps = null)
    {
        AuthenticationJson.Number(accessTokenTTL, minimum: 0, maximum: 315360000);
        AuthenticationJson.Number(accessTokenMaxTTL, minimum: 0, maximum: 315360000);
        if (accessTokenNumUsesLimit < 0) throw new ArgumentException("Invalid use limit.");
        AccessTokenTTL = accessTokenTTL;
        AccessTokenMaxTTL = accessTokenMaxTTL;
        AccessTokenNumUsesLimit = accessTokenNumUsesLimit;
        if (accessTokenTrustedIps is not null)
        {
            var copy = accessTokenTrustedIps.Take(101).ToArray();
            if (copy.Length > 100 || copy.Any(ip => ip is null))
                throw new ArgumentException("Invalid trusted IP input budget.");
            AccessTokenTrustedIps = Array.AsReadOnly(copy);
        }
    }
    /// <summary>Gets selected TTL seconds, or null when omitted.</summary>
    [JsonIgnore] public int? AccessTokenTTL { get; }
    /// <summary>Gets selected maximum TTL seconds, or null when omitted.</summary>
    [JsonIgnore] public int? AccessTokenMaxTTL { get; }
    /// <summary>Gets the native use limit, or null when omitted.</summary>
    [JsonIgnore] public long? AccessTokenNumUsesLimit { get; }
    /// <summary>Gets copied trusted IPs; null omits, while an empty collection is explicit.</summary>
    [JsonIgnore] public IReadOnlyList<IdentityTrustedIp>? AccessTokenTrustedIps { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        AuthenticationJson.Number(writer, "accessTokenTTL", AccessTokenTTL);
        AuthenticationJson.Number(writer, "accessTokenMaxTTL", AccessTokenMaxTTL);
        if (AccessTokenNumUsesLimit is { } uses) writer.WriteNumber("accessTokenNumUsesLimit", uses);
        AuthenticationJson.Ips(writer, "accessTokenTrustedIps", AccessTokenTrustedIps);
    }
    /// <summary>Returns a marker without token-policy selectors.</summary>
    public override string ToString() => "[WorkloadAuthTokenPolicy]";
}
