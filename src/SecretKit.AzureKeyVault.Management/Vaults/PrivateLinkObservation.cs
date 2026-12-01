using System.Text.Json.Serialization;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Native private-link resource requirements; the SDK does not provision endpoints or DNS.</summary>
public sealed class PrivateLinkObservation
{
    internal PrivateLinkObservation(string name, string? groupId, IEnumerable<string> members, IEnumerable<string> zones)
    {
        Name = name;
        GroupId = groupId;
        RequiredMembers = Array.AsReadOnly(members.ToArray());
        RequiredZoneNames = Array.AsReadOnly(zones.ToArray());
    }

    /// <summary>Gets the protected private-link resource name.</summary>
    [JsonIgnore]
    public string Name { get; }
    /// <summary>Gets the provider's group identifier, if present.</summary>
    [JsonIgnore]
    public string? GroupId { get; }
    /// <summary>Gets the copied required member names.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> RequiredMembers { get; }
    /// <summary>Gets the copied required DNS zone names, not verified DNS configuration.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> RequiredZoneNames { get; }
    /// <summary>Returns a marker without private-link metadata.</summary>
    public override string ToString() => "[PrivateLinkObservation]";
}
