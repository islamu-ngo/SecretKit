using System.Text.Json.Serialization;

namespace SecretKit.AzureKeyVault.Management;

/// <summary>Copied native access policies without effective-permission verification.</summary>
/// <param name="policies">The policy entries observed in the response.</param>
public sealed class AccessPolicyObservation(IReadOnlyList<SecretAccessPolicy> policies)
{
    /// <summary>Gets copied policy metadata; identities remain protected.</summary>
    [JsonIgnore]
    public IReadOnlyList<SecretAccessPolicy> Policies { get; } = Array.AsReadOnly(policies.ToArray());
    /// <summary>Returns a marker without policy contents.</summary>
    public override string ToString() => "[AccessPolicyObservation]";
}
