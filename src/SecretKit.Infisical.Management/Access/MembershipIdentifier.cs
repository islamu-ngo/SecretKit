using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native membership-identifier acknowledgement without inferred role or permission evidence.</summary>
public sealed class MembershipIdentifier
{
    internal MembershipIdentifier(string id) => Id = id;
    /// <summary>Gets the returned membership identifier, not the principal identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Returns a marker without membership coordinates.</summary>
    public override string ToString() => "[MembershipIdentifier]";
}
