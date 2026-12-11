using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Named access candidate; availability is not permission or membership evidence.</summary>
public sealed class AccessCandidate
{
    internal AccessCandidate(string id, string name, string? slug = null)
    {
        Id = CloudAuthJson.Text(id);
        Name = CloudAuthJson.Text(name);
        Slug = slug is null ? null : CloudAuthJson.Text(slug);
    }
    /// <summary>Gets the returned candidate identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned candidate name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned candidate slug, or null when not supplied.</summary>
    [JsonIgnore] public string? Slug { get; }
    /// <summary>Returns a marker without candidate coordinates.</summary>
    public override string ToString() => "[AccessCandidate]";
}
