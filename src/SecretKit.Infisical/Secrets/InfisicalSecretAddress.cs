using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Secrets;

namespace SecretKit.Infisical;

/// <summary>Selects whether native reads expand referenced values.</summary>
public enum InfisicalResolution
{
    /// <summary>Read the stored value without reference expansion.</summary>
    Raw,
    /// <summary>Ask the provider to expand references; no resource-only revision is implied.</summary>
    ExpandedReferences
}

/// <summary>Native v4 coordinates; expansion and import lookup are explicit provider operations.</summary>
public sealed class InfisicalSecretAddress : SecretAddress
{
    /// <summary>Selects canonical protected coordinates of at most 1,024 characters, optional positive version and explicit expansion/import behavior.</summary>
    public InfisicalSecretAddress(string projectId, string environment, string folder, string key,
        int? version = null, InfisicalResolution resolution = InfisicalResolution.Raw,
        bool includeImports = false) : this(new SecretLocation(projectId, environment, folder), key)
    {
        if (version is <= 0)
            throw new ArgumentOutOfRangeException(paramName: nameof(version), message: "A positive version is required.");
        if (!Enum.IsDefined(resolution))
            throw new ArgumentOutOfRangeException(paramName: nameof(resolution), message: "A defined resolution is required.");

        Version = version;
        Resolution = resolution;
        IncludeImports = includeImports;
    }

    internal InfisicalSecretAddress(SecretLocation location, string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (!SecretLocation.Segment(key))
            throw new ArgumentException("Canonical protected coordinates are required.", nameof(key));
        Location = location;
        Key = key;
    }

    internal SecretLocation Location { get; }

    /// <summary>The selected project identifier; do not include it in diagnostics.</summary>
    [JsonIgnore]
    public string ProjectId => Location.ProjectId;
    /// <summary>The selected environment slug.</summary>
    [JsonIgnore]
    public string Environment => Location.Environment;
    /// <summary>The absolute provider folder without traversal segments.</summary>
    [JsonIgnore]
    public string Folder => Location.Folder;
    /// <summary>The protected secret key, not an endpoint selector.</summary>
    [JsonIgnore]
    public string Key { get; }
    /// <summary>The requested positive version, or null for the current version.</summary>
    [JsonIgnore]
    public int? Version { get; }
    /// <summary>The explicit raw or expanded-reference read selection.</summary>
    [JsonIgnore]
    public InfisicalResolution Resolution { get; }
    /// <summary>Whether the provider may resolve imported secrets for this read.</summary>
    [JsonIgnore]
    public bool IncludeImports { get; }
}

/// <summary>Direct-folder metadata inventory without recursion, reference expansion or acquisition.</summary>
public sealed class InfisicalInventoryScope : SecretInventoryScope
{
    /// <summary>Binds a canonical direct-folder inventory to the exact authority and a 1..10,000 item budget.</summary>
    /// <remarks>Project, environment and folder are limited to 1,024 characters. Folder segments
    /// cannot contain traversal, encoded separators, empty segments or backslashes.</remarks>
    public InfisicalInventoryScope(SecretAuthority authority, string projectId, string environment,
        string folder, int maximumItems = 1000) : this(authority, new SecretLocation(projectId, environment, folder), maximumItems)
    {
    }

    internal InfisicalInventoryScope(SecretAuthority authority, SecretLocation location, int maximumItems) : base(authority)
    {
        if (maximumItems is < 1 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumItems));
        }

        Location = location;
        MaximumItems = maximumItems;
    }

    internal SecretLocation Location { get; }

    /// <summary>The protected project identifier.</summary>
    [JsonIgnore]
    public string ProjectId => Location.ProjectId;
    /// <summary>The selected environment slug.</summary>
    [JsonIgnore]
    public string Environment => Location.Environment;
    /// <summary>The absolute direct-folder path; inventory does not recurse.</summary>
    [JsonIgnore]
    public string Folder => Location.Folder;
    /// <summary>The local item limit; truncation is reported by the inventory's completeness evidence.</summary>
    [JsonIgnore]
    public int MaximumItems { get; }
}
