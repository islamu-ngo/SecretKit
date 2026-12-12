using System.Text.Json.Serialization;
using SecretKit.Infisical.Internal.Secrets;

namespace SecretKit.Infisical;

/// <summary>
/// Equality of one raw, non-imported resource version within its trusted namespace.
/// This is not a revision of expanded references or a grant of client authority.
/// </summary>
public sealed class InfisicalSecretRevision : IEquatable<InfisicalSecretRevision>
{
    private readonly Uri _origin;
    private readonly SecretLocation _location;
    private readonly string _resource;

    private InfisicalSecretRevision(Uri origin, SecretLocation location, string resource, int version)
    {
        _origin = origin;
        _location = location;
        _resource = resource;
        Version = version;
    }

    internal static InfisicalSecretRevision? Observe(Uri origin, SecretLocation location, string? resource, int? version) =>
        !string.IsNullOrWhiteSpace(resource) && resource.Length <= 1024 &&
        !resource.Any(char.IsControl) && version is > 0
            ? new(origin, location, resource, version.Value)
            : null;

    /// <summary>The positive native version observed for this raw resource.</summary>
    [JsonIgnore]
    public int Version { get; }

    /// <summary>Compares origin, project, environment, folder, resource identity and version.</summary>
    public bool Equals(InfisicalSecretRevision? other) =>
        other is not null && _origin == other._origin && _location == other._location &&
        _resource == other._resource && Version == other.Version;

    /// <summary>Compares a qualified revision, returning false for other types.</summary>
    public override bool Equals(object? obj) => obj is InfisicalSecretRevision other && Equals(other);
    /// <summary>Hashes the qualified resource coordinates and version; not a material digest.</summary>
    public override int GetHashCode() => HashCode.Combine(_origin, _location, _resource, Version);
    /// <summary>Tests qualified revision equality, including null equality.</summary>
    public static bool operator ==(InfisicalSecretRevision? left, InfisicalSecretRevision? right) =>
        Equals(left, right);
    /// <summary>Tests qualified revision inequality.</summary>
    public static bool operator !=(InfisicalSecretRevision? left, InfisicalSecretRevision? right) =>
        !Equals(left, right);
    /// <summary>Returns a fixed label without protected resource coordinates.</summary>
    public override string ToString() => "[InfisicalSecretRevision]";
}
