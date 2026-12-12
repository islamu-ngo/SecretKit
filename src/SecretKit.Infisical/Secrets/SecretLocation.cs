using System.Diagnostics.CodeAnalysis;

namespace SecretKit.Infisical.Internal.Secrets;

// The host supplies text once. Every direct inventory row must be addressable
// under exactly the same rules as an explicit read.
internal sealed record SecretLocation
{
    internal SecretLocation(string projectId, string environment, string folder = "/")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(projectId);
        ArgumentException.ThrowIfNullOrWhiteSpace(environment);
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        if (!Segment(projectId) || !Segment(environment))
            throw new ArgumentException("Canonical protected coordinates are required.");
        if (!CanonicalPath(folder))
            throw new ArgumentException("A canonical absolute provider folder is required.", nameof(folder));
        ProjectId = projectId;
        Environment = environment;
        Folder = folder;
    }

    internal string ProjectId { get; }
    internal string Environment { get; }
    internal string Folder { get; }

    internal static bool CanonicalPath(string? path) =>
        path is { Length: > 0 and <= 1024 } && path[0] == '/' &&
        (path == "/" || path[1..].Split('/').All(Segment));

    internal static bool Segment([NotNullWhen(true)] string? name) =>
        !string.IsNullOrWhiteSpace(name) && name.Length <= 1024 && name is not ("." or "..") &&
        !name.Any(character => char.IsControl(character) || character is '/' or '\\' or '%');

    public override string ToString() => "[SecretLocation]";
}
