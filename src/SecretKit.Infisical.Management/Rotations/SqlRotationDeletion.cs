using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Management;

/// <summary>Independent deletion choices. A null value omits the corresponding query parameter.</summary>
public readonly struct SqlRotationDeletion
{
    /// <summary>Gets whether to delete the associated secrets.</summary>
    [JsonIgnore] public bool? DeleteSecrets { get; init; }
    /// <summary>Gets whether to revoke generated credentials.</summary>
    [JsonIgnore] public bool? RevokeGeneratedCredentials { get; init; }

    internal string? Secrets => Flag(DeleteSecrets);
    internal string? Credentials => Flag(RevokeGeneratedCredentials);

    internal string Query()
    {
        var parts = new List<string>(2);
        if (Secrets is { } delete) parts.Add("deleteSecrets=" + delete);
        if (Credentials is { } revoke) parts.Add("revokeGeneratedCredentials=" + revoke);
        return parts.Count == 0 ? "" : "?" + string.Join("&", parts);
    }

    private static string? Flag(bool? value) => value is { } selected ? selected ? "true" : "false" : null;
}
