using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Share creation result owning a protected link; dispose after use and protect deliberate plaintext exports.</summary>
public sealed class CreatedShare : IDisposable
{
    internal CreatedShare(SharedSecretMetadata metadata, SecretMaterial link)
    {
        Metadata = metadata;
        Link = link;
    }
    /// <summary>Gets returned share metadata without inferring recipient access.</summary>
    [JsonIgnore] public SharedSecretMetadata Metadata { get; }
    /// <summary>Gets the owned protected link; revealing creates an ordinary managed string.</summary>
    [JsonIgnore] public SecretMaterial Link { get; }
    /// <summary>Disposes owned link material without deleting the provider share.</summary>
    public void Dispose() => Link.Dispose();
    /// <summary>Returns a marker without the share link.</summary>
    public override string ToString() => "[CreatedShare]";
}

/// <summary>Share-access result owning returned secret material; access may already have consumed a view.</summary>
public sealed class SharedValue : IDisposable
{
    internal SharedValue(SharedSecretMetadata metadata, SecretMaterial material)
    {
        Metadata = metadata;
        Material = material;
    }
    /// <summary>Gets returned metadata associated with accessed material.</summary>
    [JsonIgnore] public SharedSecretMetadata Metadata { get; }
    /// <summary>Gets owned returned material; dispose the containing result after use.</summary>
    [JsonIgnore] public SecretMaterial Material { get; }
    /// <summary>Disposes owned value material without undoing view consumption or erasing exported strings.</summary>
    public void Dispose() => Material.Dispose();
    /// <summary>Returns a marker without the shared value.</summary>
    public override string ToString() => "[SharedValue]";
}
