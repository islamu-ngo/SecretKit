using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Gateways;

internal static class ProxiedServiceInput
{
    internal static ProxiedServiceCredentialInput[] Copy(IEnumerable<ProxiedServiceCredentialInput> credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        var copy = credentials.Take(1001).ToArray();
        if (copy.Length is 0 or > 1000 || copy.Any(value => value is null))
            throw new ArgumentException("Invalid proxied service credential count.");
        return copy;
    }
    internal static void WriteCredentials(Utf8JsonWriter writer, ProxiedServiceCredentialInput[] credentials)
    {
        writer.WriteStartArray("credentials");
        foreach (var credential in credentials) credential.Write(writer);
        writer.WriteEndArray();
    }
}
