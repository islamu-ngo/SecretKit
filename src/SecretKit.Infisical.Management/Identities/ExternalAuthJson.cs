using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class ExternalAuthJson
{
    internal static void Text(string? value, int minimum = 0, int maximum = 16384)
    {
        if (value is not null && (value.Length < minimum || value.Length > maximum))
            throw new ArgumentException("Invalid external authentication input budget.");
    }
    internal static void Secret(SecretMaterial? material, int minimum = 0, int maximum = 16384)
    {
        material?.Use((minimum, maximum), static (characters, bounds) =>
        {
            if (characters.Length < bounds.minimum || characters.Length > bounds.maximum)
                throw new ArgumentException("Invalid external authentication input budget.");
        });
    }
    internal static void Range(double? value, double minimum, double maximum)
    {
        if (value is { } number && (!double.IsFinite(number) || number < minimum || number > maximum))
            throw new ArgumentException("Invalid external authentication number.");
    }
    internal static void Number(Utf8JsonWriter writer, string field, double? value)
    {
        if (value is { } number) writer.WriteNumber(field, number);
    }
    internal static void AttachPolicy(WorkloadAuthTokenPolicy policy)
    {
        if (policy.AccessTokenMaxTTL == 0) throw new ArgumentException("Attachment requires a positive maximum TTL.");
    }
    internal static SecretMaterial BoundedMaterial(SecretMaterial material) => material.Use(static text => text.Length) <= 16384
        ? material : throw new ManagementContractException(SecretErrorCode.Unknown);
}
