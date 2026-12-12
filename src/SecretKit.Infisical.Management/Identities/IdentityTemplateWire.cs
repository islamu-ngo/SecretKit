using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class IdentityTemplateWire
{
    internal static string NativeMethod(IdentityTemplateAuthMethod method) => method switch
    {
        IdentityTemplateAuthMethod.Ldap => "ldap",
        IdentityTemplateAuthMethod.Kubernetes => "kubernetes",
        IdentityTemplateAuthMethod.Oidc => "oidc",
        _ => throw new ArgumentOutOfRangeException(nameof(method))
    };
    internal static void Text(string? value, int maximum)
    {
        if (value?.Length > maximum) throw new ArgumentException("Identity template field exceeds its local budget.");
    }
    internal static void String(Utf8JsonWriter writer, string name, string? value)
    {
        if (value is not null) writer.WriteString(propertyName: name, value);
    }
    internal static void Nullable(Utf8JsonWriter writer, string name, IdentityTemplateNullableText? value)
    {
        if (value is not null) writer.WriteString(propertyName: name, value.Value);
    }
    internal static void ValidateSecret(SecretMaterial material, int maximum, bool allowEmpty)
    {
        material.Use((maximum, allowEmpty), static (characters, state) =>
        {
            if (characters.Length > state.maximum || !state.allowEmpty && characters.Length == 0)
                throw new ArgumentException("Invalid identity template credential length.");
        });
    }
    internal static void Secret(Utf8JsonWriter writer, string name, SecretMaterial? material)
    {
        material?.Use((writer, name), static (characters, state) => state.writer.WriteString(state.name, characters));
    }
    internal static ManagementTarget Intent(string organizationId, string resourceId, IdentityTemplateAuthMethod? method, Action<Utf8JsonWriter> write) =>
        new(organizationId, resourceId: resourceId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartArray();
            writer.WriteStringValue(method is { } selected ? NativeMethod(selected) : null);
            write(writer);
            writer.WriteEndArray();
        }, "identity template"));
}
