using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class CloudAuthJson
{
    internal static string Text(string value) => value.Length <= 16384 ? value :
        throw new ManagementContractException(SecretErrorCode.Unknown);

    internal static ProjectField<string> NullableText(WireOptional<string> value) => value.HasValue
        ? ProjectField<string>.Present(Text(value.Value)) : value.IsNull ? ProjectField<string>.Null() : default;

    internal static ManagementNumber? Number(WireOptional<ManagementNumber> value) =>
        value.HasValue ? value.Value : null;

    internal static ProjectField<JsonElement> TrustedIps(WireOptional<WireOpenValue> value) => value.HasValue
        ? ProjectField<JsonElement>.Present(value.Value.Value) : value.IsNull ? ProjectField<JsonElement>.Null() : default;

    // Only consulted after a strict DTO failure. Read precisely the facts that
    // can establish a contradiction before that failure; never recover a success.
    internal static string? ReadCorrespondence(ref Utf8JsonReader reader, string envelope, string[] members, bool requireDateStrings)
    {
        var scan = reader;
        reader.Skip();
        if (scan.TokenType != JsonTokenType.StartObject || !scan.Read() ||
            scan.TokenType != JsonTokenType.PropertyName || !scan.ValueTextEquals(envelope) ||
            !scan.Read() || scan.TokenType != JsonTokenType.StartObject)
            return null;
        bool created = !requireDateStrings, updated = !requireDateStrings;
        string? identity = null;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            string? name = null;
            foreach (string declared in members)
            {
                if (!scan.ValueTextEquals(declared)) continue;
                name = declared;
                break;
            }
            if (name is null || !scan.Read()) return null;
            if (name == "identityId" || requireDateStrings && name is ("createdAt" or "updatedAt"))
            {
                if (scan.TokenType != JsonTokenType.String || scan.GetString() is not { Length: <= 16384 } text)
                    return null;
                if (name == "identityId") identity = text;
                else if (name == "createdAt") created = true;
                else updated = true;
            }
            scan.Skip();
        }
        return created && updated && scan.TokenType == JsonTokenType.EndObject &&
            scan.Read() && scan.TokenType == JsonTokenType.EndObject ? identity : null;
    }
}
