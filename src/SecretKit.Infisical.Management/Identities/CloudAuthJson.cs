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

    internal static bool OpenEnvelope(ref Utf8JsonReader scan, string envelope, JsonTokenType expected) =>
        scan.TokenType == JsonTokenType.StartObject && scan.Read() &&
        scan.TokenType == JsonTokenType.PropertyName && scan.ValueTextEquals(envelope) &&
        scan.Read() && scan.TokenType == expected;

    // Only consulted after a strict DTO failure. Read precisely the facts that
    // can establish a contradiction before that failure, never recover a success.
    internal static string? ReadCorrespondence(ref Utf8JsonReader reader, string envelope, string[] members, bool requireDateStrings)
    {
        var scan = reader;
        reader.Skip();
        if (!OpenEnvelope(ref scan, envelope, JsonTokenType.StartObject)) return null;
        var facts = new Correspondence(requireDateStrings);
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            string? name = Declared(scan, members);
            if (name is null || !scan.Read()) return null;
            if (!facts.Accept(name, scan)) return null;
            scan.Skip();
        }
        return Closed(ref scan) ? facts.Identity : null;
    }

    private struct Correspondence(bool requireDates)
    {
        private readonly bool _requireDates = requireDates;
        private bool _created = !requireDates;
        private bool _updated = !requireDates;
        private string? _identity;
        internal readonly string? Identity => _created && _updated ? _identity : null;

        internal bool Accept(string name, Utf8JsonReader scan)
        {
            if (!RequiresText(name, _requireDates)) return true;
            if (scan.TokenType != JsonTokenType.String || scan.GetString() is not { Length: <= 16384 } text)
                return false;
            if (name == "identityId") _identity = text;
            else if (name == "createdAt") _created = true;
            else _updated = true;
            return true;
        }
    }

    private static string? Declared(Utf8JsonReader scan, string[] members)
    {
        foreach (string declared in members)
            if (scan.ValueTextEquals(declared)) return declared;
        return null;
    }

    private static bool RequiresText(string name, bool dates) =>
        name == "identityId" || dates && name is ("createdAt" or "updatedAt");

    private static bool Closed(ref Utf8JsonReader scan) =>
        scan.TokenType == JsonTokenType.EndObject && scan.Read() && scan.TokenType == JsonTokenType.EndObject;
}
