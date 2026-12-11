using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Wire;

internal sealed partial class GatewayResponseFields
{
    private delegate MembershipField<GatewayResponseFields> RowReader(ref Utf8JsonReader reader, JsonSerializerOptions options);

    private static MembershipField<GatewayResponseFields[]> ReadRows(ref Utf8JsonReader reader, JsonSerializerOptions options, RowReader read)
    {
        var scan = reader;
        int length = MembershipWireRow.Count(ref scan);
        if (length is < 0 or > 1000) { reader.Skip(); return MembershipField<GatewayResponseFields[]>.Invalid; }
        var rows = new GatewayResponseFields[length];
        for (int i = 0; i < length; i++)
        {
            reader.Read();
            bool isObject = reader.TokenType == JsonTokenType.StartObject;
            var item = read(ref reader, options);
            // A non-object row has no fields. Its failure belongs at its original ordinal.
            rows[i] = isObject ? item.Required : new();
        }
        reader.Read();
        return MembershipField<GatewayResponseFields[]>.From(rows);
    }

    private static MembershipField<string[]> ReadStrings(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string[]>.Null;
        var scan = reader;
        int length = MembershipWireRow.Count(ref scan);
        if (length is < 0 or > 1000) { reader.Skip(); return MembershipField<string[]>.Invalid; }
        var values = new string[length];
        for (int i = 0; i < length; i++)
        {
            reader.Read();
            if (reader.TokenType != JsonTokenType.String || reader.GetString() is not { Length: <= 16384 } text)
            { reader = scan; return MembershipField<string[]>.Invalid; }
            values[i] = text;
        }
        reader.Read();
        return MembershipField<string[]>.From(values);
    }

    private static MembershipField<string> ReadText(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string>.Null;
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text)
            return MembershipField<string>.From(text);
        reader.Skip();
        return MembershipField<string>.Invalid;
    }
    private static MembershipField<bool> ReadFlag(ref Utf8JsonReader reader)
    {
        if (reader.TokenType is JsonTokenType.True or JsonTokenType.False) return MembershipField<bool>.From(reader.GetBoolean());
        reader.Skip();
        return MembershipField<bool>.Invalid;
    }
    private static MembershipField<double> ReadNumber(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<double>.Null;
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetDouble(out double n) && double.IsFinite(n))
            return MembershipField<double>.From(n);
        reader.Skip();
        return MembershipField<double>.Invalid;
    }
    private static MembershipField<SecretMaterial> ReadMaterial(ref Utf8JsonReader reader, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<SecretMaterial>.Null;
        if (reader.TokenType == JsonTokenType.String && (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) <= 16384 * 6)
        {
            var custody = options.Converters.OfType<WireMaterialScope>().Single();
            var value = custody.Read(ref reader, typeof(SecretMaterial), options);
            if (value.Use(static characters => characters.Length <= 16384)) return MembershipField<SecretMaterial>.From(value);
        }
        reader.Skip();
        return MembershipField<SecretMaterial>.Invalid;
    }
}
