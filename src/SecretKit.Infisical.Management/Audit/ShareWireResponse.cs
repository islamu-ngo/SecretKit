using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Wire;

internal sealed partial class ShareWireRow
{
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
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<bool>.Null;
        if (reader.TokenType is JsonTokenType.False or JsonTokenType.True) return MembershipField<bool>.From(reader.GetBoolean());
        reader.Skip();
        return MembershipField<bool>.Invalid;
    }
    private static MembershipField<double> ReadNumber(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<double>.Null;
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetDouble(out double value) && double.IsFinite(value))
            return MembershipField<double>.From(value);
        reader.Skip();
        return MembershipField<double>.Invalid;
    }
    private static MembershipField<SecretMaterial> ReadMaterial(ref Utf8JsonReader reader, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<SecretMaterial>.Null;
        if (reader.TokenType == JsonTokenType.String && (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) <= 6 * 16384)
        {
            var custody = options.Converters.OfType<WireMaterialScope>().Single();
            SecretMaterial value = custody.Read(ref reader, typeof(SecretMaterial), options);
            int length = 0;
            value.Use(text => length = text.Length);
            if (length <= 16384) return MembershipField<SecretMaterial>.From(value);
        }
        reader.Skip();
        return MembershipField<SecretMaterial>.Invalid;
    }
}
