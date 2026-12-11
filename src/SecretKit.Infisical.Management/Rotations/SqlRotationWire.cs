using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Wire;

internal sealed partial class SqlRotationWire
{
    private bool _closed = true;
    internal void RequireClosed()
    {
        if (!_closed) throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    private delegate SqlRotationWire ReadRow(ref Utf8JsonReader reader, JsonSerializerOptions options, string? subset);
    private static MembershipField<SqlRotationWire[]> ReadRows(ref Utf8JsonReader reader, JsonSerializerOptions options,
        string? subset, int maximum, ReadRow read)
    {
        var scan = reader;
        int count = MembershipWireRow.Count(ref scan);
        if (count < 0 || count > maximum) { reader.Skip(); return MembershipField<SqlRotationWire[]>.Invalid; }
        var rows = new SqlRotationWire[count];
        for (int i = 0; i < count; i++)
        {
            reader.Read();
            if (subset is not null)
            {
                // Inspect only the discriminator of unselected catalog rows: they neither attest
                // this family nor transfer material. Missing/bad discriminators fail in row order.
                var probe = reader;
                MembershipField<string> type = default;
                if (probe.TokenType == JsonTokenType.StartObject)
                    while (probe.Read() && probe.TokenType == JsonTokenType.PropertyName)
                    {
                        bool discriminator = probe.ValueTextEquals("type"u8);
                        probe.Read();
                        if (discriminator) { type = ReadText(ref probe); break; }
                        probe.Skip();
                    }
                if (!Matches(type, subset))
                {
                    rows[i] = new() { Type = type };
                    reader.Skip();
                    continue;
                }
            }
            rows[i] = read(ref reader, options, null);
        }
        reader.Read();
        return MembershipField<SqlRotationWire[]>.From(rows);
    }
    private static bool Matches(MembershipField<string> type, string expected)
    {
        try { return type.Required == expected; }
        catch (ManagementContractException) { return false; }
    }
    private static MembershipField<string> ReadText(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string>.Null;
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text) return MembershipField<string>.From(text);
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
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetDouble(out double value) && double.IsFinite(value))
            return MembershipField<double>.From(value);
        reader.Skip();
        return MembershipField<double>.Invalid;
    }
    private static MembershipField<SecretMaterial> ReadMaterial(ref Utf8JsonReader reader, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String && (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) <= 6 * 16384)
        {
            var scope = options.Converters.OfType<WireMaterialScope>().Single();
            SecretMaterial material = scope.Read(ref reader, typeof(SecretMaterial), options);
            if (material.Use(static chars => chars.Length <= 16384)) return MembershipField<SecretMaterial>.From(material);
        }
        reader.Skip();
        return MembershipField<SecretMaterial>.Invalid;
    }
}
