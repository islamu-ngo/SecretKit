using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Wire;

internal static class WireUuidFormat
{
    internal static bool IsValid(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.String ||
            (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) > 216)
            return false;
        Span<char> text = stackalloc char[216];
        try
        {
            int length = reader.CopyString(text);
            return length == 36 && Guid.TryParseExact(text[..length], "D", out _);
        }
        catch (InvalidOperationException) { return false; }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(text)); }
    }
}

internal sealed class WireUuidStringConverter : JsonConverter<string>
{
    public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
        WireUuidFormat.IsValid(ref reader) ? reader.GetString()! : throw new JsonException("Invalid UUID.");

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
    {
        if (value.Length != 36 || !Guid.TryParseExact(value, "D", out _)) throw new JsonException("Invalid UUID.");
        writer.WriteStringValue(value);
    }
}

internal sealed class WireUuidTextConverter : JsonConverter<WireText>
{
    public override WireText Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
        WireUuidFormat.IsValid(ref reader) ? new(36) : throw new JsonException("Invalid UUID.");

    public override void Write(Utf8JsonWriter writer, WireText value, JsonSerializerOptions options) =>
        throw new NotSupportedException();
}
