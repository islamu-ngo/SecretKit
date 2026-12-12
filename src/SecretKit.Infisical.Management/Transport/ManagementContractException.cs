using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Management.Internal.Transport;

internal sealed class ManagementContractException(SecretErrorCode code) : Exception("Invalid management response.")
{
    internal SecretError Error { get; } = new(code);
}

// One validated window drives the approval fingerprint, generated query and response bounds.
internal sealed record ManagementPageWindow
{
    internal ManagementPageWindow(int offset, int limit)
    {
        Query = ManagementJson.Paging(offset, limit);
        Offset = offset;
        Limit = limit;
    }

    internal int Offset { get; }
    internal int Limit { get; }
    internal string Query { get; }
    internal string OffsetText => Offset.ToString(CultureInfo.InvariantCulture);
    internal string LimitText => Limit.ToString(CultureInfo.InvariantCulture);

    public override string ToString() => "[ManagementPageWindow]";
}

internal static class ManagementJson
{
    internal const int BodyBudget = 64 * 1024;

    // Serialization uses one pooled, bounded writer whose storage is zeroed before release;
    // only the exact returned copy (owned and cleared by its caller) leaves this method.
    internal static byte[] Serialize(Action<Utf8JsonWriter> write, string subject)
    {
        using var buffer = new BoundedRequestBuffer(BodyBudget);
        WriteBounded(buffer, write, subject);
        return buffer.ToArray();
    }

    // The canonical bounded body is hashed in place, so intent material never leaves pooled storage.
    internal static string IntentFingerprint(Action<Utf8JsonWriter> write, string subject = "management intent")
    {
        using var buffer = new BoundedRequestBuffer(BodyBudget);
        WriteBounded(buffer, write, subject);
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(buffer.WrittenSpan, digest);
        return Convert.ToHexString(digest);
    }

    private static void WriteBounded(IBufferWriter<byte> buffer, Action<Utf8JsonWriter> write, string subject)
    {
        try
        {
            using var writer = new Utf8JsonWriter(buffer);
            write(writer);
        }
        catch (RequestBodyBudgetExceededException)
        {
            throw new ArgumentException($"The {subject} input exceeds its byte budget.");
        }
        catch (Exception error) when (error is NotSupportedException or JsonException)
        {
            throw new ArgumentException("Invalid protected management input.");
        }
    }

    internal static void Text(string value, int maximum = 1024)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maximum ||
            value is "." or ".." || !IsValidText(value))
        {
            throw new ArgumentException("Invalid protected management input.");
        }
    }

    // Escaping replaces isolated surrogates with U+FFFD, which would merge distinct approval inputs.
    internal static bool IsValidText(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsControl(value[i])) return false;
            if (!char.IsSurrogate(value[i])) continue;
            if (!char.IsSurrogatePair(value, i)) return false;
            i++;
        }
        return true;
    }

    internal static string Escape(string value)
    {
        Text(value);
        return Uri.EscapeDataString(value);
    }

    internal static string UuidInput(string value)
    {
        if (!WireUuidFormat.IsValid(value))
            throw new ArgumentException("Invalid management UUID coordinate.");
        return value;
    }

    internal static JsonElement Object(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Object ||
            !value.TryGetProperty(field, out JsonElement child) || child.ValueKind != JsonValueKind.Object)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return child;
    }

    internal static string Required(JsonElement value, string field)
    {
        string? result = Optional(value, field);
        return result ?? throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal static string? Optional(JsonElement value, string field, bool nullable = true)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        if (!value.TryGetProperty(field, out JsonElement child))
        {
            return null;
        }
        if (child.ValueKind == JsonValueKind.Null && nullable) return null;
        if (child.ValueKind != JsonValueKind.String)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        string result = child.GetString()!;
        if (result.Length > 16384)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return result;
    }

    internal static string Nonempty(JsonElement value, string field)
    {
        string result = Required(value, field);
        return result.Length > 0 ? result : throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal static double Number(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) || child.ValueKind != JsonValueKind.Number ||
            !child.TryGetDouble(out double result) || !double.IsFinite(result))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return result;
    }

    internal static string? Timestamp(JsonElement value, string field, bool required)
    {
        string? text = required ? Required(value, field) : Optional(value, field);
        if (text is not null && !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out _)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return text;
    }

    internal static string? RequiredNullableString(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(field, out _))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return Optional(value, field);
    }

    internal static bool Boolean(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) ||
            child.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return child.GetBoolean();
    }

    internal static int Integer(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) || !child.TryGetInt32(out int result))
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return result;
    }

    internal static void RequireEqual(JsonElement value, string field, string expected)
    {
        if (!string.Equals(Required(value, field), expected, StringComparison.Ordinal))
        {
            throw new ManagementContractException(SecretErrorCode.Invalid);
        }
    }

    internal static JsonElement.ArrayEnumerator Array(JsonElement value, string? field = null)
    {
        JsonElement array = value;
        if (field is not null && (value.ValueKind != JsonValueKind.Object ||
            !value.TryGetProperty(field, out array)))
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() > 1000)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return array.EnumerateArray();
    }

    internal static string Paging(int offset, int limit)
    {
        if (offset is < 0 or > 1000000 || limit is < 1 or > 100)
        {
            throw new ArgumentException("Invalid management page budget.");
        }
        return $"offset={offset.ToString(CultureInfo.InvariantCulture)}&limit={limit.ToString(CultureInfo.InvariantCulture)}";
    }
}
