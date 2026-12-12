using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Transport;

// Registered only for private wire metadata. Public ManagementNumber JSON
// remains redacted; its existing checked accessors retain exact-token semantics.
internal sealed class ManagementNumberWireConverter : JsonConverter<ManagementNumber>
{
    public override ManagementNumber Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
        new(ref reader);

    public override void Write(Utf8JsonWriter writer, ManagementNumber value, JsonSerializerOptions options) =>
        writer.WriteRawValue(value.Export(), skipInputValidation: true);

    internal static bool Matches(ref Utf8JsonReader reader, JsonElement shape, bool integer)
    {
        if (reader.TokenType != JsonTokenType.Number || integer && !reader.TryGetInt64(out _)) return false;
        bool hasEnum = shape.TryGetProperty("enum", out var values);
        bool hasMinimum = shape.TryGetProperty("minimum", out var minimum);
        bool hasMaximum = shape.TryGetProperty("maximum", out var maximum);
        if (!hasEnum && !hasMinimum && !hasMaximum) return true;
        var value = Normalize(new ManagementNumber(ref reader).Export());
        if (hasEnum && !values.EnumerateArray().Any(candidate => Compare(left: value, right: Normalize(candidate.GetRawText())) == 0))
            return false;
        return WithinBounds(value, shape, minimum, maximum);
    }

    private static bool WithinBounds((int Sign, string Digits, string Exponent) value,
        JsonElement shape, JsonElement minimum, JsonElement maximum)
    {
        bool exclusive = shape.TryGetProperty("exclusiveMinimum", out var bound) && bound.GetBoolean();
        return (minimum.ValueKind == JsonValueKind.Undefined ||
                Compare(left: value, right: Normalize(minimum.GetRawText())) >= (exclusive ? 1 : 0)) &&
            (maximum.ValueKind == JsonValueKind.Undefined || Compare(left: value, right: Normalize(maximum.GetRawText())) <= 0);
    }

    // value = sign * 0.digits * 10^exponent. Exponents remain decimal text:
    // even an arbitrarily long exponent takes linear work, without expansion.
    private static (int Sign, string Digits, string Exponent) Normalize(string token)
    {
        int start = token[0] == '-' ? 1 : 0;
        int exponentAt = token.IndexOfAny(['e', 'E']);
        int end = exponentAt < 0 ? token.Length : exponentAt;
        string coefficient = token[start..end];
        int point = coefficient.IndexOf('.');
        int beforePoint = point < 0 ? coefficient.Length : point;
        string digits = coefficient.Replace(oldValue: ".", newValue: "", StringComparison.Ordinal);
        int leading = 0;
        while (leading < digits.Length && digits[leading] == '0') leading++;
        if (leading == digits.Length) return (0, "", "0");
        string exponent = exponentAt < 0 ? "0" : token[(exponentAt + 1)..];
        exponent = AddOffset(exponent, beforePoint - leading);
        return (start == 0 ? 1 : -1, digits[leading..].TrimEnd('0'), exponent);
    }

    private static int Compare((int Sign, string Digits, string Exponent) left,
        (int Sign, string Digits, string Exponent) right)
    {
        if (left.Sign != right.Sign) return left.Sign.CompareTo(right.Sign);
        if (left.Sign == 0) return 0;
        int order = CompareExponent(left: left.Exponent, right: right.Exponent);
        if (order != 0) return order * left.Sign;
        for (int i = 0; i < Math.Max(val1: left.Digits.Length, val2: right.Digits.Length); i++)
        {
            char a = i < left.Digits.Length ? left.Digits[i] : '0';
            char b = i < right.Digits.Length ? right.Digits[i] : '0';
            if (a != b) return a.CompareTo(b) * left.Sign;
        }
        return 0;
    }

    private static int CompareExponent(string left, string right)
    {
        bool leftNegative = left[0] == '-', rightNegative = right[0] == '-';
        if (leftNegative != rightNegative) return leftNegative ? -1 : 1;
        return leftNegative
            ? CompareMagnitude(left: right.AsSpan(1), right: left.AsSpan(1))
            : CompareMagnitude(left, right);
    }

    private static int CompareMagnitude(ReadOnlySpan<char> left, ReadOnlySpan<char> right) =>
        left.Length != right.Length ? left.Length.CompareTo(right.Length) : left.SequenceCompareTo(right);

    private static string AddOffset(string exponent, int offset)
    {
        bool negative = exponent[0] == '-';
        string magnitude = exponent.TrimStart('+', '-').TrimStart('0');
        if (magnitude.Length == 0) return offset.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (offset == 0) return negative ? "-" + magnitude : magnitude;
        string adjustment = Math.Abs(offset).ToString(System.Globalization.CultureInfo.InvariantCulture);
        bool add = negative == (offset < 0);
        if (!add)
        {
            int order = CompareMagnitude(left: magnitude, right: adjustment);
            if (order == 0) return "0";
            if (order < 0)
            {
                (magnitude, adjustment) = (adjustment, magnitude);
                negative = !negative;
            }
        }
        string text = AdjustMagnitude(magnitude, adjustment, add);
        return negative ? "-" + text : text;
    }

    private static string AdjustMagnitude(string magnitude, string adjustment, bool add)
    {
        char[] result = new char[Math.Max(val1: magnitude.Length, val2: adjustment.Length) + 1];
        int carry = 0, a = magnitude.Length - 1, b = adjustment.Length - 1;
        for (int i = result.Length - 1; i >= 0; i--, a--, b--)
        {
            int digit = (a >= 0 ? magnitude[a] - '0' : 0) +
                (add ? 1 : -1) * (b >= 0 ? adjustment[b] - '0' : 0) + carry;
            carry = add ? digit / 10 : digit < 0 ? -1 : 0;
            result[i] = (char)('0' + (digit + 10) % 10);
        }
        return new string(result).TrimStart('0');
    }
}
