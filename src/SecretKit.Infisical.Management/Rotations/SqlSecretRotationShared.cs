using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Rotations;

internal static partial class SqlSecretRotationShared
{
    private const string SymbolPattern = """\A[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>/?~]+\z""";

    [GeneratedRegex(SymbolPattern, RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex SymbolRegex();

    internal static void InputNumber(double value, double minimum, double maximum = double.MaxValue)
    {
        if (!InRange(value, minimum, maximum))
            throw new ArgumentException("Invalid SQL rotation number.");
    }

    internal static void Validate(double length, double digits, double lowercase,
        double symbols, double uppercase, string? allowedSymbols)
    {
        if (!InRange(value: length, minimum: 1, maximum: 250) || !InRange(value: digits, minimum: 0) || !InRange(value: lowercase, minimum: 0) ||
            !InRange(value: symbols, minimum: 0) || !InRange(value: uppercase, minimum: 0))
            throw new ArgumentException("Invalid rotation password number.");
        if (allowedSymbols is not null && !ValidSymbols(allowedSymbols))
            throw new ArgumentException("Invalid rotation symbols.");
    }

    internal static (double Length, double Digits, double Lowercase, double Symbols, double Uppercase,
        string? AllowedSymbols) Read(SqlRotationWire value)
    {
        value.RequireClosed();
        SqlRotationWire required = value.Required.Required;
        required.RequireClosed();
        double length = Number(value.Length, minimum: 1, maximum: 250);
        double digits = Number(required.Digits, 0);
        double lowercase = Number(required.Lowercase, 0);
        double symbols = Number(required.Symbols, 0);
        double uppercase = Number(required.Uppercase, 0);
        string? allowedSymbols = value.AllowedSymbols.Present ? value.AllowedSymbols.Required : null;
        if (allowedSymbols is not null && !ValidSymbols(allowedSymbols))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return (length, digits, lowercase, symbols, uppercase, allowedSymbols);
    }

    internal static void Write(Utf8JsonWriter writer, double length, double digits, double lowercase,
        double symbols, double uppercase, string? allowedSymbols)
    {
        writer.WriteStartObject("passwordRequirements");
        writer.WriteNumber("length", length);
        if (allowedSymbols is not null) writer.WriteString(propertyName: "allowedSymbols", value: allowedSymbols);
        writer.WriteStartObject("required");
        writer.WriteNumber("digits", digits);
        writer.WriteNumber("lowercase", lowercase);
        writer.WriteNumber("symbols", symbols);
        writer.WriteNumber("uppercase", uppercase);
        writer.WriteEndObject();
        writer.WriteEndObject();
    }

    private static bool InRange(double value, double minimum, double maximum = double.MaxValue) =>
        double.IsFinite(value) && value >= minimum && value <= maximum;

    internal static void InputUuid(string value)
    {
        if (!WireUuidFormat.IsValid(value)) throw new ArgumentException("Invalid SQL rotation UUID.");
    }

    internal static string Uuid(MembershipField<string> field)
    {
        string text = field.Required;
        return WireUuidFormat.IsValid(text) ? text : throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal static double Number(MembershipField<double> field,
        double minimum = -double.MaxValue, double maximum = double.MaxValue)
    {
        double result = field.Required;
        return InRange(value: result, minimum, maximum) ? result : throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    private static bool ValidSymbols(string value) => value.Length <= 16384 && SymbolRegex().IsMatch(value);

    internal static string Nonempty(MembershipField<string> field) => field.Required is { Length: > 0 } text
        ? text : throw new ManagementContractException(SecretErrorCode.Unknown);

    internal static string? Timestamp(MembershipField<string> field, bool required)
    {
        string? text = required ? field.Required : MembershipWireRow.Optional(field);
        if (text is not null && !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out _))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return text;
    }
}
