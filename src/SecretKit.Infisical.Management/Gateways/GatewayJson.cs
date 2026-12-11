using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Gateways;

internal static class GatewayJson
{
    internal static byte[] Serialize(Action<Utf8JsonWriter> write) => ManagementJson.Serialize(write, "protected");

    internal static ManagementTarget BodyTarget(string org, string? project, string resource, Action<Utf8JsonWriter> write) =>
        new(org, project, resource, ManagementJson.IntentFingerprint(write, "protected"));

    internal static void InputText(string? text, int maximum, int minimum = 0)
    {
        if (text is not null && (text.Length < minimum || text.Length > maximum))
            throw new ArgumentException("Invalid protected text budget.");
    }

    internal static void UuidInput(string id)
    {
        if (!Guid.TryParseExact(id, "D", out _)) throw new ArgumentException("Invalid protected resource ID.");
    }

    internal static string Uuid(MembershipField<string> field)
    {
        string id = field.Required;
        if (!Guid.TryParseExact(id, "D", out _)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return id;
    }

    internal static string? Text(MembershipField<string> field, bool required = false, bool nullable = true)
    {
        if (required && !field.Present || !nullable && field.IsNull) throw new ManagementContractException(SecretErrorCode.Unknown);
        return MembershipWireRow.Optional(field);
    }

    internal static string? Timestamp(MembershipField<string> field, bool required = true, bool nullable = false)
    {
        string? text = Text(field, required, nullable);
        if (text is not null && !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out _)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return text;
    }

    internal static string? OptionalUuid(MembershipField<string> field)
    {
        string? id = Text(field);
        if (id is not null && !Guid.TryParseExact(id, "D", out _)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return id;
    }
}
