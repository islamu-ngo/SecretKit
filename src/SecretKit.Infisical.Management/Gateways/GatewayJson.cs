using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Gateways;

internal enum ProxiedServiceProjection { Read, CreatedOrUpdated, Deleted }

internal static class GatewayJson
{
    internal static byte[] Serialize(Action<Utf8JsonWriter> write) => ManagementJson.Serialize(write, "protected");

    internal static void WriteOptionalText(Utf8JsonWriter writer, string property, string? text)
    {
        if (text is not null) writer.WriteString(propertyName: property, value: text);
    }

    internal static ManagementTarget BodyTarget(string org, string? project, string resource, Action<Utf8JsonWriter> write) =>
        new(organizationId: org, projectId: project, resourceId: resource, secondaryId: ManagementJson.IntentFingerprint(write, "protected"));

    internal static void InputText(string? text, int maximum, int minimum = 0)
    {
        if (text is not null && (text.Length < minimum || text.Length > maximum))
            throw new ArgumentException("Invalid protected text budget.");
    }

    internal static void UuidInput(string id)
    {
        if (!WireUuidFormat.IsValid(id)) throw new ArgumentException("Invalid protected resource ID.");
    }

    internal static string Uuid(MembershipField<string> field)
    {
        string id = field.Required;
        if (!WireUuidFormat.IsValid(id)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return id;
    }

    internal static string? RequiredNullableText(MembershipField<string> field)
    {
        if (!field.Present) throw new ManagementContractException(SecretErrorCode.Unknown);
        return MembershipWireRow.Optional(field);
    }

    internal static string Timestamp(MembershipField<string> field)
    {
        string text = field.Required;
        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out _)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return text;
    }

    internal static ProjectField<string> OptionalTimestamp(MembershipField<string> field)
    {
        if (field.Present && !field.IsNull) _ = Timestamp(field);
        return field.Field(nullable: true);
    }

    internal static string? OptionalUuid(MembershipField<string> field)
    {
        string? id = MembershipWireRow.Optional(field);
        if (id is not null && !WireUuidFormat.IsValid(id)) throw new ManagementContractException(SecretErrorCode.Unknown);
        return id;
    }
}
