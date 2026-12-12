using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class AuthenticationJson
{
    internal static ManagementNumber? Nonnegative(WireOptional<ManagementNumber> value) =>
        value.HasValue ? value.Value.RequireNonnegative() : null;

    internal static ProjectField<DateTimeOffset> Timestamp(WireOptional<DateTimeOffset> value) =>
        value.HasValue ? ProjectField<DateTimeOffset>.Present(value.Value) : value.IsNull ? ProjectField<DateTimeOffset>.Null() : default;

    internal static SecretMaterial IssuedMaterial(SecretMaterial value)
    {
        if (!value.Use(static text =>
        {
            if (text.Length is < 1 or > 16384) return false;
            foreach (char c in text) if (char.IsControl(c)) return false;
            return true;
        })) throw new ManagementContractException(SecretErrorCode.Unknown);
        return value;
    }

    internal static T[] Page<TWire, T>(TWire[] rows, Func<TWire, T> project) where TWire : class
    {
        if (rows.Length > 1000) throw new ManagementContractException(SecretErrorCode.Unknown);
        return Array.ConvertAll(rows, row => row is null ? throw new ManagementContractException(SecretErrorCode.Unknown) : project(row));
    }

    internal static string? ReadCredentialCoordinate(ref Utf8JsonReader reader, string envelope,
        string[] rootNames, string coordinate, string[] members)
    {
        var scan = reader;
        reader.Skip();
        if (scan.TokenType != JsonTokenType.StartObject) return null;
        string? value = null;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            if (!Declared(scan, rootNames)) return null;
            bool row = scan.ValueTextEquals(envelope);
            scan.Read();
            if (row) value = RowCoordinate(ref scan, coordinate, members);
            else scan.Skip();
        }
        return value;
    }

    internal static string? RowCoordinate(ref Utf8JsonReader reader, string coordinate, string[] members)
    {
        var scan = reader;
        reader.Skip();
        if (scan.TokenType != JsonTokenType.StartObject) return null;
        string? value = null;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            if (!Declared(scan, members)) return null;
            bool selected = scan.ValueTextEquals(coordinate);
            scan.Read();
            if (selected && scan.TokenType == JsonTokenType.String && scan.GetString() is { Length: <= 16384 } text)
                value = text;
            scan.Skip();
        }
        return value;
    }

    private static bool Declared(Utf8JsonReader reader, string[] members)
    {
        foreach (string name in members) if (reader.ValueTextEquals(name)) return true;
        return false;
    }

    internal static ProjectField<JsonElement> JsonField(JsonElement value, string field) =>
        ProjectWire.Field(value, field, child => child.Clone(), nullable: true);

    internal static void Uuid(ProjectField<string> value)
    {
        if (value.IsPresent && !value.IsNull) Uuid(value.Value);
    }

    internal static void Uuid(string value)
    {
        if (!WireUuidFormat.IsValid(value))
            throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal static JsonElement Object(JsonElement root, string field)
    {
        ClosedObject(root, field);
        return ManagementJson.Object(root, field);
    }

    internal static void ClosedObject(JsonElement value, params string[] members)
    {
        if (value.ValueKind != JsonValueKind.Object ||
            value.EnumerateObject().Any(property => !members.Contains(property.Name, StringComparer.Ordinal)))
            throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal static void Number(double? value, double minimum, double maximum)
    {
        if (value is { } number && (!double.IsFinite(number) || number < minimum || number > maximum))
            throw new ArgumentException("Invalid native authentication number.");
    }
    internal static void Number(Utf8JsonWriter writer, string field, double? value)
    {
        if (value is { } number) writer.WriteNumber(field, number);
    }
    internal static ManagementNumber? OptionalNumber(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out var child)) return null;
        return new ManagementNumber(child, nonnegative: true);
    }
    internal static ManagementNumber RequiredNumber(JsonElement value, string field) =>
        OptionalNumber(value, field) ?? throw new ManagementContractException(SecretErrorCode.Unknown);
    internal static bool? OptionalBoolean(JsonElement value, string field) =>
        value.TryGetProperty(field, out _) ? ManagementJson.Boolean(value, field) : null;
    internal static DateTimeOffset? Date(JsonElement value, string field, bool nullable = false)
    {
        if (nullable && (!value.TryGetProperty(field, out var optional) || optional.ValueKind == JsonValueKind.Null))
            return null;
        if (!value.TryGetProperty(field, out var child) || !child.TryGetDateTimeOffset(out var result))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        string text = child.GetString()!;
        if (text.Length < 20 || !(text.EndsWith('Z') ||
            text.Length >= 25 && text[^6] is '+' or '-'))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return result;
    }
    internal static SecretMaterial Material(JsonElement root, string field)
    {
        string value = ManagementJson.Required(root, field);
        if (value.Length is < 1 or > 16384 || !ManagementJson.IsValidText(value))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return SecretMaterial.FromText(value);
    }
    internal static IReadOnlyList<IdentityTrustedIp>? CopyIps(IEnumerable<IdentityTrustedIp>? values)
    {
        if (values is null) return null;
        var copy = values.Take(101).ToArray();
        if (copy.Length is < 1 or > 100 || copy.Any(value => value is null))
            throw new ArgumentException("Invalid trusted IP input budget.");
        return Array.AsReadOnly(copy);
    }
    internal static void Ips(Utf8JsonWriter writer, string field, IReadOnlyList<IdentityTrustedIp>? values)
    {
        if (values is null) return;
        writer.WriteStartArray(field);
        foreach (var value in values)
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "ipAddress", value: value.IpAddress);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
    internal static void OptionalText(string? value, int maximum)
    {
        if (value is not null && (value.Length > maximum || !ManagementJson.IsValidText(value)))
            throw new ArgumentException("Invalid protected authentication text.");
    }
    internal static ManagementTarget Intent(string organizationId, string resourceId, string action,
        Action<Utf8JsonWriter> write) =>
        new(organizationId, resourceId: resourceId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartArray();
            writer.WriteStringValue(action);
            write(writer);
            writer.WriteEndArray();
        }, "authentication"));
}
