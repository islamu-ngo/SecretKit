using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Wire;

internal sealed partial class MembershipWireRow
{
    internal IdentityCustomRoleMetadata CustomRoleMetadata() => new(new ListMachineIdentitiesResultIdentitiesItemCustomRole
    {
        Id = Id.Required,
        Name = Name.Required,
        Slug = Slug.Required,
        Description = Description.Optional,
        Permissions = !Permissions.Present ? default : Permissions.IsNull ? WireOptional<IdentityPermissionPresence>.Null :
            WireOptional<IdentityPermissionPresence>.From(default)
    });
    internal static string? Optional(MembershipField<string> value) =>
        !value.Present || value.IsNull ? null : value.Required;
    internal static bool? Optional(MembershipField<bool> value) =>
        !value.Present || value.IsNull ? null : value.Required;
    internal static void Equal(MembershipField<string> value, string expected)
    {
        if (value.Required != expected) throw new ManagementContractException(SecretErrorCode.Invalid);
    }
    internal static ProjectField<IReadOnlyList<string>> Collection(MembershipField<string[]> value, bool nullable = false) =>
        !value.Present ? default : value.IsNull && nullable ? ProjectField<IReadOnlyList<string>>.Null() :
        ProjectField<IReadOnlyList<string>>.Present(Array.AsReadOnly(value.Required));
    private static MembershipField<string> ReadText(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string>.Null;
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text)
            return MembershipField<string>.From(text);
        reader.Skip();
        return MembershipField<string>.Invalid;
    }
    private static readonly WireDateTimeOffsetConverter Dates = new();
    // Organization-user membership validates these dates before comparing the nested user.
    private static MembershipField<string> ReadDate(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.String) return ReadText(ref reader);
        try { _ = Dates.Read(ref reader, typeof(DateTimeOffset), InfisicalManagementJsonContext.Default.Options); }
        catch (JsonException) { return MembershipField<string>.Invalid; }
        return ReadText(ref reader);
    }
    private static MembershipField<bool> ReadPresence(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<bool>.Null;
        reader.Skip();
        return MembershipField<bool>.From(true);
    }
    private static MembershipField<bool> ReadFlag(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<bool>.Null;
        if (reader.TokenType is JsonTokenType.True or JsonTokenType.False) return MembershipField<bool>.From(reader.GetBoolean());
        reader.Skip();
        return MembershipField<bool>.Invalid;
    }
    private static MembershipField<MembershipWireRow> ReadObject(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.StartObject) return MembershipField<MembershipWireRow>.From(Read(ref reader));
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<MembershipWireRow>.Null;
        reader.Skip();
        return MembershipField<MembershipWireRow>.Invalid;
    }
    internal static int Count(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.StartArray) return -1;
        int count = 0;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) { count++; reader.Skip(); }
        return count;
    }
    private static MembershipField<MembershipWireRow[]> ReadRows(ref Utf8JsonReader reader)
    {
        var scan = reader;
        int count = Count(ref scan);
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<MembershipWireRow[]>.Null;
        if (count is < 0 or > 1000) { reader.Skip(); return MembershipField<MembershipWireRow[]>.Invalid; }
        var rows = new MembershipWireRow[count];
        for (int i = 0; i < count; i++) { reader.Read(); rows[i] = Read(ref reader); }
        reader.Read();
        return MembershipField<MembershipWireRow[]>.From(rows);
    }
    private static MembershipField<string[]> ReadStrings(ref Utf8JsonReader reader)
    {
        var scan = reader;
        int count = Count(ref scan);
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string[]>.Null;
        if (count is < 0 or > 1000) { reader.Skip(); return MembershipField<string[]>.Invalid; }
        var values = new string[count];
        for (int i = 0; i < count; i++)
        {
            reader.Read();
            if (reader.TokenType != JsonTokenType.String || reader.GetString() is not { Length: <= 16384 } value)
            {
                reader = scan;
                return MembershipField<string[]>.Invalid;
            }
            values[i] = value;
        }
        reader.Read();
        return MembershipField<string[]>.From(values);
    }
}
