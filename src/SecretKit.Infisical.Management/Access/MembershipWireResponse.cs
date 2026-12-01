using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Wire;

internal readonly struct MembershipField<T> where T : notnull
{
    private readonly byte _state;
    private readonly T? _value;

    private MembershipField(byte state, T? value) => (_state, _value) = (state, value);
    internal bool Present => _state != 0;
    internal bool IsNull => _state == 1;
    internal T Required => _state == 2 ? _value! : throw Unknown();
    internal static MembershipField<T> Null => new(1, default);
    internal static MembershipField<T> Invalid => new(3, default);
    internal static MembershipField<T> From(T value) => new(2, value);
    internal IdentityField<T> IdentityField(bool nullable = false) => !Present ? default :
        IsNull && nullable ? Management.IdentityField<T>.Null() : Management.IdentityField<T>.Present(Required);
    internal WireOptional<T> Optional => !Present ? default : IsNull ? WireOptional<T>.Null : WireOptional<T>.From(Required);
    internal ProjectField<T> Field(bool nullable = false) => !Present ? default :
        IsNull && nullable ? ProjectField<T>.Null() : ProjectField<T>.Present(Required);
    private static ManagementContractException Unknown() => new(SecretStatus.Unknown);
}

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
        if (value.Required != expected) throw new ManagementContractException(SecretStatus.Invalid);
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

internal sealed class MembershipWireResponse
{
    private readonly List<(MembershipWireRow Value, bool Admitted)> _rows = [];
    private bool _found, _valid = true;
    private int? _total;
    internal static MembershipWireResponse Read(ref Utf8JsonReader reader, JsonSerializerOptions options,
        string envelope, JsonElement shape, bool list, bool counted, int offset, int limit)
    {
        var result = new MembershipWireResponse();
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        var scan = reader;
        int rows = -1;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            bool data = scan.ValueTextEquals(envelope);
            bool total = counted && scan.ValueTextEquals("totalCount"u8);
            scan.Read();
            if (data && list && scan.TokenType == JsonTokenType.StartArray) rows = MembershipWireRow.Count(ref scan);
            else
            {
                if (total && scan.TokenType == JsonTokenType.Number && scan.TryGetInt32(out int n)) result._total = n;
                else if (!data) result._valid = false;
                scan.Skip();
            }
        }
        if (list && (rows < 0 || rows > 1000))
        {
            reader.Skip();
            return result;
        }
        // Admission is known before row reading, but bounded failure evidence must
        // retain the original row-before-count classification. It cannot admit a page.
        if (list)
            result._valid &= rows <= limit && (!counted ||
                result._total is >= 0 && rows == Math.Min(limit, Math.Max(0, result._total.Value - offset)));
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals(envelope);
            reader.Read();
            if (!data) { reader.Skip(); continue; }
            result._found = true;
            if (!list) result.Row(ref reader, shape, options);
            else while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) result.Row(ref reader, shape, options);
        }
        return result;
    }

    private void Row(ref Utf8JsonReader reader, JsonElement shape, JsonSerializerOptions options)
    {
        bool strict = WireShape.Matches(reader, shape, options);
        var row = MembershipWireRow.Read(ref reader);
        _rows.Add((row, strict));
    }

    private T[] Project<T>(Func<MembershipWireRow, T> map)
    {
        if (!_found) throw new ManagementContractException(SecretStatus.Unknown);
        var values = new T[_rows.Count];
        bool admitted = _valid;
        for (int i = 0; i < values.Length; i++)
        {
            var row = _rows[i];
            values[i] = map(row.Value);
            admitted &= row.Admitted;
        }
        return admitted ? values : throw new ManagementContractException(SecretStatus.Unknown);
    }
    internal T Single<T>(Func<MembershipWireRow, T> map) => Project(map).Single();
    internal ManagementPage<T> Page<T>(Func<MembershipWireRow, T> map, int offset = 0, int? limit = null) where T : notnull
    {
        var values = Project(map);
        int end = offset + values.Length;
        bool complete = _total is { } total ? end >= total : limit is null || values.Length < limit;
        return new(values, complete, complete ? null : end);
    }
}
