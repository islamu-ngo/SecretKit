using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Access;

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
    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);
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
        if (!_found) throw new ManagementContractException(SecretErrorCode.Unknown);
        var values = new T[_rows.Count];
        bool admitted = _valid;
        for (int i = 0; i < values.Length; i++)
        {
            var row = _rows[i];
            values[i] = map(row.Value);
            admitted &= row.Admitted;
        }
        return admitted ? values : throw new ManagementContractException(SecretErrorCode.Unknown);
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
