using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Access;

// Endpoint-specific row classification is completed after the transport has settled the document.
internal sealed class GroupWireRows<T> where T : class
{
    private sealed record Row(T? Value, string? Org, string? Id, string? Username, SecretErrorCode? Fault, bool DomainValid);
    private readonly List<Row> _rows = [];
    private bool _strict = true, _bounded = true;
    private int? _total;
    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);

    internal static GroupWireRows<T> Read(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string? envelope, bool list, bool counted, bool mixed, int offset, int limit)
    {
        var result = new GroupWireRows<T>();
        if (!list) { result.ReadRow(ref reader, options, domain, false, true); return result; }
        var probe = reader;
        int count = -1;
        if (envelope is null) count = Count(ref probe);
        else if (probe.TokenType == JsonTokenType.StartObject)
        {
            while (probe.Read() && probe.TokenType == JsonTokenType.PropertyName)
            {
                bool array = probe.ValueTextEquals(envelope);
                bool total = counted && probe.ValueTextEquals("totalCount"u8);
                probe.Read();
                if (array) count = Count(ref probe);
                else
                {
                    if (total && probe.TokenType == JsonTokenType.Number && probe.TryGetInt32(out int n)) result._total = n;
                    else result._strict = false;
                    probe.Skip();
                }
            }
        }
        if (count is < 0 or > 1000)
        {
            result._bounded = false;
            reader.Skip();
            return result;
        }
        bool valid = count <= limit && (!counted || result._total is >= 0 && count == Math.Min(limit, Math.Max(0, result._total.Value - offset)));
        result._strict &= valid;
        if (envelope is null) result.Array(ref reader, options, domain, mixed, valid);
        else while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool array = reader.ValueTextEquals(envelope);
            reader.Read();
            if (array) result.Array(ref reader, options, domain, mixed, valid);
            else reader.Skip();
        }
        return result;
    }

    private static int Count(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.StartArray) { reader.Skip(); return -1; }
        int count = 0;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) { count++; reader.Skip(); }
        return count;
    }

    private void Array(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool mixed, bool convert)
    {
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) ReadRow(ref reader, options, domain, mixed, convert);
    }

    private void ReadRow(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool mixed, bool convert)
    {
        string? org = null, id = null, username = null, kind = null;
        bool joined = false;
        var scan = reader;
        if (scan.TokenType == JsonTokenType.StartObject)
            while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
            {
                if (scan.ValueTextEquals("orgId"u8)) org = Text(ref scan);
                else if (scan.ValueTextEquals("id"u8)) id = Text(ref scan);
                else if (scan.ValueTextEquals("username"u8)) username = Text(ref scan);
                else if (mixed && scan.ValueTextEquals("type"u8)) kind = Text(ref scan);
                else if (mixed && scan.ValueTextEquals("joinedGroupAt"u8))
                {
                    var before = scan;
                    before.Read();
                    joined = Text(ref scan) is not null || before.TokenType == JsonTokenType.Null;
                }
                else { scan.Read(); scan.Skip(); }
            }
        T? typed = null;
        if (convert)
        {
            var candidate = reader;
            try { typed = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))); }
            catch (JsonException) { }
        }
        bool valid = typed is not null || WireShape.Matches(reader, domain, options);
        SecretErrorCode? fault = mixed && id is not null && joined && kind is not (null or "user" or "machineIdentity")
            ? SecretErrorCode.Unsupported : null;
        _rows.Add(new(typed, org, id, username, fault, valid));
        reader.Skip();
    }

    private static string? Text(ref Utf8JsonReader reader)
    {
        reader.Read();
        string? text = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        reader.Skip();
        return text is { Length: <= 16384 } ? text : null;
    }

    private static void Compare(string? actual, string? wanted)
    {
        if (wanted is null) return;
        if (actual is null) throw Unknown();
        if (wanted != actual) throw new ManagementContractException(SecretErrorCode.Invalid);
    }

    private TResult[] Project<TResult>(Func<T, TResult> map, string? org, string? id, string? username)
    {
        if (!_bounded) throw Unknown();
        var values = new TResult[_rows.Count];
        bool strict = _strict;
        for (int i = 0; i < values.Length; i++)
        {
            var row = _rows[i];
            Compare(row.Org, org);
            Compare(row.Id, id);
            Compare(row.Username, username);
            if (row.Fault is { } fault) throw new ManagementContractException(fault);
            if (!row.DomainValid) throw Unknown();
            if (row.Value is null) strict = false;
            else values[i] = map(row.Value);
        }
        return strict ? values : throw Unknown();
    }

    internal TResult Single<TResult>(Func<T, TResult> map, string? org = null, string? id = null, string? username = null) =>
        Project(map, org, id, username).Single();
    internal ManagementPage<TResult> Page<TResult>(Func<T, TResult> map, string? org = null, int offset = 0, int? limit = null)
        where TResult : notnull
    {
        var values = Project(map, org, null, null);
        int end = offset + values.Length;
        bool complete = _total is { } total ? end >= total : limit is null || values.Length < limit;
        return new(values, complete, complete ? null : end);
    }
}
