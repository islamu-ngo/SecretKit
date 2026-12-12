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
    private sealed record Row
    {
        internal required T? Value { get; init; }
        internal required string? Org { get; init; }
        internal required string? Id { get; init; }
        internal required string? Username { get; init; }
        internal required SecretErrorCode? Fault { get; init; }
        internal required bool DomainValid { get; init; }

        public override string ToString() => "[GroupRow]";
    }

    private bool _mixed;
    private readonly List<Row> _rows = [];
    private bool _strict = true, _bounded = true;
    private int? _total;
    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);

    internal static GroupWireRows<T> Read(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string? envelope, RowCollection collection, bool mixed, int offset, int limit)
    {
        var result = new GroupWireRows<T> { _mixed = mixed };
        if (collection == RowCollection.Single)
        {
            result.ReadRow(ref reader, options, domain, convert: true);
            return result;
        }
        int count = result.CountRows(reader, envelope, collection);
        if (count is < 0 or > 1000)
        {
            result._bounded = false;
            reader.Skip();
            return result;
        }
        bool valid = count <= limit && (collection != RowCollection.Counted ||
            result._total is >= 0 && count == Math.Min(val1: limit, val2: Math.Max(val1: 0, val2: result._total.Value - offset)));
        result._strict &= valid;
        if (envelope is null) result.Array(ref reader, options, domain, valid);
        else result.ReadEnvelope(ref reader, options, domain, envelope, valid);
        return result;
    }

    private int CountRows(Utf8JsonReader probe, string? envelope, RowCollection collection)
    {
        if (envelope is null) return Count(ref probe);
        if (probe.TokenType != JsonTokenType.StartObject) return -1;
        int count = -1;
        while (probe.Read() && probe.TokenType == JsonTokenType.PropertyName)
        {
            bool array = probe.ValueTextEquals(envelope);
            bool total = collection == RowCollection.Counted && probe.ValueTextEquals("totalCount"u8);
            probe.Read();
            if (array) count = Count(ref probe);
            else
            {
                if (total && probe.TokenType == JsonTokenType.Number && probe.TryGetInt32(out int n)) _total = n;
                else _strict = false;
                probe.Skip();
            }
        }
        return count;
    }

    private void ReadEnvelope(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string envelope, bool convert)
    {
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool array = reader.ValueTextEquals(envelope);
            reader.Read();
            if (array) Array(ref reader, options, domain, convert);
            else reader.Skip();
        }
    }

    private static int Count(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.StartArray) { reader.Skip(); return -1; }
        int count = 0;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) { count++; reader.Skip(); }
        return count;
    }

    private void Array(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool convert)
    {
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) ReadRow(ref reader, options, domain, convert);
    }

    private void ReadRow(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool convert)
    {
        var (org, id, username, fault) = Coordinates(reader);
        T? typed = null;
        if (convert)
        {
            var candidate = reader;
            try { typed = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))); }
            catch (JsonException) { }
        }
        _rows.Add(new()
        {
            Value = typed,
            Org = org,
            Id = id,
            Username = username,
            Fault = fault,
            DomainValid = typed is not null || WireShape.Matches(reader, domain, options)
        });
        reader.Skip();
    }

    private (string? Org, string? Id, string? Username, SecretErrorCode? Fault) Coordinates(Utf8JsonReader scan)
    {
        string? org = null, id = null, username = null, kind = null;
        bool joined = false;
        if (scan.TokenType == JsonTokenType.StartObject)
            while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
            {
                if (scan.ValueTextEquals("orgId"u8)) org = Text(ref scan);
                else if (scan.ValueTextEquals("id"u8)) id = Text(ref scan);
                else if (scan.ValueTextEquals("username"u8)) username = Text(ref scan);
                else if (!_mixed) { scan.Read(); scan.Skip(); }
                else if (scan.ValueTextEquals("type"u8)) kind = Text(ref scan);
                else if (scan.ValueTextEquals("joinedGroupAt"u8)) joined = Joined(ref scan);
                else { scan.Read(); scan.Skip(); }
            }
        return (org, id, username, Classify(id, joined, kind));
    }

    private static SecretErrorCode? Classify(string? id, bool joined, string? kind)
    {
        return id is not null && joined && kind is not (null or "user" or "machineIdentity")
            ? SecretErrorCode.Unsupported : null;
    }

    private static bool Joined(ref Utf8JsonReader scan)
    {
        var before = scan;
        before.Read();
        return Text(ref scan) is not null || before.TokenType == JsonTokenType.Null;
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
            Compare(actual: row.Org, wanted: org);
            Compare(actual: row.Id, wanted: id);
            Compare(actual: row.Username, wanted: username);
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
        var values = Project(map, org, id: null, username: null);
        int end = offset + values.Length;
        bool complete = _total is { } total ? end >= total : limit is null || values.Length < limit;
        return new(values, complete, complete ? null : end);
    }
}
