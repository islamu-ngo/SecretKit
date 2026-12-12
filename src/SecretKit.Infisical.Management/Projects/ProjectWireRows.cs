using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Projects;

internal enum ProjectRowKind { Project, Environment, Tag, Role, Authorization, Integration, Template }

internal readonly record struct ProjectSelection
{
    internal OrganizationId? Organization { get; init; }
    internal string? Type { get; init; }
    internal string? Id { get; init; }
    internal string? Slug { get; init; }
    internal ProjectId? Project { get; init; }
    internal string? Name { get; init; }

    public override string ToString() => "[ProjectSelection]";
}

internal sealed class ProjectWireRows<T> where T : class
{
    private sealed record Row
    {
        internal required T? Value { get; init; }
        internal required string? Org { get; init; }
        internal required string? Type { get; init; }
        internal required string? Id { get; init; }
        internal required string? Slug { get; init; }
        internal required string? Project { get; init; }
        internal required bool Domain { get; init; }
        internal required string? Name { get; init; }
        internal required bool TypePresent { get; init; }

        public override string ToString() => "[ProjectRow]";
    }

    private bool _template;
    private readonly List<Row> _rows = [];
    private bool _closed = true, _found, _echoRequired;
    private string? _echo;
    private int? _total;

    internal static ProjectWireRows<T> Read(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string? envelope, ProjectRowKind kind, RowCollection collection, bool echo)
    {
        var result = new ProjectWireRows<T> { _echoRequired = echo, _template = kind == ProjectRowKind.Template };
        if (envelope is null)
        {
            result._found = true;
            result.ReadRow(ref reader, options, domain, convert: true);
            return result;
        }
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        bool list = collection != RowCollection.Single;
        int length = result.ScanEnvelope(reader, envelope, collection);
        if (list && length is < 0 or > 1000) { reader.Skip(); return result; }
        bool convert = collection != RowCollection.Counted || result._total >= length;
        result._closed &= convert;
        result.ReadEnvelope(ref reader, options, domain, envelope, collection, convert);
        return result;
    }

    private int ScanEnvelope(Utf8JsonReader scan, string envelope, RowCollection collection)
    {
        int length = -1;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            if (scan.ValueTextEquals(envelope))
            {
                scan.Read();
                if (collection != RowCollection.Single && scan.TokenType == JsonTokenType.StartArray)
                    length = MembershipWireRow.Count(ref scan);
                else scan.Skip();
            }
            else ReadMetadata(ref scan, collection);
        }
        return length;
    }

    private void ReadMetadata(ref Utf8JsonReader scan, RowCollection collection)
    {
        if (_echoRequired && scan.ValueTextEquals("projectId"u8)) _echo = Text(ref scan);
        else if (_echoRequired && scan.ValueTextEquals("message"u8)) { scan.Read(); scan.Skip(); }
        else if (collection == RowCollection.Counted && scan.ValueTextEquals("totalCount"u8))
        {
            scan.Read();
            if (scan.TokenType == JsonTokenType.Number && scan.TryGetInt32(out int n)) _total = n;
            scan.Skip();
        }
        else { _closed = false; scan.Read(); scan.Skip(); }
    }

    private void ReadEnvelope(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string envelope, RowCollection collection, bool convert)
    {
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals(envelope);
            reader.Read();
            if (!data) { reader.Skip(); continue; }
            _found = true;
            if (collection == RowCollection.Single) ReadRow(ref reader, options, domain, convert);
            else while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) ReadRow(ref reader, options, domain, convert);
        }
    }

    private static bool Bounded(ref Utf8JsonReader scan, JsonElement shape)
    {
        if (scan.TokenType == JsonTokenType.StartArray) return BoundedArray(ref scan, shape);
        if (scan.TokenType == JsonTokenType.StartObject && shape.TryGetProperty("properties", out var fields))
            return BoundedObject(ref scan, fields);
        else scan.Skip();
        return true;
    }

    private static bool BoundedArray(ref Utf8JsonReader scan, JsonElement shape)
    {
        if (shape.TryGetProperty("anyOf", out var alternatives))
        {
            foreach (var alternative in alternatives.EnumerateArray())
                if (alternative.TryGetProperty("items", out _)) return BoundedArray(ref scan, alternative);
        }
        if (!shape.TryGetProperty("items", out var item)) { scan.Skip(); return true; }
        int length = 0;
        while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
            if (++length > 1000 || !Bounded(ref scan, item)) return false;
        return true;
    }

    private static bool BoundedObject(ref Utf8JsonReader scan, JsonElement fields)
    {
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            JsonElement child = default;
            foreach (var field in fields.EnumerateObject()) if (scan.ValueTextEquals(field.Name)) { child = field.Value; break; }
            scan.Read();
            if (child.ValueKind == JsonValueKind.Undefined) scan.Skip();
            else if (!Bounded(ref scan, child)) return false;
        }
        return true;
    }

    private static string? Text(ref Utf8JsonReader scan)
    {
        scan.Read();
        string? value = scan.TokenType == JsonTokenType.String ? scan.GetString() : null;
        scan.Skip();
        return value is { Length: <= 16384 } ? value : null;
    }

    private void ReadRow(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool convert)
    {
        var scan = reader;
        bool bounded = Bounded(ref scan, domain);
        T? typed = null;
        if (convert && bounded)
        {
            scan = reader;
            try { typed = JsonSerializer.Deserialize(ref scan, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))); }
            catch (JsonException) { }
        }
        _rows.Add(Observe(reader, typed, typed is not null || bounded && WireShape.Matches(reader, domain, options)));
        reader.Skip();
    }

    private bool IsTemplateName(Utf8JsonReader scan) => _template && scan.ValueTextEquals("name"u8);

    private Row Observe(Utf8JsonReader scan, T? typed, bool valid)
    {
        string? org = null, type = null, id = null, slug = null, project = null;
        bool typePresent = false;
        string? name = null;
        if (scan.TokenType == JsonTokenType.StartObject)
            while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
            {
                if (scan.ValueTextEquals("orgId"u8)) org = Text(ref scan);
                else if (scan.ValueTextEquals("type"u8)) { typePresent = true; type = Text(ref scan); }
                else if (IsTemplateName(scan)) name = Text(ref scan);
                else if (scan.ValueTextEquals("id"u8)) id = Text(ref scan);
                else if (scan.ValueTextEquals("slug"u8)) slug = Text(ref scan);
                else if (scan.ValueTextEquals("projectId"u8)) project = Text(ref scan);
                else { scan.Read(); scan.Skip(); }
            }
        return new()
        {
            Value = typed,
            Org = org,
            Type = type,
            Id = id,
            Slug = slug,
            Project = project,
            Domain = valid,
            Name = name,
            TypePresent = typePresent
        };
    }

    private TResult[] Project<TResult>(ProjectSelection selection, Func<T, TResult> map)
    {
        if (_echoRequired) GroupText.Compare(actual: _echo, expected: selection.Project?.Value);
        if (!_found) throw new ManagementContractException(SecretErrorCode.Unknown);
        var values = new TResult[_rows.Count];
        bool strict = _closed;
        for (int i = 0; i < values.Length; i++)
        {
            var row = _rows[i];
            CheckCoordinates(row, selection);
            if (!row.Domain) throw new ManagementContractException(SecretErrorCode.Unknown);
            if (row.Value is null) strict = false;
            else values[i] = map(row.Value);
        }
        return strict ? values : throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    private void CheckCoordinates(Row row, ProjectSelection selection)
    {
        GroupText.Compare(actual: row.Org, expected: selection.Organization?.Value);
        if (!_template) GroupText.Compare(actual: row.Type, expected: selection.Type);
        GroupText.Compare(actual: row.Project, expected: selection.Project?.Value);
        GroupText.Compare(actual: row.Id, expected: selection.Id);
        if (_template)
        {
            GroupText.Compare(actual: row.Name, expected: selection.Name);
            if (row.TypePresent)
            {
                if (row.Type is null) throw new ManagementContractException(SecretErrorCode.Unknown);
                GroupText.Compare(actual: row.Type, expected: selection.Type);
            }
        }
        GroupText.Compare(actual: row.Slug, expected: selection.Slug);
    }

    internal TResult Single<TResult>(ProjectSelection selection, Func<T, TResult> map) => Project(selection, map).Single();
    internal ManagementPage<TResult> Page<TResult>(ProjectSelection selection, Func<T, TResult> map, int offset = 0) where TResult : notnull
    {
        var values = Project(selection, map);
        // ListProjects exposes no offset selector, so do not invent a continuation.
        return new(values, _total is null || values.Length == _total);
    }
}
