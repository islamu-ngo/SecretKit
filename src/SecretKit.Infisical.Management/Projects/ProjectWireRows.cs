using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Projects;

internal enum ProjectRowKind { Project, Environment, Tag, Role, Authorization, Integration, Template }
internal readonly record struct ProjectSelection(string? Organization = null, string? Type = null, string? Id = null,
    string? Slug = null, string? Project = null, string? Name = null);

internal sealed class ProjectWireRows<T> where T : class
{
    private sealed record Row(T? Value, string? Org, string? Type, string? Id, string? Slug,
        string? Project, bool Echoed, bool Domain, string? Name, bool TypePresent);
    private bool _template;
    private readonly List<Row> _rows = [];
    private bool _closed = true, _found, _echoRequired;
    private string? _echo;
    private int? _total;

    internal static ProjectWireRows<T> Read(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain,
        string? envelope, ProjectRowKind kind, bool list, bool echo, bool counted, int offset = 0, int limit = 1000)
    {
        var result = new ProjectWireRows<T> { _echoRequired = echo, _template = kind == ProjectRowKind.Template };
        if (envelope is null)
        {
            result._found = true;
            result.ReadRow(ref reader, options, domain, true);
            return result;
        }
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        var scan = reader;
        int length = -1;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            if (scan.ValueTextEquals(envelope))
            {
                scan.Read();
                if (list && scan.TokenType == JsonTokenType.StartArray)
                {
                    length = 0;
                    while (scan.Read() && scan.TokenType != JsonTokenType.EndArray) { length++; scan.Skip(); }
                }
                else scan.Skip();
            }
            else if (echo && scan.ValueTextEquals("projectId"u8)) result._echo = Text(ref scan);
            else if (echo && scan.ValueTextEquals("message"u8)) { scan.Read(); scan.Skip(); }
            else if (counted && scan.ValueTextEquals("totalCount"u8))
            {
                scan.Read();
                if (scan.TokenType == JsonTokenType.Number && scan.TryGetInt32(out int n)) result._total = n;
                scan.Skip();
            }
            else { result._closed = false; scan.Read(); scan.Skip(); }
        }
        if (list && (length < 0 || length > 1000)) { reader.Skip(); return result; }
        bool convert = !counted || result._total >= length;
        result._closed &= convert;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals(envelope);
            reader.Read();
            if (!data) { reader.Skip(); continue; }
            result._found = true;
            if (list)
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) result.ReadRow(ref reader, options, domain, convert);
            else result.ReadRow(ref reader, options, domain, convert);
        }
        return result;
    }

    private static bool Bounded(ref Utf8JsonReader scan, JsonElement shape)
    {
        if (scan.TokenType == JsonTokenType.StartArray && shape.TryGetProperty("anyOf", out var alternatives))
        {
            foreach (var alternative in alternatives.EnumerateArray())
                if (alternative.TryGetProperty("items", out _)) return Bounded(ref scan, alternative);
        }
        if (scan.TokenType == JsonTokenType.StartArray && shape.TryGetProperty("items", out var item))
        {
            int length = 0;
            while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
                if (++length > 1000 || !Bounded(ref scan, item)) return false;
        }
        else if (scan.TokenType == JsonTokenType.StartObject && shape.TryGetProperty("properties", out var fields))
        {
            while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
            {
                JsonElement child = default;
                foreach (var field in fields.EnumerateObject()) if (scan.ValueTextEquals(field.Name)) { child = field.Value; break; }
                scan.Read();
                if (child.ValueKind == JsonValueKind.Undefined) scan.Skip();
                else if (!Bounded(ref scan, child)) return false;
            }
        }
        else scan.Skip();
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
        string? org = null, type = null, id = null, slug = null, project = null;
        bool echoed = false, typePresent = false;
        string? name = null;
        if (scan.TokenType == JsonTokenType.StartObject)
            while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
            {
                if (scan.ValueTextEquals("orgId"u8)) org = Text(ref scan);
                else if (scan.ValueTextEquals("type"u8)) { typePresent = true; type = Text(ref scan); }
                else if (_template && scan.ValueTextEquals("name"u8)) name = Text(ref scan);
                else if (scan.ValueTextEquals("id"u8)) id = Text(ref scan);
                else if (scan.ValueTextEquals("slug"u8)) slug = Text(ref scan);
                else if (scan.ValueTextEquals("projectId"u8)) { echoed = true; project = Text(ref scan); }
                else { scan.Read(); scan.Skip(); }
            }
        scan = reader;
        bool bounded = Bounded(ref scan, domain);
        T? typed = null;
        if (convert && bounded)
        {
            scan = reader;
            try { typed = JsonSerializer.Deserialize(ref scan, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T))); }
            catch (JsonException) { }
        }
        _rows.Add(new(typed, org, type, id, slug, project, echoed, typed is not null || bounded && WireShape.Matches(reader, domain, options), name, typePresent));
        reader.Skip();
    }

    private TResult[] Project<TResult>(ProjectSelection selection, Func<T, TResult> map)
    {
        if (_echoRequired) GroupText.Compare(_echo, selection.Project);
        if (!_found) throw new ManagementContractException(SecretErrorCode.Unknown);
        var values = new TResult[_rows.Count];
        bool strict = _closed;
        for (int i = 0; i < values.Length; i++)
        {
            var row = _rows[i];
            GroupText.Compare(row.Org, selection.Organization);
            if (!_template) GroupText.Compare(row.Type, selection.Type);
            GroupText.Compare(row.Project, selection.Project);
            GroupText.Compare(row.Id, selection.Id);
            if (_template)
            {
                GroupText.Compare(row.Name, selection.Name);
                if (row.TypePresent)
                {
                    if (row.Type is null) throw new ManagementContractException(SecretErrorCode.Unknown);
                    GroupText.Compare(row.Type, selection.Type);
                }
            }
            GroupText.Compare(row.Slug, selection.Slug);
            if (!row.Domain) throw new ManagementContractException(SecretErrorCode.Unknown);
            if (row.Value is null) strict = false;
            else values[i] = map(row.Value);
        }
        return strict ? values : throw new ManagementContractException(SecretErrorCode.Unknown);
    }

    internal TResult Single<TResult>(ProjectSelection selection, Func<T, TResult> map) => Project(selection, map).Single();
    internal ManagementPage<TResult> Page<TResult>(ProjectSelection selection, Func<T, TResult> map, int offset = 0) where TResult : notnull
    {
        var values = Project(selection, map);
        // ListProjects exposes no offset selector, so do not invent a continuation.
        return new(values, _total is null || values.Length == _total);
    }
}
