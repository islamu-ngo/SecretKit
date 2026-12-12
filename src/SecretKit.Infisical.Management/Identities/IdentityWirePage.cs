using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

[JsonConverter(typeof(IdentityPermissionPresence.Reader))]
internal readonly struct IdentityPermissionPresence
{
    internal sealed class Reader : JsonConverter<IdentityPermissionPresence>
    {
        public override IdentityPermissionPresence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        { reader.Skip(); return default; }
        public override void Write(Utf8JsonWriter writer, IdentityPermissionPresence value, JsonSerializerOptions options) =>
            throw new NotSupportedException("Permission values were not retained.");
    }
}

internal sealed class OptionalIdentityDateTextConverter : WireOptionalConverter<string>
{
    private static readonly TemplateDateTextConverter Date = new();
    public override WireOptional<string> Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
        reader.TokenType == JsonTokenType.Null ? WireOptional<string>.Null :
        WireOptional<string>.From(Date.Read(ref reader, typeof(string), options));
}

internal enum IdentityRowMode { Flat, Listed, Detail, Organization, Search }

internal readonly record struct IdentitySelection
{
    internal required OrganizationId Org { get; init; }
    internal ProjectId? Project { get; init; }
    internal MachineIdentityId? Id { get; init; }
    internal IdentityRowMode Mode { get; init; }
    internal IdentitySearchScope Scope { get; init; }

    public override string ToString() => "[IdentitySelection]";
}

internal sealed class IdentityWirePage<T> where T : class
{
    private readonly List<(T? Value, IdentityCoordinates Coordinates, bool DomainValid)> _rows = [];
    private bool _closed = true, _found;
    private int? _count;
    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);

    internal static IdentityWirePage<T> Read(ref Utf8JsonReader reader, JsonSerializerOptions options, string envelope,
        bool page, JsonElement domain, int offset = 0, int? limit = null)
    {
        var result = new IdentityWirePage<T>();
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        if (page)
        {
            var preflight = reader;
            if (!result.Preflight(ref preflight, envelope, out int rows)) { reader.Skip(); return result; }
            result.ReadPage(ref reader, options, envelope, domain, result.PageMatches(rows, offset, limit));
        }
        else result.ReadSingle(ref reader, options, envelope, domain);
        return result;
    }

    private void ReadSingle(ref Utf8JsonReader reader, JsonSerializerOptions options, string envelope, JsonElement domain)
    {
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals(envelope);
            reader.Read();
            if (!data) { _closed = false; reader.Skip(); continue; }
            _found = true;
            Row(ref reader, options, domain, convert: true);
        }
    }

    private void ReadPage(ref Utf8JsonReader reader, JsonSerializerOptions options, string envelope, JsonElement domain, bool convert)
    {
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool rows = reader.ValueTextEquals(envelope);
            bool count = reader.ValueTextEquals("totalCount"u8);
            reader.Read();
            if (rows && reader.TokenType == JsonTokenType.StartArray)
            {
                _found = true;
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) Row(ref reader, options, domain, convert);
            }
            else
            {
                if (!count) _closed = false;
                reader.Skip();
            }
        }
    }

    private bool Preflight(ref Utf8JsonReader scan, string envelope, out int rows)
    {
        rows = 0;
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            bool array = scan.ValueTextEquals(envelope), count = scan.ValueTextEquals("totalCount"u8);
            scan.Read();
            if (array && scan.TokenType == JsonTokenType.StartArray)
            {
                if (!CountRows(ref scan, ref rows)) return false;
            }
            else
            {
                if (count && scan.TokenType == JsonTokenType.Number && scan.TryGetInt32(out int total)) _count = total;
                scan.Skip();
            }
        }
        return true;
    }

    private static bool CountRows(ref Utf8JsonReader scan, ref int rows)
    {
        while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
        {
            if (++rows > 1000) return false;
            scan.Skip();
        }
        return true;
    }

    private static bool WithinRowLimits(ref Utf8JsonReader scan, JsonElement shape)
    {
        if (scan.TokenType == JsonTokenType.StartArray && shape.TryGetProperty("items", out var item))
        {
            int count = 0, maximum = shape.GetProperty("x-secretkit-row-limit").GetInt32();
            while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
                if (++count > maximum || !WithinRowLimits(ref scan, item)) return false;
        }
        else if (scan.TokenType == JsonTokenType.StartObject && shape.TryGetProperty("properties", out var properties))
            return WithinObjectLimits(ref scan, properties);
        else scan.Skip();
        return true;
    }

    private static bool WithinObjectLimits(ref Utf8JsonReader scan, JsonElement properties)
    {
        while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
        {
            JsonElement child = default;
            foreach (var property in properties.EnumerateObject())
                if (scan.ValueTextEquals(property.Name)) { child = property.Value; break; }
            scan.Read();
            if (child.ValueKind == JsonValueKind.Undefined) scan.Skip();
            else if (!WithinRowLimits(ref scan, child)) return false;
        }
        return true;
    }

    private void Row(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement domain, bool convert)
    {
        var scan = reader;
        bool bounded = WithinRowLimits(ref scan, domain);
        var coords = IdentityCoordinates.Read(reader);
        if (bounded && convert)
        {
            var candidate = reader;
            try
            {
                var typed = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T)));
                if (typed is not null) { _rows.Add((typed, coords, true)); reader = candidate; return; }
            }
            catch (JsonException) { }
        }
        _rows.Add((null, coords, bounded && WireShape.Matches(reader, domain, options)));
        reader.Skip();
    }

    private TResult[] Project<TResult>(IdentitySelection expected, Func<T, TResult> project)
    {
        if (!_found) throw Unknown();
        var results = new TResult[_rows.Count];
        bool strict = _closed;
        for (int i = 0; i < results.Length; i++)
        {
            var row = _rows[i];
            row.Coordinates.Check(expected);
            if (!row.DomainValid) throw Unknown();
            if (row.Value is null) strict = false;
            else results[i] = project(row.Value);
        }
        return strict ? results : throw Unknown();
    }

    internal TResult Single<TResult>(IdentitySelection expected, Func<T, TResult> project) => Project(expected, project).Single();
    internal ManagementPage<TResult> Page<TResult>(IdentitySelection expected, Func<T, TResult> project,
        int offset = 0, int? limit = null) where TResult : notnull
    {
        bool valid = PageMatches(rows: _rows.Count, offset, limit);
        if (!valid)
        {
            // The lexical/page verdict cannot publish rows. Preserve earlier correspondence.
            foreach (var row in _rows)
            {
                row.Coordinates.Check(expected);
                if (!row.DomainValid) break;
            }
            throw Unknown();
        }
        var items = Project(expected, project);
        int end = offset + items.Length;
        return new(items, end >= _count, limit is not null && end < _count ? end : null);
    }

    private bool PageMatches(int rows, int offset, int? limit) => _count is >= 0 && (limit is null ? rows <= _count :
        rows == Math.Min(val1: limit.Value, val2: Math.Max(val1: 0, val2: _count.Value - offset)));
}

