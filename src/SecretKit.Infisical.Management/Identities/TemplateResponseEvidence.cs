using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal enum TemplateResponseKind { Single, List, Search, Usage, Unlink }

internal sealed class TemplateDateTextConverter : JsonConverter<string>
{
    private static readonly WireDateTimeOffsetConverter Dates = new();
    public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        _ = Dates.Read(ref reader, typeof(DateTimeOffset), options);
        return reader.GetString()!;
    }
    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value);
}

// Complete rows require the generated success contract. Rejected rows retain
// only the evidence needed to reproduce correspondence and domain check order.
internal sealed class TemplateResponseEvidence
{
    private sealed record Row
    {
        internal required string? Org { get; init; }
        internal required string? Id { get; init; }
        internal required string? Name { get; init; }
        internal required string? Method { get; init; }
        internal required bool DomainValid { get; init; }
        internal required IdentityTemplateSummary? Summary { get; init; }

        public override string ToString() => "[IdentityTemplateRow]";
    }


    private readonly List<Row> _rows = [];
    private readonly List<IdentityTemplateUsage> _usage = [];
    private bool _strict, _array, _overflow, _badUsage;
    private int? _total;

    internal static TemplateResponseEvidence Read(ref Utf8JsonReader reader, JsonSerializerOptions options,
        TemplateResponseKind mode, JsonElement shape)
    {
        var result = new TemplateResponseEvidence { _strict = WireShape.Matches(reader, shape, options) };
        if (mode == TemplateResponseKind.Single) result.ReadRow(ref reader, options);
        else if (mode != TemplateResponseKind.Search) result.ReadArray(ref reader, mode, options);
        else if (reader.TokenType != JsonTokenType.StartObject) reader.Skip();
        else
        {
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                bool rows = reader.ValueTextEquals("templates"u8), count = reader.ValueTextEquals("totalCount"u8);
                reader.Read();
                if (rows) result.ReadArray(ref reader, mode, options);
                else
                {
                    if (count && reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out int total))
                        result._total = total;
                    reader.Skip();
                }
            }
        }
        return result;
    }

    private void ReadArray(ref Utf8JsonReader reader, TemplateResponseKind mode, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray) { reader.Skip(); return; }
        _array = true;
        var scan = reader;
        int count = 0;
        while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
        {
            if (++count > 1000)
            {
                _overflow = true;
                reader.Skip();
                return;
            }
            scan.Skip();
        }
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            if (mode is TemplateResponseKind.Usage or TemplateResponseKind.Unlink)
                ReadUsage(ref reader, options, mode == TemplateResponseKind.Unlink);
            else ReadRow(ref reader, options);
        }
    }

    private void ReadRow(ref Utf8JsonReader reader, JsonSerializerOptions options)
    {
        var candidate = reader;
        try
        {
            var metadata = (JsonTypeInfo<GetIdentityAuthTemplateResult>)options.GetTypeInfo(typeof(GetIdentityAuthTemplateResult));
            if (JsonSerializer.Deserialize(ref candidate, metadata) is { } wire)
            {
                var summary = new IdentityTemplateSummary(wire);
                _rows.Add(new()
                {
                    Org = summary.OrganizationId,
                    Id = summary.Id,
                    Name = summary.Name,
                    Method = summary.NativeMethod,
                    DomainValid = true,
                    Summary = summary
                });
                reader = candidate;
                return;
            }
        }
        catch (Exception error) when (error is JsonException or ManagementContractException) { }
        bool valid = WireShape.Matches(reader, GetIdentityAuthTemplateEvidence.DomainShape, options);
        string? org = null, id = null, name = null, method = null;
        if (reader.TokenType == JsonTokenType.StartObject)
        {
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals("orgId"u8)) org = ReadText(ref reader);
                else if (reader.ValueTextEquals("id"u8)) id = ReadText(ref reader);
                else if (reader.ValueTextEquals("name"u8)) name = ReadText(ref reader);
                else if (reader.ValueTextEquals("authMethod"u8)) method = ReadText(ref reader);
                else { reader.Read(); reader.Skip(); }
            }
        }
        else reader.Skip();
        _rows.Add(new()
        {
            Org = org,
            Id = id,
            Name = name,
            Method = method,
            DomainValid = valid,
            Summary = null
        });
    }

    private static string? ReadText(ref Utf8JsonReader reader)
    {
        reader.Read();
        string? text = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        reader.Skip();
        return text is { Length: <= 16384 } ? text : null;
    }

    private void ReadUsage(ref Utf8JsonReader reader, JsonSerializerOptions options, bool unlink)
    {
        var candidate = reader;
        try
        {
            IdentityTemplateUsage usage;
            if (unlink)
            {
                var row = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<DeleteIdentityAuthTemplateUsageResultValueItem>)
                    options.GetTypeInfo(typeof(DeleteIdentityAuthTemplateUsageResultValueItem)));
                if (row is null) throw Unknown();
                usage = new(identity: row.IdentityId, name: row.IdentityName, auth: row.AuthId);
            }
            else
            {
                var row = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<GetIdentityAuthTemplateUsageResultValueItem>)
                    options.GetTypeInfo(typeof(GetIdentityAuthTemplateUsageResultValueItem)));
                if (row is null) throw Unknown();
                usage = new(identity: row.IdentityId, name: row.IdentityName, null);
            }
            _usage.Add(usage);
            reader = candidate;
            return;
        }
        catch (Exception error) when (error is JsonException or ManagementContractException) { }
        _strict = false;
        ReadRejectedUsage(ref reader, unlink);
    }

    // Unlink's subset check precedes closure, but follows construction of every row.
    private void ReadRejectedUsage(ref Utf8JsonReader reader, bool unlink)
    {
        string? id = null, name = null, auth = null;
        if (unlink && reader.TokenType == JsonTokenType.StartObject)
        {
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals("identityId"u8)) id = ReadText(ref reader);
                else if (reader.ValueTextEquals("identityName"u8)) name = ReadText(ref reader);
                else if (reader.ValueTextEquals("authId"u8)) auth = ReadText(ref reader);
                else { reader.Read(); reader.Skip(); }
            }
        }
        else reader.Skip();
        RecordRejectedUsage(id, name, auth);
    }

    private void RecordRejectedUsage(string? id, string? name, string? auth)
    {
        if (string.IsNullOrWhiteSpace(id) || name is null || string.IsNullOrWhiteSpace(auth)) _badUsage = true;
        else _usage.Add(new(identity: id, name, auth));
    }

    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);
    private static void Compare(string? actual, string? expected)
    {
        if (expected is null) return;
        if (actual is null) throw Unknown();
        if (actual != expected) throw new ManagementContractException(SecretErrorCode.Invalid);
    }

    private IdentityTemplateSummary[] Summaries(string org, string? id, string? name, IdentityTemplateAuthMethod? method)
    {
        if (_overflow) throw Unknown();
        foreach (var row in _rows)
        {
            Compare(actual: row.Org, expected: org);
            Compare(actual: row.Id, expected: id);
            Compare(actual: row.Name, expected: name);
            if (method is { } selected) Compare(actual: row.Method, expected: IdentityTemplateWire.NativeMethod(selected));
            if (!row.DomainValid) throw Unknown();
        }
        if (!_strict || _rows.Any(row => row.Summary is null)) throw Unknown();
        return _rows.Select(row => row.Summary!).ToArray();
    }

    internal IdentityTemplateSummary Single(string org, string? id = null, string? name = null, IdentityTemplateAuthMethod? method = null) =>
        Summaries(org, id, name, method).Single();

    internal ManagementPage<IdentityTemplateSummary> List(string org, IdentityTemplateAuthMethod method) =>
        _array ? new(Summaries(org, id: null, name: null, method), isComplete: true) : throw Unknown();

    internal ManagementPage<IdentityTemplateSummary> Search(string org, int offset, int limit)
    {
        if (!_array) throw Unknown();
        var rows = Summaries(org, id: null, name: null, method: null);
        int end = offset + rows.Length;
        if (_total is not { } total || total < 0 || rows.Length > limit || rows.Length > 0 && total < end ||
            rows.Length == 0 && total > offset) throw Unknown();
        return new(rows, end >= total, end < total ? end : null);
    }

    internal ManagementPage<IdentityTemplateUsage> Usage(string[]? selected = null)
    {
        if (!_array || _overflow || _badUsage) throw Unknown();
        if (selected is not null && (_usage.Any(row => !selected.Contains(row.IdentityId, StringComparer.Ordinal)) ||
            _usage.Select(row => row.IdentityId).Distinct(StringComparer.Ordinal).Count() != _usage.Count))
            throw new ManagementContractException(SecretErrorCode.Invalid);
        if (!_strict) throw Unknown();
        return new(_usage, isComplete: true);
    }
}
