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
    private sealed record Row(string? Org, string? Id, string? Name, string? Method,
        bool DomainValid, IdentityTemplateSummary? Summary);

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
                _rows.Add(new(summary.OrganizationId, summary.Id, summary.Name, summary.NativeMethod, true, summary));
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
        _rows.Add(new(org, id, name, method, valid, null));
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
                usage = new(row.IdentityId, row.IdentityName, row.AuthId);
            }
            else
            {
                var row = JsonSerializer.Deserialize(ref candidate, (JsonTypeInfo<GetIdentityAuthTemplateUsageResultValueItem>)
                    options.GetTypeInfo(typeof(GetIdentityAuthTemplateUsageResultValueItem)));
                if (row is null) throw Unknown();
                usage = new(row.IdentityId, row.IdentityName, null);
            }
            _usage.Add(usage);
            reader = candidate;
            return;
        }
        catch (Exception error) when (error is JsonException or ManagementContractException) { }
        _strict = false;
        // Unlink's subset check precedes closure, but follows construction of every row.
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
        if (string.IsNullOrWhiteSpace(id) || name is null || string.IsNullOrWhiteSpace(auth)) _badUsage = true;
        else _usage.Add(new(id, name, auth));
    }

    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);
    private static void Compare(string? actual, string? expected)
    {
        if (expected is null) return;
        if (actual is null) throw Unknown();
        if (actual != expected) throw new ManagementContractException(SecretErrorCode.Invalid);
    }

    private IdentityTemplateSummary[] Summaries(string org, string? id, string? name, string? method)
    {
        if (_overflow) throw Unknown();
        foreach (var row in _rows)
        {
            Compare(row.Org, org);
            Compare(row.Id, id);
            Compare(row.Name, name);
            Compare(row.Method, method);
            if (!row.DomainValid) throw Unknown();
        }
        if (!_strict || _rows.Any(row => row.Summary is null)) throw Unknown();
        return _rows.Select(row => row.Summary!).ToArray();
    }

    internal IdentityTemplateSummary Single(string org, string? id = null, string? name = null, string? method = null) =>
        Summaries(org, id, name, method).Single();

    internal ManagementPage<IdentityTemplateSummary> List(string org, string method) =>
        _array ? new(Summaries(org, null, null, method), true) : throw Unknown();

    internal ManagementPage<IdentityTemplateSummary> Search(string org, int offset, int limit)
    {
        if (!_array) throw Unknown();
        var rows = Summaries(org, null, null, null);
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
        return new(_usage, true);
    }
}
