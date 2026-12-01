using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Wire;

[JsonConverter(typeof(AuditMetadataPresence.Reader))]
internal readonly struct AuditMetadataPresence
{
    internal sealed class Reader : JsonConverter<AuditMetadataPresence>
    {
        public override AuditMetadataPresence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        { reader.Skip(); return default; }
        public override void Write(Utf8JsonWriter writer, AuditMetadataPresence value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}

internal sealed partial class ListOrganizationAuditLogsEvidence
{
    private sealed record Row(string? Organization, string? Project, ListOrganizationAuditLogsResultAuditLogsItem? Entry);
    private readonly List<Row> _rows = [];
    internal ManagementPage<AuditRow> Page(ManagementTarget scope, int offset, int limit)
    {
        if (_rows.Count > limit) throw new ManagementContractException(SecretStatus.Unknown);
        var rows = new AuditRow[_rows.Count];
        for (int i = 0; i < rows.Length; i++)
        {
            Row row = _rows[i];
            SecretOutcome<AuditEntry> outcome;
            try
            {
                GroupText.Compare(row.Organization, scope.OrganizationId);
                GroupText.Compare(row.Project, scope.ProjectId);
                outcome = SecretOutcome<AuditEntry>.Success(new(row.Entry ?? throw new ManagementContractException(SecretStatus.Unknown)));
            }
            catch (ManagementContractException error) { outcome = SecretOutcome<AuditEntry>.Failure(error.Status); }
            rows[i] = new(offset + i, outcome);
        }
        return ScopedAccessOperations.BoundedPage(rows, offset, limit);
    }

    internal sealed class Reader : JsonConverter<ListOrganizationAuditLogsEvidence>
    {
        public override ListOrganizationAuditLogsEvidence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.StartObject || !reader.Read() || reader.TokenType != JsonTokenType.PropertyName ||
                !reader.ValueTextEquals("auditLogs"u8) || !reader.Read() || reader.TokenType != JsonTokenType.StartArray)
                throw new JsonException();
            var result = new ListOrganizationAuditLogsEvidence();
            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
                if (result._rows.Count == 1000) throw new JsonException();
                var scan = reader;
                string? org = null, project = null;
                if (scan.TokenType == JsonTokenType.StartObject)
                    while (scan.Read() && scan.TokenType == JsonTokenType.PropertyName)
                    {
                        bool owner = scan.ValueTextEquals("orgId"u8), selected = scan.ValueTextEquals("projectId"u8);
                        scan.Read();
                        if ((owner || selected) && scan.TokenType == JsonTokenType.String && scan.GetString() is { Length: <= 16384 } text)
                        {
                            if (owner) org = text;
                            else project = text;
                        }
                        scan.Skip();
                    }
                // Advance the enclosing reader independently: a rejected row must not consume its neighbor.
                var candidate = reader;
                reader.Skip();
                ListOrganizationAuditLogsResultAuditLogsItem? entry = null;
                try { entry = JsonSerializer.Deserialize(ref candidate, InfisicalManagementJsonContext.Default.ListOrganizationAuditLogsResultAuditLogsItem); }
                catch (JsonException) { }
                result._rows.Add(new(org, project, entry));
            }
            if (!reader.Read() || reader.TokenType != JsonTokenType.EndObject) throw new JsonException();
            return result;
        }
        public override void Write(Utf8JsonWriter writer, ListOrganizationAuditLogsEvidence value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}
