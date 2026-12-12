using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Wire;

internal sealed partial class ListOrganizationAuditLogsEvidence
{
    private sealed record Row(string? Organization, string? Project, ListOrganizationAuditLogsResultAuditLogsItem? Entry);
    private readonly List<Row> _rows = [];
    internal ManagementPage<AuditRow> Page(ManagementTarget scope, ManagementPageWindow page)
    {
        if (_rows.Count > page.Limit) throw new ManagementContractException(SecretErrorCode.Unknown);
        var rows = new AuditRow[_rows.Count];
        for (int i = 0; i < rows.Length; i++)
        {
            Row row = _rows[i];
            SecretOutcome<AuditEntry> outcome;
            try
            {
                GroupText.Compare(actual: row.Organization, expected: scope.OrganizationId);
                GroupText.Compare(actual: row.Project, expected: scope.ProjectId);
                outcome = SecretOutcome<AuditEntry>.Success(new(row.Entry ?? throw new ManagementContractException(SecretErrorCode.Unknown)));
            }
            catch (ManagementContractException error) { outcome = SecretOutcome<AuditEntry>.Failure(error.Error); }
            rows[i] = new(page.Offset + i, outcome);
        }
        return ScopedAccessOperations.BoundedPage(rows, page.Offset, page.Limit);
    }

    internal sealed class Reader : JsonConverter<ListOrganizationAuditLogsEvidence>
    {
        public override ListOrganizationAuditLogsEvidence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            ReadEnvelope(ref reader);
            var result = new ListOrganizationAuditLogsEvidence();
            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
                if (result._rows.Count == 1000) throw new JsonException();
                var (org, project) = Coordinates(reader);
                // Advance the enclosing reader independently: a rejected row must not consume its neighbor.
                var candidate = reader;
                reader.Skip();
                ListOrganizationAuditLogsResultAuditLogsItem? entry = null;
                try { entry = JsonSerializer.Deserialize(ref candidate, InfisicalManagementJsonContext.Default.ListOrganizationAuditLogsResultAuditLogsItem); }
                catch (JsonException) { /* Page reports a failed row without discarding its neighbors. */ }
                result._rows.Add(new(Organization: org, project, entry));
            }
            if (!reader.Read() || reader.TokenType != JsonTokenType.EndObject) throw new JsonException();
            return result;
        }

        private static void ReadEnvelope(ref Utf8JsonReader reader)
        {
            if (reader.TokenType != JsonTokenType.StartObject || !reader.Read() || reader.TokenType != JsonTokenType.PropertyName ||
                !reader.ValueTextEquals("auditLogs"u8) || !reader.Read() || reader.TokenType != JsonTokenType.StartArray)
                throw new JsonException();
        }

        private static (string? Org, string? Project) Coordinates(Utf8JsonReader scan)
        {
            string? org = null, project = null;
            if (scan.TokenType != JsonTokenType.StartObject) return default;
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
            return (org, project);
        }

        public override void Write(Utf8JsonWriter writer, ListOrganizationAuditLogsEvidence value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}
