using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Audit;

// A list or create response carries provider-assigned IDs. Existing-share responses must
// match the exact ID in the approved target before any material leaves the wire scope.
internal sealed record ShareProjection
{
    private ShareProjection(ManagementTarget target, string? id, bool inspection)
    {
        OrganizationId = target.OrganizationId;
        Id = id;
        RequiresAccessEvidence = inspection;
    }

    internal static ShareProjection Organization(ManagementTarget target) => new(target, null, inspection: false);
    internal static ShareProjection Inspection(ManagementTarget target) => new(target, RequireId(target), inspection: true);
    internal static ShareProjection Exact(ManagementTarget target) => new(target, RequireId(target), inspection: false);

    private static string RequireId(ManagementTarget target) =>
        target.ResourceId ?? throw new ManagementContractException(SecretErrorCode.Invalid);

    internal string OrganizationId { get; }
    internal string? Id { get; }
    internal bool RequiresAccessEvidence { get; }

    public override string ToString() => "[ShareProjection]";
}

internal sealed class ShareWireResponse
{
    private readonly List<ShareWireRow> _rows = [];
    private bool _admitted = true;
    private int? _total;

    internal static ShareWireResponse Read(ref Utf8JsonReader reader, JsonSerializerOptions options, JsonElement shape,
        bool list, string? material)
    {
        var result = new ShareWireResponse();
        if (!list) { result.Row(ref reader, shape, options, material); return result; }
        if (reader.TokenType != JsonTokenType.StartObject) throw new JsonException();
        bool found = false;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals("secrets"u8), count = reader.ValueTextEquals("totalCount"u8);
            reader.Read();
            if (data && reader.TokenType == JsonTokenType.StartArray)
            {
                found = true;
                result.ReadRows(ref reader, shape, options);
            }
            else if (count) result.ReadTotal(ref reader);
            else { result._admitted = false; reader.Skip(); }
        }
        result._admitted &= found;
        return result;
    }

    private void ReadRows(ref Utf8JsonReader reader, JsonElement shape, JsonSerializerOptions options)
    {
        var scan = reader;
        if (MembershipWireRow.Count(ref scan) > 1000) throw new JsonException();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) Row(ref reader, shape, options, null);
    }

    private void ReadTotal(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out int total)) _total = total;
        else { _admitted = false; reader.Skip(); }
    }

    private void Row(ref Utf8JsonReader reader, JsonElement shape, JsonSerializerOptions options, string? material)
    {
        _admitted &= WireShape.Matches(reader, shape, options);
        _rows.Add(ShareWireRow.Read(ref reader, options, material));
    }
    private void Admit()
    {
        if (!_admitted) throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    internal ManagementPage<SharedSecretMetadata> Page(ManagementTarget target, ManagementPageWindow page)
    {
        // Project every bounded row before count/cardinality and final closure/format checks.
        var selection = ShareProjection.Organization(target);
        SharedSecretMetadata[] values = _rows.Select(row => new SharedSecretMetadata(row, selection)).ToArray();
        if (_total is not >= 0 || values.Length != Math.Min(val1: page.Limit, val2: Math.Max(val1: 0, val2: _total.Value - page.Offset)))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        Admit();
        int end = page.Offset + values.Length;
        return new(values, end >= _total, end >= _total ? null : end);
    }
    internal SharedSecretMetadata Metadata(ShareProjection selection)
    {
        var result = new SharedSecretMetadata(_rows[0], selection);
        Admit();
        return result;
    }
    internal CreatedShare Created(ManagementTarget target, WireMaterialScope custody)
    {
        var row = _rows[0];
        var metadata = new SharedSecretMetadata(row, ShareProjection.Organization(target));
        SecretMaterial link = row.SharedSecretLink.Required;
        Admit();
        var result = new CreatedShare(metadata, link);
        custody.Transfer(link);
        return result;
    }
    internal SharedValue Accessed(ManagementTarget target, WireMaterialScope custody)
    {
        var row = _rows[0];
        var metadata = new SharedSecretMetadata(row, ShareProjection.Exact(target));
        if (!row.SecretValue.Present || row.SecretValue.IsNull) throw new ManagementContractException(SecretErrorCode.Denied);
        SecretMaterial value = row.SecretValue.Required;
        Admit();
        var result = new SharedValue(metadata, value);
        custody.Transfer(value);
        return result;
    }
}
