using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Wire;

internal sealed partial class ShareWireRow
{
    private static MembershipField<string> ReadText(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string>.Null;
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text)
            return MembershipField<string>.From(text);
        reader.Skip();
        return MembershipField<string>.Invalid;
    }
    private static MembershipField<bool> ReadFlag(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<bool>.Null;
        if (reader.TokenType is JsonTokenType.False or JsonTokenType.True) return MembershipField<bool>.From(reader.GetBoolean());
        reader.Skip();
        return MembershipField<bool>.Invalid;
    }
    private static MembershipField<double> ReadNumber(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<double>.Null;
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetDouble(out double value) && double.IsFinite(value))
            return MembershipField<double>.From(value);
        reader.Skip();
        return MembershipField<double>.Invalid;
    }
    private static MembershipField<SecretMaterial> ReadMaterial(ref Utf8JsonReader reader, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<SecretMaterial>.Null;
        if (reader.TokenType == JsonTokenType.String && (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) <= 6 * 16384)
        {
            var custody = options.Converters.OfType<WireMaterialScope>().Single();
            SecretMaterial value = custody.Read(ref reader, typeof(SecretMaterial), options);
            int length = 0;
            value.Use(text => length = text.Length);
            if (length <= 16384) return MembershipField<SecretMaterial>.From(value);
        }
        reader.Skip();
        return MembershipField<SecretMaterial>.Invalid;
    }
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
                var scan = reader;
                if (MembershipWireRow.Count(ref scan) > 1000) throw new JsonException();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) result.Row(ref reader, shape, options, null);
            }
            else if (count && reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out int total)) result._total = total;
            else { result._admitted = false; reader.Skip(); }
        }
        result._admitted &= found;
        return result;
    }
    private void Row(ref Utf8JsonReader reader, JsonElement shape, JsonSerializerOptions options, string? material)
    {
        _admitted &= WireShape.Matches(reader, shape, options);
        _rows.Add(ShareWireRow.Read(ref reader, options, material));
    }
    private void Admit()
    {
        if (!_admitted) throw new ManagementContractException(SecretStatus.Unknown);
    }
    internal ManagementPage<SharedSecretMetadata> Page(string org, int offset, int limit)
    {
        // Project every bounded row before count/cardinality and final closure/format checks.
        SharedSecretMetadata[] values = _rows.Select(row => new SharedSecretMetadata(row, org)).ToArray();
        if (_total is not >= 0 || values.Length != Math.Min(limit, Math.Max(0, _total.Value - offset)))
            throw new ManagementContractException(SecretStatus.Unknown);
        Admit();
        int end = offset + values.Length;
        return new(values, end >= _total, end >= _total ? null : end);
    }
    internal SharedSecretMetadata Metadata(string org, string id, bool inspection = false)
    {
        var result = new SharedSecretMetadata(_rows[0], org, id, inspection);
        Admit();
        return result;
    }
    internal CreatedShare Created(string org, WireMaterialScope custody)
    {
        var row = _rows[0];
        var metadata = new SharedSecretMetadata(row, org);
        SecretMaterial link = row.SharedSecretLink.Required;
        Admit();
        var result = new CreatedShare(metadata, link);
        custody.Transfer(link);
        return result;
    }
    internal SharedValue Accessed(string org, string id, WireMaterialScope custody)
    {
        var row = _rows[0];
        var metadata = new SharedSecretMetadata(row, org, id);
        if (!row.SecretValue.Present || row.SecretValue.IsNull) throw new ManagementContractException(SecretStatus.Denied);
        SecretMaterial value = row.SecretValue.Required;
        Admit();
        var result = new SharedValue(metadata, value);
        custody.Transfer(value);
        return result;
    }
}
