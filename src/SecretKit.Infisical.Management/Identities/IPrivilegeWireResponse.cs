using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal interface IPrivilegeWireResponse : IWireResponse
{
    PrivilegeWireResponse Body { get; }
}

internal sealed class PrivilegeWireResponse
{
    private readonly List<PrivilegeWireRow> _rows = [];
    private bool _admitted = true;

    internal static PrivilegeWireResponse Read(ref Utf8JsonReader reader, JsonSerializerOptions options,
        JsonElement shape, string envelope, bool list)
    {
        if (reader.TokenType != JsonTokenType.StartObject) throw new JsonException();
        var result = new PrivilegeWireResponse();
        bool found = false;
        bool permissions = shape.GetProperty("properties").TryGetProperty("permissions", out _);
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            bool data = reader.ValueTextEquals(envelope);
            reader.Read();
            if (!data) { result._admitted = false; reader.Skip(); continue; }
            found = true;
            if (!list) result.Row(ref reader, shape, options, permissions);
            else
            {
                if (!RoleLookupPermissions.BoundedArray(reader)) throw new JsonException();
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray) result.Row(ref reader, shape, options, permissions);
            }
        }
        if (!found) throw new JsonException();
        return result;
    }
    private void Row(ref Utf8JsonReader reader, JsonElement shape, JsonSerializerOptions options, bool permissions)
    {
        _admitted &= WireShape.Matches(reader, shape, options);
        _rows.Add(PrivilegeWireRow.Read(ref reader, permissions));
    }
    private void Admit()
    {
        if (!_admitted) throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    internal IdentityPrivilegeSummary Single(string? membership = null, string? slug = null, string? id = null, bool precheck = false)
    {
        var summary = _rows[0].Project(membership, slug, id,
            precheck ? PrivilegeWireRow.Projection.Change : PrivilegeWireRow.Projection.Permissions);
        Admit();
        return summary;
    }
    internal ManagementPage<IdentityPrivilegeSummary> Page(string? membership = null)
    {
        HashSet<string>? seen = membership is null ? null : new(StringComparer.Ordinal);
        var values = new IdentityPrivilegeSummary[_rows.Count];
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = _rows[i].Project(membership, slug: null, id: null,
                membership is null ? PrivilegeWireRow.Projection.Metadata : PrivilegeWireRow.Projection.Change);
            if (seen?.Add(values[i].Id) == false) throw new ManagementContractException(SecretErrorCode.Invalid);
        }
        Admit();
        return new(values, isComplete: true);
    }
}
