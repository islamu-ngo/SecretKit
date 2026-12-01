using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Wire;

internal interface IPrivilegeWireResponse : IWireResponse
{
    PrivilegeWireResponse Body { get; }
}

internal sealed partial class PrivilegeWireRow
{
    internal bool PermissionsArray;
    private static MembershipField<IReadOnlyList<RolePermissionSummary>> ReadPermissions(ref Utf8JsonReader reader, out bool array)
    {
        array = RoleLookupPermissions.BoundedArray(reader);
        var permissions = RoleLookupPermissions.ReadProjection(ref reader);
        return permissions is null ? MembershipField<IReadOnlyList<RolePermissionSummary>>.Invalid :
            MembershipField<IReadOnlyList<RolePermissionSummary>>.From(permissions);
    }
    private static MembershipField<string> ReadText(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null) return MembershipField<string>.Null;
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } value)
            return MembershipField<string>.From(value);
        reader.Skip();
        return MembershipField<string>.Invalid;
    }
    private static MembershipField<bool> ReadFlag(ref Utf8JsonReader reader)
    {
        if (reader.TokenType is JsonTokenType.True or JsonTokenType.False) return MembershipField<bool>.From(reader.GetBoolean());
        reader.Skip();
        return MembershipField<bool>.Invalid;
    }
    internal IdentityPrivilegeSummary Project(string? membership, string? slug, string? id, bool precheck, bool permissions)
    {
        if (membership is not null) MembershipWireRow.Equal(ProjectMembershipId, membership);
        if (slug is not null) MembershipWireRow.Equal(Slug, slug);
        if (precheck)
        {
            _ = CreatedAt.Required;
            _ = UpdatedAt.Required;
            if (!PermissionsArray) throw new ManagementContractException(SecretStatus.Unknown);
        }
        return new(this, id, permissions);
    }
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
        if (!_admitted) throw new ManagementContractException(SecretStatus.Unknown);
    }
    internal IdentityPrivilegeSummary Single(string? membership = null, string? slug = null, string? id = null, bool precheck = false)
    {
        var summary = _rows[0].Project(membership, slug, id, precheck, true);
        Admit();
        return summary;
    }
    internal ManagementPage<IdentityPrivilegeSummary> Page(string? membership = null)
    {
        HashSet<string>? seen = membership is null ? null : new(StringComparer.Ordinal);
        var values = new IdentityPrivilegeSummary[_rows.Count];
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = _rows[i].Project(membership, null, null, membership is not null, membership is not null);
            if (seen?.Add(values[i].Id) == false) throw new ManagementContractException(SecretStatus.Invalid);
        }
        Admit();
        return new(values, true);
    }
}
