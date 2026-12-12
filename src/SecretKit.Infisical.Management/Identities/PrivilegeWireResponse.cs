using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Wire;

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
    internal enum Projection { Metadata, Permissions, Change }

    internal IdentityPrivilegeSummary Project(string? membership, string? slug, string? id, Projection projection)
    {
        if (membership is not null) MembershipWireRow.Equal(ProjectMembershipId, membership);
        if (slug is not null) MembershipWireRow.Equal(Slug, slug);
        if (projection == Projection.Change)
        {
            _ = CreatedAt.Required;
            _ = UpdatedAt.Required;
            if (!PermissionsArray) throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        return new(this, id, projection != Projection.Metadata);
    }
}
