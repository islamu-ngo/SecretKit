using System.Collections.ObjectModel;
using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Access;

internal static class RoleLookupPermissions
{
    internal static bool BoundedArray(Utf8JsonReader scan)
    {
        if (scan.TokenType != JsonTokenType.StartArray) return false;
        int count = 0;
        while (scan.Read() && scan.TokenType != JsonTokenType.EndArray)
        {
            if (++count > 1000) return false;
            scan.Skip();
        }
        return true;
    }
    // Only one admitted permission is materialized at a time. The existing domain
    // constructor copies scalar/array selections and owns the opaque conditions snapshot.
    internal static IReadOnlyList<RolePermissionSummary>? Read(ref Utf8JsonReader reader,
        JsonElement itemShape, JsonSerializerOptions options) =>
        Read(ref reader, itemShape, options, validateShape: true);

    // Privilege envelopes apply final closure only after every public row has projected.
    internal static IReadOnlyList<RolePermissionSummary>? ReadProjection(ref Utf8JsonReader reader) =>
        Read(ref reader, itemShape: default, options: null, validateShape: false);

    private static ReadOnlyCollection<RolePermissionSummary>? Read(ref Utf8JsonReader reader, JsonElement itemShape,
        JsonSerializerOptions? options, bool validateShape)
    {
        if (!BoundedArray(reader))
        {
            reader.Skip();
            return null;
        }

        List<RolePermissionSummary>? result = [];
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            if (result is null || result.Count == 1000 || validateShape && !WireShape.Matches(reader, itemShape, options!))
            {
                result = null;
                reader.Skip();
                continue;
            }

            using JsonDocument item = JsonDocument.ParseValue(ref reader);
            try { result.Add(new RolePermissionSummary(item.RootElement)); }
            catch (ManagementContractException) { result = null; }
        }
        return result?.AsReadOnly();
    }
}
