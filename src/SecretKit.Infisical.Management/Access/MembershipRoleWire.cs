using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Internal.Access;

internal static class MembershipRoleWire
{
    internal static ManagementTarget Intent(string organizationId, string? projectId, string resourceId,
        Action<Utf8JsonWriter> write, string? expectedMembershipId = null) =>
        new(organizationId, projectId, resourceId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartArray();
            writer.WriteStringValue(expectedMembershipId);
            write(writer);
            writer.WriteEndArray();
        }, "role"));
}
