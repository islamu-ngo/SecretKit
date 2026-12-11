using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class InventorySelectorWire
{
    internal static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 1024 || value.Any(char.IsControl))
            throw new ArgumentException("Invalid protected inventory selector.");
        return Uri.EscapeDataString(value);
    }

    internal static ManagementTarget Intent(string organizationId, string? projectId, string query,
        bool? roleArray = null, string? resourceId = null)
    {
        return new(organizationId, projectId, resourceId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("query", query);
            if (roleArray is { } array) writer.WriteBoolean("roleArray", array);
            else writer.WriteNull("roleArray");
            writer.WriteEndObject();
        }));
    }
}
