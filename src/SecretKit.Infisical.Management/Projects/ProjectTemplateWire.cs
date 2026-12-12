using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Projects;

internal static class ProjectTemplateWire
{
    internal static void Text(string value, int maximum = 16384) => RolePermissionWire.Text(value, maximum);
    internal static T[] Copy<T>(IReadOnlyList<T> values) where T : class
    {
        ArgumentNullException.ThrowIfNull(values);
        T[] copy = values.Take(1001).ToArray();
        if (copy.Length > 1000 || copy.Any(v => v is null))
            throw new ArgumentException("Invalid project template collection.");
        return copy;
    }
    internal static string[] RoleNames(IReadOnlyList<string> roles)
    {
        string[] copy = Copy(roles);
        if (copy.Length == 0) throw new ArgumentException("At least one template principal role is required.");
        foreach (string role in copy) Text(role);
        return copy;
    }
    internal static void Principal(Utf8JsonWriter writer, string field, string value, IReadOnlyList<string> roles)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: field, value);
        Array(writer, "roles", roles, (w, v) => w.WriteStringValue(v));
        writer.WriteEndObject();
    }
    internal static void Array<T>(Utf8JsonWriter writer, string field, IReadOnlyList<T> values, Action<Utf8JsonWriter, T> write)
    {
        writer.WriteStartArray(field);
        foreach (var value in values) write(writer, value);
        writer.WriteEndArray();
    }
    internal static void Collection<T>(Utf8JsonWriter writer, string field, ProjectTemplateCollection<T>? values,
        Action<Utf8JsonWriter, T> write) where T : class
    {
        if (values is null) return;
        if (values.Values is null) writer.WriteNull(field);
        else Array(writer, field, values.Values, write);
    }
    internal static string Returned(string value, int maximum = 16384, bool nonempty = false) =>
        value is not null && value.Length <= maximum && (!nonempty || value.Length != 0) ? value : throw new ManagementContractException(SecretErrorCode.Unknown);

    internal static IReadOnlyList<T> Rows<TWire, T>(TWire[] values, Func<TWire, T> project) where TWire : class =>
        System.Array.AsReadOnly(System.Array.ConvertAll(values, value =>
            value is null ? throw new ManagementContractException(SecretErrorCode.Unknown) : project(value)));

    internal static ManagementTarget Intent(string organizationId, string resourceId, Action<Utf8JsonWriter> write) =>
        new(organizationId, resourceId: resourceId,
            secondaryId: ManagementJson.IntentFingerprint(write, "project template"));
}
