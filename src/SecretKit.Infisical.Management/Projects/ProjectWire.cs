using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Projects;

internal static class ProjectWire
{
    internal static string? Optional(string? value) => value is null ? null : CloudAuthJson.Text(value);
    internal static ProjectField<string> Text(WireOptional<string> value) => CloudAuthJson.NullableText(value);
    internal static ProjectField<string> Text(string value) => ProjectField<string>.Present(CloudAuthJson.Text(value));
    internal static ProjectField<bool> Flag(WireOptional<bool> value) => value.HasValue ? ProjectField<bool>.Present(value.Value) :
        value.IsNull ? ProjectField<bool>.Null() : default;
    internal static ProjectField<double> Number(WireOptional<ManagementNumber> value) => value.HasValue ? ProjectField<double>.Present(value.Value.FiniteDouble()) :
        value.IsNull ? ProjectField<double>.Null() : default;
    internal static ProjectField<IReadOnlyList<T>> Collection<TWire, T>(WireOptional<TWire[]> values, Func<TWire, T> map) where TWire : class =>
        values.HasValue ? Collection(values.Value, map) : values.IsNull ? ProjectField<IReadOnlyList<T>>.Null() : default;
    internal static ProjectField<IReadOnlyList<T>> Collection<TWire, T>(TWire[] values, Func<TWire, T> map) where TWire : class =>
        ProjectField<IReadOnlyList<T>>.Present(Array.AsReadOnly(Array.ConvertAll(values, value =>
            value is null ? throw new ManagementContractException(SecretErrorCode.Unknown) : map(value))));

    internal static string TypeName(ProjectType type) => type switch
    {
        ProjectType.SecretManager => "secret-manager",
        ProjectType.CertificateManager => "cert-manager",
        ProjectType.Kms => "kms",
        ProjectType.SecretScanning => "secret-scanning",
        ProjectType.Pam => "pam",
        ProjectType.AgentVault => "agent-vault",
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    internal static ProjectField<T> Field<T>(JsonElement value, string field, Func<JsonElement, T> parse,
        bool nullable = false) where T : notnull
    {
        if (value.ValueKind != JsonValueKind.Object)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        if (!value.TryGetProperty(field, out var child)) return default;
        if (child.ValueKind != JsonValueKind.Null) return ProjectField<T>.Present(parse(child));
        if (nullable) return ProjectField<T>.Null();
        throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    internal static ProjectField<string> StringField(JsonElement value, string field, bool nullable = false) =>
        Field(value, field, String, nullable);
    internal static ProjectField<double> NumberField(JsonElement value, string field, bool nullable = false) =>
        Field(value, field, Number, nullable);
    internal static ProjectField<bool> BooleanField(JsonElement value, string field, bool nullable = false) =>
        Field(value, field, child => child.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? child.GetBoolean() : throw new ManagementContractException(SecretErrorCode.Unknown), nullable);
    internal static string String(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString()!.Length > 16384)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return value.GetString()!;
    }
    internal static string? RequiredNullableString(JsonElement value, string field)
    {
        var result = StringField(value, field, nullable: true);
        if (!result.IsPresent) throw new ManagementContractException(SecretErrorCode.Unknown);
        return result.IsNull ? null : result.Value;
    }
    internal static double Number(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out double number) || !double.IsFinite(number))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return number;
    }
    internal static ProjectField<IReadOnlyList<T>> Collection<T>(JsonElement value, string field,
        Func<JsonElement, T> parse, bool nullable = false) where T : notnull =>
        Field<IReadOnlyList<T>>(value, field,
            child => Array.AsReadOnly(ManagementJson.Array(child).Select(parse).ToArray()), nullable);
    internal static string[]? CopyStrings(IReadOnlyList<string>? values)
    {
        if (values is null) return null;
        string[] copy = values.Take(1001).ToArray();
        if (copy.Length > 1000 || copy.Any(value => value is null || value.Length > 16384))
            throw new ArgumentException("Invalid project string collection.");
        return copy;
    }
    internal static void Position(double? position, bool create)
    {
        if (position is { } number && (!double.IsFinite(number) || (create && number < 1)))
            throw new ArgumentException("Invalid environment position.");
    }
    internal static ManagementTarget Intent(string organizationId, string? projectId, string? resourceId,
        Action<Utf8JsonWriter> write) =>
        new(organizationId, projectId, resourceId, secondaryId: ManagementJson.IntentFingerprint(write, "project"));

    internal static ManagementTarget Approval<T>(ManagementRequest<T> request) where T : notnull
    {
        using (request) return request.Target;
    }

    internal static string InventoryPath(string? typeName, bool? includeRoles)
    {
        string path = "/api/v1/projects";
        if (typeName is not null) path += "?type=" + typeName;
        if (includeRoles is { } roles) path += (typeName is null ? "?" : "&") + "includeRoles=" + (roles ? "true" : "false");
        return path;
    }

    internal static ManagementTarget InventoryTarget(string organizationId, ProjectType? type, bool? includeRoles) =>
        Intent(organizationId, projectId: null, resourceId: null, writer =>
        {
            writer.WriteStartObject();
            if (type is { } selected) writer.WriteString(propertyName: "type", value: TypeName(selected));
            if (includeRoles is { } roles) writer.WriteBoolean("includeRoles", roles);
            writer.WriteEndObject();
        });

    internal static string EnvironmentPath(string projectId, string id) => ProjectOperations.ProjectPath(projectId) + "/environments/" + ManagementJson.Escape(id);
    internal static string TagPath(string projectId, string id) => ProjectOperations.ProjectPath(projectId) + "/tags/" + ManagementJson.Escape(id);

    internal static void EnvironmentFields(string? name, string? slug)
    {
        if (name is not null) ManagementJson.Text(name, 255);
        if (slug is not null) ManagementJson.Text(slug, 64);
    }

    internal static void WriteEnvironment(Utf8JsonWriter writer, string? name, string? slug, double? position)
    {
        writer.WriteStartObject();
        if (name is not null) writer.WriteString(propertyName: "name", value: name);
        if (slug is not null) writer.WriteString(propertyName: "slug", value: slug);
        if (position is { } order) writer.WriteNumber("position", order);
        writer.WriteEndObject();
    }

    internal static void WriteTag(Utf8JsonWriter writer, string slug, string color)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "slug", value: slug);
        writer.WriteString(propertyName: "color", value: color);
        writer.WriteEndObject();
    }

    internal static void ValidateDescription(string? description)
    {
        if (description is not null && (description.Length > 1024 || !ManagementJson.IsValidText(description)))
            throw new ArgumentException("Invalid project description.");
    }
}
