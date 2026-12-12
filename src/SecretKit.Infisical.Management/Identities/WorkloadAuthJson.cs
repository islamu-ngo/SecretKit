using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class WorkloadAuthJson
{
    // The public certificate contract explicitly returns text; the wire owner stays in custody.
    internal static string Certificate(SecretMaterial value) => value.Use(static text => text.Length <= 16384
        ? new string(text) : throw new ManagementContractException(SecretErrorCode.Unknown));

    internal static void Text(string? value, int maximum = 16384)
    {
        if (value is not null && value.Length > maximum) throw new ArgumentException("Workload input exceeds its text budget.");
    }
    internal static void Secret(SecretMaterial? material, int maximum = 16384)
    {
        material?.Use(maximum, static (characters, max) =>
        {
            if (characters.Length > max) throw new ArgumentException("Workload input exceeds its text budget.");
        });
    }
    internal static void WriteSecret(Utf8JsonWriter writer, string field, SecretMaterial? material)
    {
        material?.Use((writer, field), static (characters, state) => state.writer.WriteString(state.field, characters));
    }
    internal static void Uri(string? value)
    {
        if (value is null || value.Length == 0 || !System.Uri.TryCreate(value, UriKind.Absolute, out _))
            throw new ArgumentException("Invalid workload configuration URI.");
        Text(value);
    }
    internal static void Uuid(WorkloadAuthNullableText? value)
    {
        if (value?.Value is { } text && !WireUuidFormat.IsValid(text))
            throw new ArgumentException("Invalid workload configuration UUID.");
    }
    internal static IReadOnlyList<string>? Strings(IEnumerable<string>? values, bool nonempty)
    {
        if (values is null) return null;
        var copy = values.Take(101).ToArray();
        if (copy.Length > 100 || copy.Any(value => value is null || nonempty && value.Length == 0))
            throw new ArgumentException("Invalid workload string array.");
        foreach (string value in copy) Text(value);
        return Array.AsReadOnly(copy);
    }
    internal static IReadOnlyDictionary<string, string>? Map(IReadOnlyDictionary<string, string>? values)
    {
        if (values is null) return null;
        if (values.Count > 100) throw new ArgumentException("Workload map exceeds its budget.");
        var copy = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in values)
        {
            if (pair.Key is null || pair.Value is null) throw new ArgumentException("Invalid workload map.");
            Text(pair.Key);
            Text(pair.Value);
            copy.Add(pair.Key, pair.Value);
        }
        return new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(copy);
    }
    internal static void String(Utf8JsonWriter writer, string field, string? value)
    {
        if (value is not null) writer.WriteString(propertyName: field, value);
    }
    internal static void Nullable(Utf8JsonWriter writer, string field, WorkloadAuthNullableText? value)
    {
        if (value is not null) writer.WriteString(propertyName: field, value.Value);
    }
    internal static void Strings(Utf8JsonWriter writer, string field, IReadOnlyList<string>? values)
    {
        if (values is null) return;
        writer.WriteStartArray(field);
        foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }
    internal static void Map(Utf8JsonWriter writer, string field, IReadOnlyDictionary<string, string>? values)
    {
        if (values is null) return;
        writer.WriteStartObject(field);
        foreach (var pair in values) writer.WriteString(propertyName: pair.Key, pair.Value);
        writer.WriteEndObject();
    }
    internal static ManagementNumber? Number(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out var child)) return null;
        return new ManagementNumber(child);
    }
    internal static string? OptionalResponse(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out _)) return null;
        return ManagementJson.Required(value, field);
    }
    internal static ProjectField<string> NullableResponse(JsonElement value, string field) =>
        !value.TryGetProperty(field, out var child) ? default : child.ValueKind == JsonValueKind.Null
            ? ProjectField<string>.Null() : ProjectField<string>.Present(ManagementJson.Required(value, field));
    internal static IReadOnlyList<string> ResponseStrings(JsonElement value, string field)
    {
        var array = ManagementJson.Array(value, field);
        var copy = array.Select(item => item.ValueKind == JsonValueKind.String && item.GetString()!.Length <= 16384
            ? item.GetString()! : throw new ManagementContractException(SecretErrorCode.Unknown)).Take(101).ToArray();
        if (copy.Length > 100) throw new ManagementContractException(SecretErrorCode.Unknown);
        return Array.AsReadOnly(copy);
    }
}
