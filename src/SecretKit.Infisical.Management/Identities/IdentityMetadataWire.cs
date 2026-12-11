using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal static class IdentityMetadataWire
{
    internal static string Checked(string value) => value is { Length: <= 16384 } ? value :
        throw new ManagementContractException(SecretErrorCode.Unknown);
    internal static IdentityField<T> AsField<T>(WireOptional<T> value) where T : notnull =>
        value.HasValue ? IdentityField<T>.Present(value.Value) : value.IsNull ? IdentityField<T>.Null() : default;
    internal static IdentityField<string> TextField(string value) => IdentityField<string>.Present(Checked(value));
    internal static IdentityField<string> TextField(WireOptional<string> value) =>
        value.HasValue ? TextField(value.Value) : value.IsNull ? IdentityField<string>.Null() : default;
    internal static IdentityField<IReadOnlyList<T>> Array<TWire, T>(WireOptional<TWire[]> values, Func<TWire, T> convert)
        where TWire : class => values.HasValue ? Array(values.Value, convert) : default;
    internal static IdentityField<IReadOnlyList<T>> Array<TWire, T>(TWire[] values, Func<TWire, T> convert) where TWire : class =>
        IdentityField<IReadOnlyList<T>>.Present(System.Array.AsReadOnly(System.Array.ConvertAll(values, value =>
            value is null ? throw new ManagementContractException(SecretErrorCode.Unknown) : convert(value))));
    internal static IdentityField<T> Field<T>(JsonElement value, string field, Func<JsonElement, T> parse,
        bool nullable = false) where T : notnull
    {
        if (value.ValueKind != JsonValueKind.Object)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        if (!value.TryGetProperty(field, out var child)) return default;
        if (child.ValueKind != JsonValueKind.Null) return IdentityField<T>.Present(parse(child));
        if (nullable) return IdentityField<T>.Null();
        throw new ManagementContractException(SecretErrorCode.Unknown);
    }
    internal static IdentityField<string> StringField(JsonElement value, string field, bool nullable = false) =>
        Field(value, field, String, nullable);
    internal static string String(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString()!.Length > 16384)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return value.GetString()!;
    }
    internal static string RequiredString(JsonElement value, string field, bool nonempty = false)
    {
        var result = StringField(value, field);
        if (!result.IsPresent || nonempty && result.Value.Length == 0)
            throw new ManagementContractException(SecretErrorCode.Unknown);
        return result.Value;
    }
    internal static IdentityField<IReadOnlyList<T>> Collection<T>(JsonElement value, string field,
        Func<JsonElement, T> parse) where T : notnull =>
        Field<IReadOnlyList<T>>(value, field,
            child => System.Array.AsReadOnly(ManagementJson.Array(child).Select(parse).ToArray()));
}
