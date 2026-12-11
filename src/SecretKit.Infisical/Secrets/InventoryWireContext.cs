using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Secrets;

internal enum InventoryFieldState { Missing, Null, Invalid, Value }

internal readonly record struct InventoryField<T>(InventoryFieldState State, T Value)
{
    internal static InventoryField<T> Null => new(InventoryFieldState.Null, default!);
    internal static InventoryField<T> Invalid => new(InventoryFieldState.Invalid, default!);
    internal static InventoryField<T> From(T value) => new(InventoryFieldState.Value, value);
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class InventoryWireRow
{
    public InventoryField<string> SecretKey { get; init; }
    public InventoryField<string> Id { get; init; }
    public InventoryField<string> Workspace { get; init; }
    public InventoryField<string> Environment { get; init; }
    public InventoryField<string> SecretPath { get; init; }
    public InventoryField<string> Type { get; init; }
    public InventoryField<int> Version { get; init; }
    public InventoryField<bool> IsRotatedSecret { get; init; }
    public InventoryField<string> UpdatedAt { get; init; }
    public InventoryField<InventoryField<InventoryWireTag>[]> Tags { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class InventoryWireImport
{
    public InventoryField<string> Environment { get; init; }
    public InventoryField<string> SecretPath { get; init; }
    public InventoryField<InventoryField<InventoryWireRow>[]> Secrets { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class InventoryWireTag
{
    public InventoryField<string> Id { get; init; }
}

[JsonSerializable(typeof(ListSecretsV4Result))]
[JsonSerializable(typeof(InventoryWireRow))]
[JsonSerializable(typeof(InventoryWireImport))]
[JsonSerializable(typeof(InventoryWireTag))]
[JsonSerializable(typeof(InventoryField<InventoryWireRow>[]))]
[JsonSerializable(typeof(InventoryField<InventoryWireImport>[]))]
[JsonSerializable(typeof(InventoryField<InventoryWireTag>[]))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal sealed partial class InventoryWireContext : JsonSerializerContext
{
    internal static InventoryWireContext Metadata { get; } = Create();

    private static InventoryWireContext Create()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            MaxDepth = 32,
            AllowDuplicateProperties = false,
            RespectNullableAnnotations = true,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        };
        options.Converters.Add(new FieldConverter<string>(JsonTokenType.String,
            static (ref Utf8JsonReader reader, JsonSerializerOptions _) => InventoryField<string>.From(reader.GetString()!)));
        options.Converters.Add(new FieldConverter<int>(JsonTokenType.Number,
            static (ref Utf8JsonReader reader, JsonSerializerOptions _) => reader.TryGetInt32(out int value) && value > 0
                ? InventoryField<int>.From(value) : InventoryField<int>.Invalid));
        options.Converters.Add(new FieldConverter<bool>(JsonTokenType.True,
            static (ref Utf8JsonReader reader, JsonSerializerOptions _) => InventoryField<bool>.From(reader.GetBoolean())));
        AddShape<InventoryWireRow>(options, JsonTokenType.StartObject);
        AddShape<InventoryWireImport>(options, JsonTokenType.StartObject);
        AddShape<InventoryWireTag>(options, JsonTokenType.StartObject);
        AddShape<InventoryField<InventoryWireRow>[]>(options, JsonTokenType.StartArray);
        AddShape<InventoryField<InventoryWireImport>[]>(options, JsonTokenType.StartArray);
        AddShape<InventoryField<InventoryWireTag>[]>(options, JsonTokenType.StartArray);
        return new(options);
    }

    private static void AddShape<T>(JsonSerializerOptions options, JsonTokenType token) where T : class =>
        options.Converters.Add(new FieldConverter<T>(token,
            static (ref Utf8JsonReader reader, JsonSerializerOptions options) =>
                InventoryField<T>.From(JsonSerializer.Deserialize(
                    ref reader, (JsonTypeInfo<T>)options.GetTypeInfo(typeof(T)))!)));

    private delegate InventoryField<T> ReadField<T>(ref Utf8JsonReader reader, JsonSerializerOptions options);

    // Only closed converters are registered. STJ may read ahead through one
    // wrapped value (including an import group/array), not an enclosing envelope.
    private sealed class FieldConverter<T>(JsonTokenType token, ReadField<T> read) : JsonConverter<InventoryField<T>>
    {
        public override InventoryField<T> Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null) return InventoryField<T>.Null;
            if (reader.TokenType == token || token == JsonTokenType.True && reader.TokenType == JsonTokenType.False)
                return read(ref reader, options);
            reader.Skip();
            return InventoryField<T>.Invalid;
        }

        public override void Write(Utf8JsonWriter writer, InventoryField<T> value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}
