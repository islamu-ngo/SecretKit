using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Secrets;

internal abstract class BulkAcknowledgement
{
    [JsonIgnore] internal bool HasSecrets { get; private set; }
    public BulkRowEvidence?[]? Secrets { get; set { field = value; HasSecrets = true; } }
    [JsonIgnore] internal bool HasApproval { get; private set; }
    public BulkApprovalEvidence? Approval { get; set { field = value; HasApproval = true; } }
}

[JsonConverter(typeof(BulkRowEvidenceConverter))]
internal sealed class BulkRowEvidence(StaticAppliedEvidence? value)
{
    internal StaticAppliedEvidence? Value { get; } = value;
}

internal sealed class BulkRowEvidenceConverter : JsonConverter<BulkRowEvidence>
{
    public override BulkRowEvidence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return new(null);
        }

        var copy = reader;
        try
        {
            var metadata = (JsonTypeInfo<StaticAppliedEvidence>)options.GetTypeInfo(typeof(StaticAppliedEvidence));
            var value = JsonSerializer.Deserialize(ref copy, metadata);
            reader = copy;
            return new(value);
        }
        catch (JsonException)
        {
            // A syntactically valid row may fail its evidence contract. Keep its
            // position so the owner can retain earlier evidence after EOF.
            reader.Skip();
            return new(null);
        }
    }

    public override void Write(Utf8JsonWriter writer, BulkRowEvidence value, JsonSerializerOptions options) =>
        throw new NotSupportedException();
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class BulkApprovalEvidence
{
    public string? Id { get; init; }
    public string? PolicyId { get; init; }
    public string? FolderId { get; init; }
    [JsonIgnore] internal bool HasMergedField { get; private set; }
    public bool? HasMerged { get; set { field = value; HasMergedField = true; } }
}

[JsonSerializable(typeof(CreateManySecretsV4Result))]
[JsonSerializable(typeof(UpdateManySecretsV4Result))]
[JsonSerializable(typeof(DeleteManySecretsV4Result))]
[JsonSerializable(typeof(StaticAppliedEvidence))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 32,
    AllowDuplicateProperties = true, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
internal sealed partial class BulkWireContext : JsonSerializerContext;
