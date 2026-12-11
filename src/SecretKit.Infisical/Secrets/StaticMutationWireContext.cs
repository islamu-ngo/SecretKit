using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Secrets;

internal abstract class StaticMutationAcknowledgement
{
    [JsonIgnore] internal bool HasSecret { get; private set; }
    public StaticAppliedEvidence? Secret { get; set { field = value; HasSecret = true; } }
    public StaticApprovalEvidence? Approval { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class StaticAppliedEvidence
{
    public required string SecretKey { get; init; }
    public required string Workspace { get; init; }
    public required string Environment { get; init; }
    public required WireVersion Version { get; init; }
    [JsonIgnore] internal bool HasSecretPath { get; private set; }
    public string? SecretPath { get; set { field = value; HasSecretPath = true; } }
    [JsonIgnore] internal bool HasType { get; private set; }
    public string? Type { get; set { field = value; HasType = true; } }
}

[JsonConverter(typeof(StaticApprovalEvidenceConverter))]
internal sealed record StaticApprovalEvidence(string? Id, bool IsUnmerged);

internal sealed class StaticApprovalEvidenceConverter : JsonConverter<StaticApprovalEvidence>
{
    public override StaticApprovalEvidence? Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        // A non-object approval was not evidence and did not preclude an
        // otherwise valid applied response. Structural checks still cover it.
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            reader.Skip();
            return null;
        }

        var metadata = (JsonTypeInfo<StaticApprovalFields>)options.GetTypeInfo(typeof(StaticApprovalFields));
        StaticApprovalFields fields = JsonSerializer.Deserialize(ref reader, metadata)!;
        return new(fields.Id, !fields.HasMergedField || fields.HasMerged is false);
    }

    public override void Write(Utf8JsonWriter writer, StaticApprovalEvidence value, JsonSerializerOptions options) =>
        throw new NotSupportedException();
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class StaticApprovalFields
{
    public string? Id { get; init; }
    [JsonIgnore] internal bool HasMergedField { get; private set; }
    public bool? HasMerged { get; set { field = value; HasMergedField = true; } }
}

[JsonSerializable(typeof(CreateSecretV4Result))]
[JsonSerializable(typeof(UpdateSecretV4Result))]
[JsonSerializable(typeof(StaticApprovalFields))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
internal sealed partial class StaticMutationWireContext : JsonSerializerContext;
