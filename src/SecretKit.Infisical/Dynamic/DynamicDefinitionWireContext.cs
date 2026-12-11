using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Dynamic;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class DynamicDefinitionWireRow
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required decimal Version { get; init; }
    public required string Type { get; init; }
    [JsonPropertyName("defaultTTL")]
    public required string DefaultTtl { get; init; }
    [JsonPropertyName("maxTTL")]
    public string? MaxTtl { get; init; }
    public required string FolderId { get; init; }
    public string? Status { get; init; }
    public required string CreatedAt { get; init; }
    public required string UpdatedAt { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal class DynamicLeaseWireRow
{
    public required string Id { get; init; }
    public required string DynamicSecretId { get; init; }
    public required string CreatedAt { get; init; }
    public required string ExpireAt { get; init; }
    public required string UpdatedAt { get; init; }
    public required decimal Version { get; init; }
    public string? Status { get; init; }
    public required WireText ExternalEntityId { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
internal sealed class DynamicLeaseDetailWireRow : DynamicLeaseWireRow
{
    public required DynamicDefinitionWireRow DynamicSecret { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed class DynamicSqlLeaseData
{
    [JsonPropertyName("DB_USERNAME")]
    public required SecretMaterial Username { get; init; }
    [JsonPropertyName("DB_PASSWORD")]
    public required SecretMaterial Password { get; init; }
}

[JsonSerializable(typeof(ListDynamicSecretsResult))]
[JsonSerializable(typeof(GetDynamicSecretResult))]
[JsonSerializable(typeof(CreateDynamicSecretResult))]
[JsonSerializable(typeof(UpdateDynamicSecretResult))]
[JsonSerializable(typeof(DeleteDynamicSecretResult))]
[JsonSerializable(typeof(ListDynamicSecretLeasesResult))]
[JsonSerializable(typeof(GetDynamicSecretLeaseResult))]
[JsonSerializable(typeof(CreateDynamicSecretLeaseResult))]
[JsonSerializable(typeof(RenewDynamicSecretLeaseResult))]
[JsonSerializable(typeof(RevokeDynamicSecretLeaseResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
internal sealed partial class DynamicDefinitionWireContext : JsonSerializerContext
{
    internal static DynamicDefinitionWireContext WithCustody(WireMaterialScope custody)
    {
        var options = new JsonSerializerOptions(Default.Options);
        options.Converters.Add(custody);
        return new(options);
    }
}
