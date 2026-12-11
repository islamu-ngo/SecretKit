using System.Text.Json.Serialization;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Imports;

[JsonSerializable(typeof(GetSecretImportResult))]
[JsonSerializable(typeof(CreateSecretImportResult))]
[JsonSerializable(typeof(UpdateSecretImportResult))]
[JsonSerializable(typeof(DeleteSecretImportResult))]
[JsonSerializable(typeof(ListSecretImportsResult))]
[JsonSerializable(typeof(GetRawSecretsFromImportsResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    Converters = [typeof(WireDateTimeOffsetConverter)])]
internal sealed partial class ImportWireContext : JsonSerializerContext;
