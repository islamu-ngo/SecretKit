using System.Text.Json.Serialization;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Organization;

[JsonSerializable(typeof(ListSecretValidationRulesResult))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant1))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant2))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant3))]
[JsonSerializable(typeof(ListStaticSecretsValidationRulesResult))]
[JsonSerializable(typeof(CreateStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(GetStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(UpdateStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(DeleteStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(ListDynamicSecretsValidationRulesResult))]
[JsonSerializable(typeof(CreateDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(GetDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(UpdateDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(DeleteDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(ListSecretRotationsValidationRulesResult))]
[JsonSerializable(typeof(CreateSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(GetSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(UpdateSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(DeleteSecretRotationsValidationRuleResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    Converters = [typeof(WireDateTimeOffsetConverter)])]
internal sealed partial class ValidationWireContext : JsonSerializerContext;
