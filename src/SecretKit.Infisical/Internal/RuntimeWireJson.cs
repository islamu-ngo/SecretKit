using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Wire;

[JsonSerializable(typeof(GetSecretByNameV4Result))]
[JsonSerializable(typeof(LoginWithUniversalAuthResult))]
[JsonSerializable(typeof(RenewIdentityAccessTokenResult))]
[JsonSerializable(typeof(RevokeIdentityAccessTokenResult))]
[JsonSerializable(typeof(UpdateSecretV4Input))]
[JsonSerializable(typeof(UpdateManySecretsV4Input))]
[JsonSerializable(typeof(LoginWithUniversalAuthInput))]
[JsonSerializable(typeof(RenewIdentityAccessTokenInput))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal partial class RuntimeWireContext : JsonSerializerContext;

internal sealed partial class WireMaterialScope
{
    internal RuntimeWireContext Context => field ??= new(Options);
}
