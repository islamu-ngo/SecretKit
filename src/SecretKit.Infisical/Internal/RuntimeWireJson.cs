using System.Text.Json.Serialization;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal;

[JsonSerializable(typeof(GetSecretByNameV4Result))]
[JsonSerializable(typeof(LoginWithUniversalAuthResult))]
[JsonSerializable(typeof(RenewIdentityAccessTokenResult))]
[JsonSerializable(typeof(RevokeIdentityAccessTokenResult))]
[JsonSerializable(typeof(UpdateSecretV4Input))]
[JsonSerializable(typeof(UpdateManySecretsV4Input))]
[JsonSerializable(typeof(LoginWithUniversalAuthInput))]
[JsonSerializable(typeof(RenewIdentityAccessTokenInput))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal sealed partial class RuntimeWireContext : JsonSerializerContext;

// Keep one shared converter and one typed context inside the runtime operation's lifetime.
internal sealed class RuntimeWireMaterialScope(int depth, bool credentialWrites = false) : IDisposable
{
    private readonly WireMaterialScope _custody = new(depth, credentialWrites);

    internal RuntimeWireContext Context => field ??= new(_custody.Options);

    internal void Transfer() => _custody.Transfer();
    public void Dispose() => _custody.Dispose();
}
