namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Redis definition fields with explicitly optional password, renewal and CA.</summary>
public sealed class NativeRedisDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies Redis connection and statement inputs without inventing absent credentials.</summary>
    public NativeRedisDefinitionProfile(string host, int port, string username, string creation,
        string revocation, string? password = null, string? renewal = null, string? ca = null)
        : base(InfisicalDynamicProvider.Redis, host, port, username, password, null, creation, revocation, renewal, ca) { }
}
