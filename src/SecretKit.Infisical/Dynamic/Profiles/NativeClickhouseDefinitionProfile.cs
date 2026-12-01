namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned ClickHouse native definition fields, including optional gateway and password policy.</summary>
public sealed class NativeClickhouseDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies connection coordinates, credentials, lifecycle statements and selected nested options.</summary>
    public NativeClickhouseDefinitionProfile(string host, int port, string username, string password,
        string database, string creation, string revocation, string? renewal = null, string? ca = null,
        NativeGatewayOptions? gateway = null, NativePasswordRequirements? passwordRequirements = null)
        : base(InfisicalDynamicProvider.Clickhouse, host, port, username, password, database, creation, revocation, renewal, ca)
    {
        Options(gateway); PasswordRequirements(passwordRequirements);
    }
}
