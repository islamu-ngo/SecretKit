namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Vertica definition fields and optional copied gateway/password requirements.</summary>
public sealed class NativeVerticaDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies Vertica credentials, database and lifecycle statements; callers retain original options.</summary>
    public NativeVerticaDefinitionProfile(string host, int port, string username, string password,
        string database, string creation, string revocation, NativeGatewayOptions? gateway = null,
        NativePasswordRequirements? passwordRequirements = null)
        : base(InfisicalDynamicProvider.Vertica, host, port, username, password, database, creation, revocation, null, null)
    {
        Options(gateway); PasswordRequirements(passwordRequirements);
    }
}
