namespace SecretKit.Infisical.Dynamic;

/// <summary>Shared protected database-definition inputs with provider-specific typed construction and no local driver.</summary>
public abstract class NativeDatabaseDefinitionProfile : InfisicalDynamicProfile
{
    private protected NativeDatabaseDefinitionProfile(InfisicalDynamicProvider provider, string host, int port,
        string username, string? password, string? database, string creation, string revocation,
        string? renewal, string? ca) : base(provider)
    {
        Text("host", host); Number("port", port, 1, 65535); Text("username", username);
        Optional("password", password); Optional("database", database);
        Text("creationStatement", creation, allowEmpty: true); Text("revocationStatement", revocation, allowEmpty: true);
        Optional("renewStatement", renewal); Optional("ca", ca);
    }
}
