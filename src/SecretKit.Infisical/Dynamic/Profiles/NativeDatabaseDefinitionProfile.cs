namespace SecretKit.Infisical.Dynamic;

/// <summary>Shared protected database-definition inputs with provider-specific typed construction and no local driver.</summary>
public abstract class NativeDatabaseDefinitionProfile : InfisicalDynamicProfile
{
    private protected NativeDatabaseDefinitionProfile(InfisicalDynamicProvider provider, string host, int port,
        string username, string? password, string? database, string creation, string revocation,
        string? renewal, string? ca) : base(provider)
    {
        Text(field: "host", value: host); Number("port", value: port, minimum: 1, maximum: 65535); Text(field: "username", value: username);
        Optional(field: "password", value: password); Optional(field: "database", value: database);
        Text(field: "creationStatement", value: creation, allowEmpty: true); Text(field: "revocationStatement", value: revocation, allowEmpty: true);
        Optional(field: "renewStatement", value: renewal); Optional(field: "ca", value: ca);
    }
}
