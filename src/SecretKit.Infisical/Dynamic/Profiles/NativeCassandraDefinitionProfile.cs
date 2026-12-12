namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Cassandra definition fields with explicit local data center and optional keyspace.</summary>
public sealed class NativeCassandraDefinitionProfile : NativeDatabaseDefinitionProfile
{
    /// <summary>Copies credentials, statements and data-center/keyspace/TLS inputs without contacting Cassandra.</summary>
    public NativeCassandraDefinitionProfile(string host, int port, string username, string password,
        string localDataCenter, string creation, string revocation, string? keyspace = null,
        string? renewal = null, string? ca = null)
        : base(InfisicalDynamicProvider.Cassandra, host, port, username, password, null, creation, revocation, renewal, ca)
    {
        Text(field: "localDataCenter", value: localDataCenter); Optional(field: "keyspace", value: keyspace);
    }
}
