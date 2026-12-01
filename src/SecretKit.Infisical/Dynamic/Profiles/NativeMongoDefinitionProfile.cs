namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned MongoDB definition fields with explicit omitted-versus-cleared port/CA semantics.</summary>
public sealed class NativeMongoDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies credentials, database and roles; rejects a value combined with a clear flag for the same field.</summary>
    public NativeMongoDefinitionProfile(string host, string username, string password, string database,
        IReadOnlyList<string> roles, int? port = null, string? ca = null,
        bool clearPort = false, bool clearCa = false) : base(InfisicalDynamicProvider.MongoDb)
    {
        if (clearPort && port is not null || clearCa && ca is not null)
            throw new ArgumentException("Contradictory native Mongo clearing.");
        Text("host", host); Text("username", username); Text("password", password); Text("database", database);
        Strings("roles", roles); Optional("ca", ca);
        if (port is { } value) { Number("port", value, 1, 65535); }
        if (clearPort) Null("port");
        if (clearCa) Null("ca");
    }
}
