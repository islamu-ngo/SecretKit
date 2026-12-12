namespace SecretKit.Infisical.Dynamic;

/// <summary>Optional MongoDB fields to explicitly clear on the provider.</summary>
public readonly record struct NativeMongoClear
{
    /// <summary>Send a null port.</summary>
    public bool Port { get; init; }
    /// <summary>Send a null certificate authority.</summary>
    public bool Ca { get; init; }
}

/// <summary>Owned MongoDB definition fields with explicit omitted-versus-cleared port/CA semantics.</summary>
public sealed class NativeMongoDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies credentials, database and roles; rejects a value combined with a clear flag for the same field.</summary>
    public NativeMongoDefinitionProfile(string host, string username, string password, string database,
        IReadOnlyList<string> roles, int? port = null, string? ca = null,
        NativeMongoClear clear = default) : base(InfisicalDynamicProvider.MongoDb)
    {
        if (clear.Port && port is not null || clear.Ca && ca is not null)
            throw new ArgumentException("Contradictory native Mongo clearing.");
        Text(field: "host", value: host); Text(field: "username", value: username); Text(field: "password", value: password); Text(field: "database", value: database);
        Strings("roles", roles); Optional(field: "ca", value: ca);
        if (port is { } value) { Number("port", value, minimum: 1, maximum: 65535); }
        if (clear.Port) Null("port");
        if (clear.Ca) Null("ca");
    }
}
