namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Milvus connection inputs with copied native privilege and gateway options.</summary>
public sealed class NativeMilvusDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies credentials and selected database/CA/gateway/privileges; selection does not grant permissions locally.</summary>
    public NativeMilvusDefinitionProfile(string host, int port, string username, string password,
        string? database = null, string? ca = null, NativeGatewayOptions? gateway = null,
        IReadOnlyList<NativeMilvusPrivilege>? privileges = null) : base(InfisicalDynamicProvider.Milvus)
    {
        Text(field: "host", value: host); Number("port", value: port, minimum: 1, maximum: 65535); Text(field: "username", value: username); Text(field: "password", value: password);
        Optional(field: "database", value: database); Optional(field: "ca", value: ca);
        Options(gateway); ObjectOptions("privileges", privileges);
    }
}

/// <summary>Copied native Milvus privilege selection, not a local permission grant.</summary>
public sealed class NativeMilvusPrivilege : NativeProfileOptions
{
    /// <summary>Copies object type, privilege and optional object/database names.</summary>
    public NativeMilvusPrivilege(string objectType, string privilege, string? objectName = null, string? dbName = null)
    {
        Text(field: "objectType", value: objectType, required: true); Text(field: "privilege", value: privilege, required: true);
        if (objectName is not null) Text(field: "objectName", value: objectName, required: true);
        if (dbName is not null) Text(field: "dbName", value: dbName, required: true);
    }
}
