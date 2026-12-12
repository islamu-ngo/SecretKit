namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Elasticsearch definition inputs with distinct API-key and user authentication branches.</summary>
public sealed class NativeElasticsearchDefinitionProfile : InfisicalDynamicProfile
{
    private NativeElasticsearchDefinitionProfile(string host, int port, IReadOnlyList<string> roles,
        string apiKeyId, string apiKey, string? ca) : base(InfisicalDynamicProvider.ElasticSearch)
    {
        Text(field: "host", value: host); Number("port", value: port, minimum: 1, maximum: 65535); Text(field: "auth.type", value: "api-key");
        Text(field: "auth.apiKeyId", value: apiKeyId, allowEmpty: true); Text(field: "auth.apiKey", value: apiKey, allowEmpty: true);
        Strings("roles", roles); Optional(field: "ca", value: ca);
    }
    /// <summary>Copies API-key authority, roles and optional CA without sending an Elasticsearch request.</summary>
    public static NativeElasticsearchDefinitionProfile ForApiKey(string host, int port, string apiKeyId,
        string apiKey, IReadOnlyList<string> roles, string? ca = null) => new(host, port, roles, apiKeyId, apiKey, ca);
    /// <summary>Copies explicit user credentials, roles and optional CA for the native user branch.</summary>
    public NativeElasticsearchDefinitionProfile(string host, int port, string username, string password,
        IReadOnlyList<string> roles, string? ca = null) : base(InfisicalDynamicProvider.ElasticSearch)
    {
        Text(field: "host", value: host); Number("port", value: port, minimum: 1, maximum: 65535); Text(field: "auth.type", value: "user");
        Text(field: "auth.username", value: username, allowEmpty: true); Text(field: "auth.password", value: password, allowEmpty: true);
        Strings("roles", roles); Optional(field: "ca", value: ca);
    }
}
