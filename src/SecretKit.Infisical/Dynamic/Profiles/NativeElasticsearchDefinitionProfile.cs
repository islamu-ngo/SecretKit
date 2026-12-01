namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Elasticsearch definition inputs with distinct API-key and user authentication branches.</summary>
public sealed class NativeElasticsearchDefinitionProfile : InfisicalDynamicProfile
{
    private NativeElasticsearchDefinitionProfile(string host, int port, IReadOnlyList<string> roles,
        string apiKeyId, string apiKey, string? ca) : base(InfisicalDynamicProvider.ElasticSearch)
    {
        Text("host", host); Number("port", port, 1, 65535); Text("auth.type", "api-key");
        Text("auth.apiKeyId", apiKeyId, allowEmpty: true); Text("auth.apiKey", apiKey, allowEmpty: true);
        Strings("roles", roles); Optional("ca", ca);
    }
    /// <summary>Copies API-key authority, roles and optional CA without sending an Elasticsearch request.</summary>
    public static NativeElasticsearchDefinitionProfile ForApiKey(string host, int port, string apiKeyId,
        string apiKey, IReadOnlyList<string> roles, string? ca = null) => new(host, port, roles, apiKeyId, apiKey, ca);
    /// <summary>Copies explicit user credentials, roles and optional CA for the native user branch.</summary>
    public NativeElasticsearchDefinitionProfile(string host, int port, string username, string password,
        IReadOnlyList<string> roles, string? ca = null) : base(InfisicalDynamicProvider.ElasticSearch)
    {
        Text("host", host); Number("port", port, 1, 65535); Text("auth.type", "user");
        Text("auth.username", username, allowEmpty: true); Text("auth.password", password, allowEmpty: true);
        Strings("roles", roles); Optional("ca", ca);
    }
}
