namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Snowflake native account and lifecycle statement inputs.</summary>
public sealed class NativeSnowflakeDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies explicit account/organization, credentials and statements without executing them locally.</summary>
    public NativeSnowflakeDefinitionProfile(string accountId, string organizationId, string username, string password,
        string creation, string revocation, string? renewal = null) : base(InfisicalDynamicProvider.Snowflake)
    {
        Text(field: "accountId", value: accountId); Text(field: "orgId", value: organizationId); Text(field: "username", value: username);
        Text(field: "password", value: password); Text(field: "creationStatement", value: creation); Text(field: "revocationStatement", value: revocation);
        Optional(field: "renewStatement", value: renewal);
    }
}
