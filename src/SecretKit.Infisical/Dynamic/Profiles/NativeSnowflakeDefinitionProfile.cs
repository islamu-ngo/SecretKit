namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Snowflake native account and lifecycle statement inputs.</summary>
public sealed class NativeSnowflakeDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies explicit account/organization, credentials and statements without executing them locally.</summary>
    public NativeSnowflakeDefinitionProfile(string accountId, string organizationId, string username, string password,
        string creation, string revocation, string? renewal = null) : base(InfisicalDynamicProvider.Snowflake)
    {
        Text("accountId", accountId); Text("orgId", organizationId); Text("username", username);
        Text("password", password); Text("creationStatement", creation); Text("revocationStatement", revocation);
        Optional("renewStatement", renewal);
    }
}
