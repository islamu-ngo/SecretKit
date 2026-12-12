using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Internal.Identities;

internal enum AuthenticationStrategy
{
    Aws = 1,
    Azure,
    Gcp,
    AliCloud,
    Ldap,
    Oci,
    Spiffe,
    TlsCert,
    Jwt,
    Oidc,
    Kubernetes
}

internal static class AuthenticationStrategyExtensions
{
    internal static string ActionName(this AuthenticationStrategy strategy, bool update) =>
        (update ? "patch-" : "attach-") + strategy.NativeName();

    internal static string IdentityPath(this AuthenticationStrategy strategy, string identityId) =>
        $"/api/v1/auth/{strategy.NativeName()}-auth/identities/" + ManagementJson.Escape(identityId);

    private static string NativeName(this AuthenticationStrategy strategy) => strategy switch
    {
        AuthenticationStrategy.Aws => "aws",
        AuthenticationStrategy.Azure => "azure",
        AuthenticationStrategy.Gcp => "gcp",
        AuthenticationStrategy.AliCloud => "alicloud",
        AuthenticationStrategy.Ldap => "ldap",
        AuthenticationStrategy.Oci => "oci",
        AuthenticationStrategy.Spiffe => "spiffe",
        AuthenticationStrategy.TlsCert => "tls-cert",
        _ => WorkloadName(strategy)
    };

    private static string WorkloadName(AuthenticationStrategy strategy) => strategy switch
    {
        AuthenticationStrategy.Jwt => "jwt",
        AuthenticationStrategy.Oidc => "oidc",
        AuthenticationStrategy.Kubernetes => "kubernetes",
        _ => throw new ArgumentOutOfRangeException(nameof(strategy))
    };
}
