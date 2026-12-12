namespace SecretKit.Infisical.Internal.Authentication;

internal enum ProofLoginStrategy
{
    AliCloud = 1,
    Aws,
    Azure,
    Gcp,
    Jwt,
    Kubernetes,
    Ldap,
    Oci,
    Oidc,
    Spiffe,
    TlsCertificate
}
