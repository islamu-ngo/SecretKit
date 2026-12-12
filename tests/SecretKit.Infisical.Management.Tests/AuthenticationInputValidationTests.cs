using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class AuthenticationInputValidationTests
{
    private const int TextLimit = 16_384;

    [Test]
    [Arguments(null, "identity")]
    [Arguments("", "identity")]
    [Arguments("org", null)]
    [Arguments("org", "")]
    public async Task AuthenticationActionsRequireCompleteScope(string? organizationId, string? identityId)
    {
        Action refresh = () => ExternalIdentityAuthenticationOperations.RefreshSpiffeBundle(
            organizationId: organizationId!, identityId: identityId!).Dispose();
        Action ldap = () => ExternalIdentityAuthenticationOperations.ClearLdapAuthLockouts(
            organizationId: organizationId!, identityId: identityId!).Dispose();
        Action list = () => IdentityAuthenticationOperations.ListUniversalClientSecrets(
            organizationId: organizationId!, identityId: identityId!).Dispose();
        Action universal = () => IdentityAuthenticationOperations.ClearUniversalAuthLockouts(
            organizationId: organizationId!, identityId: identityId!).Dispose();

        await Assert.That(refresh).Throws<ArgumentException>();
        await Assert.That(ldap).Throws<ArgumentException>();
        await Assert.That(list).Throws<ArgumentException>();
        await Assert.That(universal).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("azure-principals")]
    [Arguments("gcp-accounts")]
    [Arguments("gcp-projects")]
    [Arguments("gcp-zones")]
    [Arguments("ldap-key")]
    [Arguments("ldap-filter")]
    public async Task AuthenticationSelectorsEnforceTextBudget(string field)
    {
        string? Read(string text) => field switch
        {
            "azure-principals" => new AzureAuthConfigurationInput(allowedServicePrincipalIds: text).AllowedServicePrincipalIds,
            "gcp-accounts" => new GcpAuthConfigurationInput(allowedServiceAccounts: text).AllowedServiceAccounts,
            "gcp-projects" => new GcpAuthConfigurationInput(allowedProjects: text).AllowedProjects,
            "gcp-zones" => new GcpAuthConfigurationInput(allowedZones: text).AllowedZones,
            "ldap-key" => new LdapAuthAllowedField(key: text, value: "value").Key,
            "ldap-filter" => new LdapAuthSettings(searchFilter: text).SearchFilter,
            _ => throw new InvalidOperationException()
        };

        string limit = new('x', TextLimit);
        await Assert.That(Read(limit)).IsEqualTo(limit);
        await Assert.That(() => Read(limit + "x")).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("issuer")]
    [Arguments("audiences")]
    [Arguments("subject")]
    public async Task WorkloadClaimSelectorsRejectOversizedText(string field)
    {
        string oversized = new('x', TextLimit + 1);
        string? issuer = field == "issuer" ? oversized : null;
        string? audiences = field == "audiences" ? oversized : null;
        string? subject = field == "subject" ? oversized : null;
        await Assert.That(() => new JwtAuthConfigurationInput(JwtAuthConfigurationType.Jwks,
            jwksUrl: "https://issuer.test/keys", boundIssuer: issuer, boundAudiences: audiences,
            boundSubject: subject)).Throws<ArgumentException>();
        await Assert.That(() => new OidcAuthConfigurationInput(boundIssuer: issuer,
            boundAudiences: audiences, boundSubject: subject)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("url")]
    [Arguments("bindDN")]
    [Arguments("searchBase")]
    public async Task LdapConnectionRejectsOversizedCoordinates(string field)
    {
        using var material = SecretMaterial.FromText("bind-canary");
        string oversized = new('x', TextLimit + 1);
        string url = field == "url" ? oversized : "ldaps://directory.test";
        string bindDN = field == "bindDN" ? oversized : "cn=reader";
        string searchBase = field == "searchBase" ? oversized : "dc=test";
        await Assert.That(() => LdapAuthConfigurationInput.FromConnection(
            url, bindDN, material, searchBase).Dispose()).Throws<ArgumentException>();
        await Assert.That(() => LdapAuthConfigurationInput.Patch(
            url: url, bindDN: bindDN, searchBase: searchBase).Dispose()).Throws<ArgumentException>();
    }

    [Test]
    public async Task LdapTemplateSelectionEnforcesTextBudget()
    {
        string limit = new('x', TextLimit);
        using var attach = LdapAuthConfigurationInput.FromTemplate(limit);
        using var patch = LdapAuthConfigurationInput.Patch(templateId: limit);
        await Assert.That(attach.TemplateId).IsEqualTo(limit);
        await Assert.That(patch.TemplateId).IsEqualTo(limit);
        await Assert.That(() => LdapAuthConfigurationInput.FromTemplate(limit + "x").Dispose()).Throws<ArgumentException>();
        await Assert.That(() => LdapAuthConfigurationInput.Patch(templateId: limit + "x").Dispose()).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("0.0.0.0/0")]
    [Arguments("192.0.2.255/32")]
    [Arguments("2001:0DB8:0:0:0:0:0:1/64")]
    [Arguments("::/0")]
    [Arguments("::1/128")]
    [Arguments("::ffff:192.0.2.1/120")]
    [Arguments("2001:db8::192.0.2.1")]
    public async Task TrustedIpRetainsLiteralAndPrefix(string selector)
    {
        var input = new IdentityTrustedIp(selector);
        await Assert.That(input.IpAddress).IsEqualTo(selector);
        await Assert.That(input.ToString()).IsEqualTo("[IdentityTrustedIp]");
    }

    [Test]
    [Arguments("127.1")]
    [Arguments("2130706433")]
    [Arguments("0x7f.0.0.1")]
    [Arguments("0177.0.0.1")]
    [Arguments("192.0.2.001")]
    [Arguments("::ffff:192.0.2.001")]
    [Arguments("[::1]")]
    [Arguments("fe80::1%3")]
    [Arguments("fe80::1%eth0/64")]
    [Arguments("192.0.2.1/+8")]
    [Arguments("192.0.2.1/-0")]
    [Arguments("192.0.2.1/ 8")]
    [Arguments("192.0.2.1/8 ")]
    [Arguments("192.0.2.1/33")]
    [Arguments("192.0.2.1/")]
    [Arguments("::1/129")]
    [Arguments("::1/64/64")]
    public async Task TrustedIpRejectsAmbiguousSelectors(string selector)
    {
        await Assert.That(() => new IdentityTrustedIp(selector)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("https://bundle.test")]
    [Arguments("HTTPS://bundle.test:8443/path%20name?key=value")]
    [Arguments("https://[2001:db8::1]/bundle")]
    public async Task HttpsBundleRetainsOriginalEndpoint(string endpoint)
    {
        using var bundle = SpiffeTrustBundleInput.HttpsWebBundle(endpoint);
        await Assert.That(bundle.EndpointUrl).IsEqualTo(endpoint);
        await Assert.That(bundle.RefreshHintSeconds).IsNull();
    }

    [Test]
    [Arguments("http://bundle.test")]
    [Arguments("ftp://bundle.test")]
    [Arguments("file:///bundle")]
    [Arguments("https:///path")]
    [Arguments("https://user@bundle.test/")]
    [Arguments("https://@bundle.test/")]
    [Arguments("https://bundle.test/#fragment")]
    [Arguments("https://bundle.test/#")]
    [Arguments(" https://bundle.test/")]
    [Arguments("https://bundle.test/a b")]
    [Arguments("https://bundle.test/\\path")]
    public async Task HttpsBundleRejectsUnsafeEndpoints(string endpoint)
    {
        await Assert.That(() => SpiffeTrustBundleInput.HttpsWebBundle(endpoint)).Throws<ArgumentException>();
    }
}
