using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class LdapDeclarationTests
{
    private const string Deployment = "ldap-declaration-fixture";
    private const string RootNonce = "fixture-root";
    private static readonly InfisicalLifecycleObservers.Settings Channel =
        new(new("https://directory-observer.invalid/"), Token: "fixture-channel", Identity: "fixture-ldap-source", 15);
    private static readonly JsonSerializerOptions Json = new(InfisicalLifecycleFamilies.Options)
    { IgnoreReadOnlyProperties = false };

    public static IEnumerable<(string Operation, string Variant, string Declaration)> Cases() =>
        from entry in new[]
        {
            ("IdentitySearchOperations.SearchIdentities", "order.LastLogin"),
            ("IdentityTemplateOperations.CreateLdapIdentityTemplate", "IdentityTemplateLdapFields.bindPassword.value"),
            ("IdentityTemplateOperations.UpdateIdentityTemplateConfiguration", "IdentityTemplateLdapFields.bindPassword.value")
        }
        from declaration in new[] { "matching", "missing", "stale", "other-scope", "other-deployment" }
        select (entry.Item1, entry.Item2, declaration);

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task NativeLdapRequiresDeclaredManagementScopeBeforeOpen(string operation, string variant, string declaration)
    {
        string release = await ManagementRelease();
        string operationId = "i.management." + operation;
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operationId,
            Variant = variant,
            Scope = "local",
            Case = "independent-effect"
        },
            InfisicalIdentityFamilies.Bindings[operationId].Member);
        var scope = new NativeProviderScope
        {
            Label = declaration == "other-scope" ? "other" : row.Key.Scope,
            Provider = "Infisical",
            Deployment = declaration == "other-deployment" ? "other" : Deployment,
            ApiVersion = declaration == "stale" ? "v0.166.3" : release,
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        using var provider = new ProviderTripwire();
        using var observer = new LostOpen();
        using var environment = NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://ldap-provider.invalid/",
            setup = "fixture-setup",
            administrative = "fixture-admin",
            observer = "fixture-observer",
            runtime = "fixture-runtime",
            denied = "fixture-denied",
            families = new Dictionary<string, object>
            {
                ["C08-IM-" + InfisicalIdentityFamilies.Family(row)] = new
                {
                    observer = Channel,
                    scopes = new Dictionary<string, object> { [row.Key.Scope] = Input() }
                }
            }
        }, Json), declaredScopes: declaration == "missing" ? [] : [scope], managementHandler: provider);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityFamilies.Register(registry, environment, [row], ldapObserverTransport: observer);

        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        bool matching = declaration == "matching";
        await Assert.That(provider.Requests).IsEqualTo(0);
        await Assert.That(observer.Routes.SequenceEqual(matching
            ? ["/ldap-login/open", "/ldap-login/close"] : Array.Empty<string>())).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(matching ? "observer-unavailable" : "missing-input");
        await Assert.That(result.Passed || result.EffectObserved || result.CleanupIncomplete).IsFalse();
        if (matching)
        {
            await Assert.That(observer.Opened?.ProviderVersion).IsEqualTo(release);
            await Assert.That(observer.Opened is not null && observer.Opened == observer.Closed).IsTrue();
            await Assert.That(observer.CredentialsSentOnlyOnOpen).IsTrue();
        }
    }

    private static object Input() => new
    {
        organizationId = LdapIdentityFixture.Org,
        ldapWitness = new { deploymentId = Deployment, sourceProfile = "native-provider", caseTimeoutSeconds = 15 },
        ldapRootNonce = RootNonce,
        ldapUrl = $"ldaps://{RootNonce}.ldap.invalid",
        bindDn = $"cn=service,ou={RootNonce}",
        searchBase = $"ou={RootNonce}",
        originalBindPassword = LdapIdentityFixture.Original,
        bindPassword = LdapIdentityFixture.Rotated,
        wrongBindPassword = LdapIdentityFixture.WrongService,
        ldapUsername = "fixture-user",
        ldapUserPassword = LdapIdentityFixture.User,
        ldapWrongUserPassword = LdapIdentityFixture.WrongUser,
        ldapSearchFilter = "(uid={{username}})",
        ldapCanaryValue = "fixture-canary",
        ldapCanaries = new
        {
            allowed = new { projectId = "00000000-0000-0000-0000-000000000010", environment = "witness", path = "/", key = "canary" },
            denied = new { projectId = "00000000-0000-0000-0000-000000000020", environment = "witness", path = "/", key = "canary" }
        }
    };

    private static async Task<string> ManagementRelease()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "SecretKit.slnx"))) root = root.Parent;
        using var spec = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(root!.FullName,
            "eng", "openapi", "infisical-wire-management.openapi.json")));
        return spec.RootElement.GetProperty("x-secretkit-source").GetProperty("release").GetString()!;
    }

    private sealed class ProviderTripwire : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        }
    }

    private sealed class LostOpen : HttpMessageHandler
    {
        internal List<string> Routes { get; } = [];
        internal LdapDirectoryAttempt? Opened { get; private set; }
        internal LdapDirectoryAttempt? Closed { get; private set; }
        internal bool CredentialsSentOnlyOnOpen { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string route = request.RequestUri!.AbsolutePath;
            Routes.Add(route);
            using var body = await JsonDocument.ParseAsync(await request.Content!.ReadAsStreamAsync(token), cancellationToken: token);
            var attempt = body.RootElement.GetProperty("attempt").Deserialize<LdapDirectoryAttempt>(Json);
            bool carriesCredentials = body.RootElement.TryGetProperty("credentials", out _);
            if (route == "/ldap-login/open")
            {
                Opened = attempt;
                CredentialsSentOnlyOnOpen = carriesCredentials;
                throw new HttpRequestException("fixture-lost-open-reply");
            }
            if (route != "/ldap-login/close" || Opened is not { } original || attempt != original)
                return new(HttpStatusCode.BadRequest);

            Closed = attempt;
            CredentialsSentOnlyOnOpen &= !carriesCredentials;
            return new(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new
                {
                    schemaVersion = 1,
                    nonce = body.RootElement.GetProperty("nonce").GetString(),
                    observerIdentity = Channel.Identity,
                    observedAt = DateTimeOffset.UtcNow,
                    facts = new LdapDirectoryCleanup(original, Closed: true, OwnedRootRemoved: true, UnrelatedRootsPreserved: true, CredentialsDestroyed: true, MutationSettled: true, LateCreationFenced: true, RemainingRegistrations: 0, PendingDeliveries: 0)
                }, options: Json)
            };
        }
    }
}
