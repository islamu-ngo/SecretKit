using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Management.Tests;

public sealed class AuditFilterTests
{
    private static readonly DateTimeOffset From = new(year: 2026, month: 10, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Until = From.AddDays(1);

    [Test]
    [Arguments(-1, 1)]
    [Arguments(1000001, 1)]
    [Arguments(0, 0)]
    [Arguments(0, 101)]
    public async Task OutOfRangePagesCannotBeRequestedOrApproved(int offset, int limit)
    {
        await Assert.That(() => GovernanceOperations.ReadAudit("org", From, Until, offset: offset, limit: limit))
            .Throws<ArgumentException>();
        await Assert.That(() => GovernanceOperations.AuditReadTarget("org", From, Until, offset: offset, limit: limit))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task AuditPageCoordinatesRemainOrderedThroughApprovalAndDispatch()
    {
        using var request = GovernanceOperations.ReadAudit("org", From, Until, offset: 7, limit: 3);
        var swapped = GovernanceOperations.AuditReadTarget("org", From, Until, offset: 3, limit: 7);
        var denied = await Execute(request, swapped);
        await Assert.That(denied.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(denied.Acquired).IsFalse();

        var approved = GovernanceOperations.AuditReadTarget("org", From, Until, offset: 7, limit: 3);
        var result = await Execute(request, approved);
        await Assert.That(result.Category).IsNull();
        await Assert.That(result.Query!.StartsWith("?offset=7&limit=3&", StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    public async Task SuppliedProjectBindsAuditApprovalAndQuery()
    {
        using var request = GovernanceOperations.ReadAudit("org", From, Until, projectId: "project-a");
        var denied = await Execute(request, GovernanceOperations.AuditReadTarget("org", From, Until, projectId: "project-b"));
        await Assert.That(denied.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(denied.Acquired).IsFalse();
        var approved = await Execute(request, GovernanceOperations.AuditReadTarget("org", From, Until, projectId: "project-a"));
        await Assert.That(approved.Category).IsNull();
        await Assert.That(approved.Query!.Split('&')).Contains("projectId=project-a");
    }

    [Test]
    public async Task CoordinateOnlyGrantCannotAuthorizeAnAuditSelection()
    {
        using var request = GovernanceOperations.ReadAudit("org", From, Until);
        var tokens = new Tokens();
        var wire = new Wire();
        using var transport = new ManagementTransport(new Uri("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, tokens, "org");
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new("org")));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(tokens.Acquired).IsFalse();
        await Assert.That(wire.Sent).IsFalse();
    }

    [Test]
    [Arguments("platform", "web")]
    [Arguments("kmipClient", "cli")]
    [Arguments("user", "k8-operator")]
    [Arguments("service", "terraform")]
    [Arguments("identity", "other")]
    [Arguments("scimClient", "InfisicalPythonSDK")]
    [Arguments("acmeProfile", "InfisicalNodeSDK")]
    [Arguments("acmeAccount", "web")]
    [Arguments("estAccount", "web")]
    [Arguments("scepAccount", "cli")]
    [Arguments("unknownUser", "cli")]
    [Arguments("gateway", "web")]
    [Arguments("relay", "web")]
    [Arguments("kmipServer", "web")]
    [Arguments("agentVaultProxy", "web")]
    public async Task TypedAuditDiscriminatorsRoundTripOnlyExactCatalogTokens(string actor, string agent)
    {
        var selectors = new AuditSelectors(actorType: new AuditActorType(actor), userAgentType: new AuditUserAgentType(agent));
        using var request = GovernanceOperations.ReadAudit("org", From, Until, selectors: selectors);
        var approval = new AuditSelectors(actorType: new AuditActorType(actor), userAgentType: new AuditUserAgentType(agent));
        var (status, query, _) = await Execute(request, GovernanceOperations.AuditReadTarget("org", From, Until, selectors: approval));
        await Assert.That(status).IsNull();
        await Assert.That(query!.Split('&')).Contains("actorType=" + actor);
        await Assert.That(query.Split('&')).Contains("userAgentType=" + agent);
        await Assert.That(JsonSerializer.Serialize(selectors.ActorType)).IsEqualTo("{}");
        await Assert.That(JsonSerializer.Serialize(selectors.UserAgentType)).IsEqualTo("{}");
    }

    [Test]
    [Arguments("Identity", "CLI")]
    [Arguments("user ", "web ")]
    [Arguments("web", "user")]
    [Arguments("", "")]
    public async Task AuditDiscriminatorsRejectUnknownCaseAndCrossedTokens(string actor, string agent)
    {
        await Assert.That(() => new AuditActorType(actor)).Throws<ArgumentException>();
        await Assert.That(() => new AuditUserAgentType(agent)).Throws<ArgumentException>();
    }

    [Test]
    [Arguments("scalar")]
    [Arguments("array")]
    [Arguments("empty")]
    [Arguments("omitted")]
    public async Task EveryNativeSelectorPreservesItsWireShapeAndCopy(string shape)
    {
        AuditEventClass[] classes = [AuditEventClass.Management, AuditEventClass.Authentication];
        string[] types = ["get-secrets", "create-secret"];
        var selectors = new AuditSelectors(actor: "private+actor & name", actorType: new AuditActorType("identity"), environment: "",
            shape == "scalar" ? AuditEventFilter.Class("management") :
                shape == "array" ? AuditEventFilter.Classes(classes) :
                shape == "empty" ? AuditEventFilter.Classes([]) : null,
            "",
            shape == "scalar" ? AuditEventFilter.Type("get-secrets") :
                shape == "array" ? AuditEventFilter.Types(types) :
                shape == "empty" ? AuditEventFilter.Types([]) : null,
            secretKey: "private+key", secretPath: "/private & path", userAgentType: new AuditUserAgentType("InfisicalPythonSDK"));
        classes[0] = (AuditEventClass)99;
        types[0] = "invalid";
        using var request = GovernanceOperations.ReadAudit("org", From, Until, selectors: selectors);
        var target = GovernanceOperations.AuditReadTarget("org", From, Until, selectors: selectors);
        var (status, query, _) = await Execute(request, target);
        await Assert.That(status).IsNull();
        foreach ((string key, string value) in new[]
        {
            ("actor", "private+actor & name"), ("actorType", "identity"), ("environment", ""),
            ("eventMetadata", ""), ("secretKey", "private+key"), ("secretPath", "/private & path"),
            ("userAgentType", "InfisicalPythonSDK")
        })
            await Assert.That(query!.Contains("&" + key + "=" + Uri.EscapeDataString(value), StringComparison.Ordinal)).IsTrue();
        await Assert.That(query!.Contains("eventClass=", StringComparison.Ordinal)).IsEqualTo(shape is "scalar" or "array");
        await Assert.That(query.Contains("eventType=", StringComparison.Ordinal)).IsEqualTo(shape is "scalar" or "array");
        if (shape == "array")
        {
            string keys = string.Join(',', query.TrimStart('?').Split('&').Select(part => part.Split('=')[0]));
            await Assert.That(keys).IsEqualTo("offset,limit,startDate,endDate,actor,actorType,environment,eventClass,eventClass," +
                "eventMetadata,eventType,eventType,secretKey,secretPath,userAgentType");
            await Assert.That(query.Contains("&eventClass=management&eventClass=authentication", StringComparison.Ordinal)).IsTrue();
            await Assert.That(query.Contains("&eventType=get-secrets&eventType=create-secret", StringComparison.Ordinal)).IsTrue();
        }
        if (shape == "empty")
        {
            var omitted = new AuditSelectors(actor: "private+actor & name", actorType: new AuditActorType("identity"), environment: "", eventMetadata: "",
                secretKey: "private+key", secretPath: "/private & path", userAgentType: new AuditUserAgentType("InfisicalPythonSDK"));
            await Assert.That(target.SameTarget(GovernanceOperations.AuditReadTarget("org", From, Until, selectors: omitted))).IsFalse();
        }
        await Assert.That(JsonSerializer.Serialize(selectors)).IsEqualTo("{}");
        await Assert.That(selectors.ToString().Contains("private", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments("actor")]
    [Arguments("actorType")]
    [Arguments("environment")]
    [Arguments("metadata")]
    [Arguments("key")]
    [Arguments("path")]
    [Arguments("class")]
    [Arguments("type")]
    [Arguments("agent")]
    [Arguments("window")]
    public async Task AnotherAuditSelectionCannotBorrowTheApprovedGrant(string changed)
    {
        var approved = new AuditSelectors(actor: "actor", actorType: new AuditActorType("user"), environment: "dev", eventClass: AuditEventFilter.Class("management"),
            eventMetadata: "metadata", eventType: AuditEventFilter.Type("get-secrets"),
            secretKey: "key", secretPath: "/path", userAgentType: new AuditUserAgentType("web"));
        var incoming = new AuditSelectors(actor: changed == "actor" ? "other" : "actor",
            actorType: new AuditActorType(changed == "actorType" ? "identity" : "user"),
            environment: changed == "environment" ? "prod" : "dev",
            eventClass: AuditEventFilter.Class(changed == "class" ? "authentication" : "management"),
            eventMetadata: changed == "metadata" ? "other" : "metadata",
            eventType: AuditEventFilter.Type(changed == "type" ? "create-secret" : "get-secrets"),
            secretKey: changed == "key" ? "other" : "key", secretPath: changed == "path" ? "/other" : "/path",
            userAgentType: new AuditUserAgentType(changed == "agent" ? "cli" : "web"));
        using var request = GovernanceOperations.ReadAudit("org", From,
            until: changed == "window" ? Until.AddDays(1) : Until, selectors: incoming);
        var result = await Execute(request, GovernanceOperations.AuditReadTarget("org", From, Until, selectors: approved));
        await Assert.That(result.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(result.Acquired).IsFalse();
    }

    [Test]
    [Arguments(0xD800)]
    [Arguments(0xDC00)]
    public async Task InvalidUnicodeCannotBecomeAnApprovedReplacementCharacter(int codeUnit)
    {
        string malformed = new((char)codeUnit, 1);
        await Assert.That(() => new AuditSelectors(actor: malformed)).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Type(malformed)).Throws<ArgumentException>();
        await Assert.That(() => GovernanceOperations.AuditReadTarget("org", From, Until, projectId: malformed))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task ValidUnicodeSelectorsKeepTheirExactScalarValues()
    {
        const string Actor = "\U0001F510\uFFFD";
        using var request = GovernanceOperations.ReadAudit("org", From, Until, selectors: new AuditSelectors(actor: Actor));
        var target = GovernanceOperations.AuditReadTarget("org", From, Until, selectors: new AuditSelectors(actor: Actor));
        var result = await Execute(request, target);
        await Assert.That(result.Category).IsNull();
        await Assert.That(result.Query!.Split('&')).Contains("actor=" + Uri.EscapeDataString(Actor));
    }

    [Test]
    public async Task UnsupportedDiscriminatorsAndBudgetsRejectBeforeDispatch()
    {
        await Assert.That(() => new AuditActorType(null!)).Throws<ArgumentException>();
        await Assert.That(() => new AuditUserAgentType(null!)).Throws<ArgumentException>();
        await Assert.That(() => new AuditSelectors(eventClass: AuditEventFilter.Type("get-secrets"))).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Classes([(AuditEventClass)99])).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Classes(Enumerable.Repeat(AuditEventClass.Management, 5).ToArray())).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Types(["invalid"])).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Types(Enumerable.Repeat("get-secrets", 692).ToArray())).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Class(new string('x', 52))).Throws<ArgumentException>();
        await Assert.That(() => AuditEventFilter.Type(new string('x', 17468))).Throws<ArgumentException>();
    }

    private static async Task<(SecretErrorCategory? Category, string? Query, bool Acquired)> Execute(
        ManagementRequest<ManagementPage<AuditRow>> request, ManagementTarget target)
    {
        var tokens = new Tokens();
        var wire = new Wire();
        using var transport = new ManagementTransport(new Uri("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: "org", projectId: target.ProjectId);
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target));
        return (result.Error?.Category, wire.Query, tokens.Acquired);
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public bool Acquired { get; private set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            Acquired = true;
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("test-only-token"))));
        }
    }

    private sealed class Wire : HttpMessageHandler
    {
        public bool Sent { get; private set; }
        public string? Query { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Sent = true;
            Query = request.RequestUri!.Query;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"auditLogs":[]}""", Encoding.UTF8, "application/json")
            });
        }
    }
}
