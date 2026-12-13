using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class ValidationWireTests
{
    [Test]
    [Arguments(InfisicalValidationKind.StaticSecrets, HttpStatusCode.Created)]
    [Arguments(InfisicalValidationKind.DynamicSecrets, HttpStatusCode.Created)]
    [Arguments(InfisicalValidationKind.SecretRotations, HttpStatusCode.Created)]
    [Arguments(InfisicalValidationKind.StaticSecrets, HttpStatusCode.OK)]
    [Arguments(InfisicalValidationKind.DynamicSecrets, HttpStatusCode.OK)]
    [Arguments(InfisicalValidationKind.SecretRotations, HttpStatusCode.OK)]
    public async Task OnlyCreatedAcknowledgesPolicyCreation(InfisicalValidationKind kind, HttpStatusCode status)
    {
        using var wire = new Reply(Single(Rule(kind)), status);
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress("project", kind, secretPath: "/"));
        var receipt = client.CreateReceipt(target);
        var admin = Phase5TestSupport.Admin(client);
        var input = kind switch
        {
            InfisicalValidationKind.StaticSecrets => new InfisicalValidationInput("rule"),
            InfisicalValidationKind.DynamicSecrets => new("rule", passwordConstraints: new(8),
                providers: [InfisicalValidationProvider.SqlDatabase]),
            _ => new("rule", passwordConstraints: new(8), providers: [InfisicalValidationProvider.PostgresCredentials])
        };

        var outcome = await new InfisicalPolicyClient(client).CreateValidationRuleAsync(target, input, admin, receipt);

        if (status == HttpStatusCode.Created)
        {
            await Assert.That(outcome.IsSuccess).IsTrue();
            await Assert.That(outcome.Value.Id).IsEqualTo(Phase5TestSupport.Id);
            await Assert.That(outcome.Value.Kind).IsEqualTo(kind);
            await Assert.That(outcome.Value.IsActive).IsFalse();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        }
        else
        {
            await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
            await Assert.That((await new InfisicalPolicyClient(client).CreateValidationRuleAsync(target, input, admin, receipt)).Error?.Category)
                .IsEqualTo(SecretErrorCategory.Invalid);
        }
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments("\"name\":\"rule\"", "\"name\":null")]
    [Arguments("\"isActive\":false", "\"isActive\":null")]
    [Arguments("\"description\":null", "\"foreign\":true")]
    [Arguments("\"minLength\":8", "\"minLength\":null")]
    [Arguments("\"minLength\":8", "\"minLength\":\"8\"")]
    [Arguments("\"minLength\":8", "\"minLength\":9,\"maxLength\":8")]
    [Arguments("\"minLength\":8", "\"minLength\":8,\"unexpected\":true")]
    [Arguments("\"keyConstraints\":{\"minLength\":8}", "\"keyConstraints\":null")]
    [Arguments("\"secretPath\":\"/\"", "\"secretPath\":\"/foreign\"")]
    [Arguments("\"projectId\":\"project\"", "\"projectId\":\"foreign\"")]
    [Arguments("\"type\":\"static-secrets\"", "\"type\":\"dynamic-secrets\"")]
    [Arguments("00000000-0000-4000-8000-000000000001", "00000000000040008000000000000001")]
    [Arguments("2026-10-09T10:00:00Z", "2026-10-09T10:00:00")]
    public async Task KnownRuleRejectsInvalidWireOrDomainEvidence(string valid, string invalid)
    {
        string item = Rule(InfisicalValidationKind.StaticSecrets).Replace(oldValue: valid, newValue: invalid, StringComparison.Ordinal);
        using var wire = new Reply(Single(item));
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress(
            "project", InfisicalValidationKind.StaticSecrets, ruleId: Phase5TestSupport.Id, secretPath: "/"));

        var outcome = await new InfisicalPolicyClient(client).GetValidationRuleAsync(target);

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BoundedListStillRejectsMalformedRulesBeyondReturnedPrefix(bool allKinds)
    {
        string valid = Rule(InfisicalValidationKind.StaticSecrets);
        string invalid = (allKinds ? Rule(InfisicalValidationKind.DynamicSecrets) : valid)
            .Replace(oldValue: "\"projectId\":\"project\"", newValue: "\"projectId\":\"foreign\"", StringComparison.Ordinal);
        using var wire = new Reply($$"""{"secretValidationRules":[{{valid}},{{invalid}}]}""");
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress("project", InfisicalValidationKind.StaticSecrets));

        var outcome = await new InfisicalPolicyClient(client).ListValidationRulesAsync(target, 1, allKinds);

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    [Test]
    [Arguments(InfisicalValidationKind.StaticSecrets, "get")]
    [Arguments(InfisicalValidationKind.StaticSecrets, "update")]
    [Arguments(InfisicalValidationKind.StaticSecrets, "delete")]
    [Arguments(InfisicalValidationKind.StaticSecrets, "list")]
    [Arguments(InfisicalValidationKind.DynamicSecrets, "get")]
    [Arguments(InfisicalValidationKind.DynamicSecrets, "update")]
    [Arguments(InfisicalValidationKind.DynamicSecrets, "delete")]
    [Arguments(InfisicalValidationKind.DynamicSecrets, "list")]
    [Arguments(InfisicalValidationKind.SecretRotations, "get")]
    [Arguments(InfisicalValidationKind.SecretRotations, "update")]
    [Arguments(InfisicalValidationKind.SecretRotations, "delete")]
    [Arguments(InfisicalValidationKind.SecretRotations, "list")]
    public async Task FamilyResponseProjectsTypedConstraintsWithoutFabricatingActivation(
        InfisicalValidationKind kind, string operation)
    {
        string item = Rule(kind).Replace(oldValue: "\"isActive\":false,", newValue: "", StringComparison.Ordinal);
        using var wire = new Reply(operation == "list" ? $$"""{"secretValidationRules":[{{item}}]}""" : Single(item));
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress(
            "project", kind, operation == "list" ? null : Phase5TestSupport.Id));
        var authority = Phase5TestSupport.Admin(client);
        var receipt = client.CreateReceipt(target);

        InfisicalValidationRule rule = operation switch
        {
            "get" => (await new InfisicalPolicyClient(client).GetValidationRuleAsync(target)).Value,
            "update" => (await new InfisicalPolicyClient(client).UpdateValidationRuleAsync(target, new(name: "rule"), authority, receipt)).Value,
            "delete" => (await new InfisicalPolicyClient(client).DeleteValidationRuleAsync(target, authority, receipt)).Value,
            "list" => (await new InfisicalPolicyClient(client).ListValidationRulesAsync(target)).Value.Items.Single(),
            _ => throw new InvalidOperationException()
        };

        await Assert.That(rule.Kind).IsEqualTo(kind);
        await Assert.That(rule.Id).IsEqualTo(Phase5TestSupport.Id);
        await Assert.That(rule.IsActive).IsNull();
        await Assert.That(rule.Environment).IsNull();
        await Assert.That(receipt.Evidence).IsEqualTo(operation is "update" or "delete"
            ? DispatchEvidence.Applied : DispatchEvidence.NotDispatched);
        if (kind == InfisicalValidationKind.StaticSecrets)
        {
            await Assert.That(rule.KeyConstraints!.MinimumLength).IsEqualTo(8);
            await Assert.That(rule.KeyConstraints.MaximumLength).IsNull();
            await Assert.That(rule.ValueConstraints!.UniqueWithinScope).IsFalse();
        }
        else
        {
            await Assert.That(rule.PasswordConstraints!.MinimumLength).IsEqualTo(8);
            await Assert.That(rule.PasswordConstraints.MaximumLength).IsNull();
            await Assert.That(rule.Providers!.Single()).IsEqualTo(kind == InfisicalValidationKind.DynamicSecrets
                ? InfisicalValidationProvider.SqlDatabase : InfisicalValidationProvider.PostgresCredentials);
        }
    }

    [Test]
    public async Task AggregateProjectsEveryKindAndReportsAValidPrefixAsIncomplete()
    {
        var kinds = new[] { InfisicalValidationKind.StaticSecrets, InfisicalValidationKind.DynamicSecrets, InfisicalValidationKind.SecretRotations };
        using var wire = new Reply($$"""{"secretValidationRules":[{{string.Join(",", kinds.Select(Rule))}}]}""");
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress("project", kinds[0]));

        var all = await new InfisicalPolicyClient(client).ListValidationRulesAsync(target, allKinds: true);
        var prefix = await new InfisicalPolicyClient(client).ListValidationRulesAsync(target, 2, allKinds: true);

        await Assert.That(all.Value.Items.Select(rule => rule.Kind).ToArray()).IsEquivalentTo(kinds);
        await Assert.That(all.Value.IsComplete).IsTrue();
        await Assert.That(prefix.Value.Items.Select(rule => rule.Kind).ToArray()).IsEquivalentTo(kinds[..2]);
        await Assert.That(prefix.Value.IsComplete).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ValidationReadEmitsOneCompletedNativeOperation(bool list)
    {
        using var parent = new Activity("validation-diagnostic-test").SetIdFormat(ActivityIdFormat.W3C).Start();
        var observations = new ConcurrentQueue<(object? Operation, object? Outcome)>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "SecretKit.Infisical",
            Sample = (ref ActivityCreationOptions<ActivityContext> options) =>
                options.Parent.TraceId == parent.TraceId ? ActivitySamplingResult.AllData : ActivitySamplingResult.None,
            ActivityStopped = activity =>
            {
                if (activity.TraceId == parent.TraceId)
                    observations.Enqueue((activity.GetTagItem("operation"), activity.GetTagItem("outcome")));
            }
        };
        ActivitySource.AddActivityListener(listener);
        var kind = InfisicalValidationKind.StaticSecrets;
        string rule = Rule(kind);
        using var wire = new Reply(list ? $$"""{"secretValidationRules":[{{rule}}]}""" : Single(rule));
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress(
            "project", kind, list ? null : Phase5TestSupport.Id));

        SecretErrorCategory? status = list ? (await new InfisicalPolicyClient(client).ListValidationRulesAsync(target)).Error?.Category :
            (await new InfisicalPolicyClient(client).GetValidationRuleAsync(target)).Error?.Category;

        await Assert.That(status).IsNull();
        await Assert.That(observations.ToArray()).IsEquivalentTo(new (object?, object?)[] { ("Native", "Success") });
    }

    private static string Single(string rule) => $$"""{"secretValidationRule":{{rule}}}""";

    private static string Rule(InfisicalValidationKind kind)
    {
        string fields = kind switch
        {
            InfisicalValidationKind.StaticSecrets => """
                "type":"static-secrets","keyConstraints":{"minLength":8},"valueConstraints":{"uniqueWithinScope":false}
                """,
            InfisicalValidationKind.DynamicSecrets => """
                "type":"dynamic-secrets","providers":["sql-database"],"passwordConstraints":{"minLength":8}
                """,
            _ => """
                "type":"secret-rotations","providers":["postgres-credentials"],"passwordConstraints":{"minLength":8}
                """
        };
        return $$"""
            {"id":"{{Phase5TestSupport.Id}}","projectId":"project","name":"rule","description":null,
            "secretPath":"/","environment":null,"isActive":false,"createdAt":"{{Phase5TestSupport.Date}}",
            "updatedAt":"{{Phase5TestSupport.Date}}",{{fields}}}
            """;
    }

    private sealed class Reply(string body, HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
        }
    }
}
