using System.Net;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class ResponseDisposalTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DeniedResponseCleanupCannotReplaceDiagnosisOrCallerCancellation(bool cancelCaller)
    {
        using var caller = new CancellationTokenSource();
        var content = new FaultingContent("""{"statusCode":403,"error":"ForbiddenError","message":"fixture"}""", () =>
        {
            if (cancelCaller) caller.Cancel();
            return new IOException("Synthetic response cleanup fault.");
        });
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.Forbidden) { Content = content });
        await using var connection = Connect(wire);
        var target = FailureEvidenceTests.Reference(connection);
        var receipt = connection.CreateReceipt(target);
        using var value = SecretMaterial.FromText("fixture");
        var client = new InfisicalSecretClient(connection);

        if (cancelCaller)
        {
            var canceled = await Assert.That(async () => await client.CreateAsync(target, value, receipt, caller.Token))
                .Throws<OperationCanceledException>();
            await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        }
        else
        {
            var result = await client.CreateAsync(target, value, receipt);
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.PermissionDenied);
        }
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(content.Disposals).IsEqualTo(1);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task ReadDoesNotPublishMaterialWhenResponseCleanupFails()
    {
        var content = new FaultingContent(
            """{"secret":{"_id":"resource","secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","id":"resource","workspace":"project-canary","environment":"test","secretPath":"/","type":"shared","version":1,"secretKey":"key-canary","secretValueHidden":false,"secretValue":"fixture"}}""",
            () => new InvalidOperationException("Synthetic response cleanup fault."));
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK) { Content = content });
        await using var connection = Connect(wire);

        var result = await new InfisicalSecretClient(connection).ReadAsync(FailureEvidenceTests.Reference(connection));
        using var published = result.IsSuccess ? result.Value : null;

        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.TransportFailure);
        await Assert.That(content.Disposals).IsEqualTo(1);
    }

    [Test]
    [Arguments("cancellation")]
    [Arguments("http")]
    [Arguments("io")]
    [Arguments("json")]
    public async Task FatalCauseEscapesRuntimeFailureTranslation(string wrapper)
    {
        var fatal = new OutOfMemoryException("Synthetic fatal transport fault.");
        using var wire = new FailureEvidenceTests.Wire(_ => throw (wrapper switch
        {
            "cancellation" => new OperationCanceledException("Synthetic wrapper.", fatal),
            "http" => new HttpRequestException("Synthetic wrapper.", fatal),
            "io" => new IOException("Synthetic wrapper.", fatal),
            "json" => new JsonException("Synthetic wrapper.", fatal),
            _ => throw new ArgumentOutOfRangeException(nameof(wrapper))
        }));
        await using var connection = Connect(wire);

        var thrown = await Assert.That(async () =>
            await new InfisicalSecretClient(connection).ReadAsync(FailureEvidenceTests.Reference(connection)))
            .Throws<OutOfMemoryException>();

        await Assert.That(thrown).IsSameReferenceAs(fatal);
    }

    [Test]
    [Arguments("applied", DispatchEvidence.Applied, SecretErrorCode.TransportFailure)]
    [Arguments("pending", DispatchEvidence.Pending, SecretErrorCode.TransportFailure)]
    [Arguments("mismatch", DispatchEvidence.PossiblyDispatched, SecretErrorCode.UncertainResponse)]
    [Arguments("malformed", DispatchEvidence.PossiblyDispatched, SecretErrorCode.UncertainResponse)]
    public async Task StaticReceiptRecordsOnlyCheckedAcknowledgementBeforeCleanup(string shape,
        DispatchEvidence expected, SecretErrorCode code)
    {
        string body = shape switch
        {
            "applied" => """{"secret":{"secretKey":"key-canary","workspace":"project-canary","environment":"test","version":2}}""",
            "pending" => """{"approval":{"id":"00000000-0000-4000-8000-000000000001","hasMerged":false}}""",
            "mismatch" => """{"secret":{"secretKey":"other-key","workspace":"project-canary","environment":"test","version":2}}""",
            _ => """{"secret":"""
        };
        var content = new FaultingContent(body, () => new IOException("Synthetic response cleanup fault."));
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK) { Content = content });
        await using var connection = Connect(wire);
        var target = FailureEvidenceTests.Reference(connection);
        var receipt = connection.CreateReceipt(target);
        using var value = SecretMaterial.FromText("fixture");

        var result = await new InfisicalSecretClient(connection).CreateAsync(target, value, receipt);

        await Assert.That(receipt.Evidence).IsEqualTo(expected);
        await Assert.That(result.Error?.Code).IsEqualTo(code);
        await Assert.That(content.Disposals).IsEqualTo(1);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task BulkReceiptKeepsCheckedRowsWhenResponseCleanupFails(bool mixed)
    {
        const string first = """{"secretKey":"first","type":"shared","workspace":"project","environment":"dev","version":1}""";
        const string second = """{"secretKey":"second","type":"shared","workspace":"project","environment":"dev","version":2}""";
        var content = new FaultingContent("{\"secrets\":[" + first + "," + (mixed ? "null" : second) + "]}",
            () => new IOException("Synthetic response cleanup fault."));
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK) { Content = content });
        await using var connection = Connect(wire);
        var target = new SecretReference(connection.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("fixture");
        InfisicalBulkSecret[] inputs = [new("first", material), new("second", material)];
        var receipt = new InfisicalBulkReceipt(connection, target, inputs, InfisicalBulkOperation.Create);

        var result = await new InfisicalSecretClient(connection)
            .CreateSecretsAsync(target, inputs, Phase5TestSupport.Admin(connection), receipt);

        await Assert.That(receipt.Items[0].Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(receipt.Items[0].Version).IsEqualTo("1");
        await Assert.That(receipt.Items[1].Evidence).IsEqualTo(mixed ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied);
        await Assert.That(receipt.Items[1].Version).IsEqualTo(mixed ? null : "2");
        await Assert.That(receipt.Evidence).IsEqualTo(mixed ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied);
        await Assert.That(result.Error?.Code).IsEqualTo(mixed ? SecretErrorCode.UncertainResponse : SecretErrorCode.TransportFailure);
        await Assert.That(content.Disposals).IsEqualTo(1);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task CorrelatedOrganizationMutationRetainsAppliedReceiptWhenCleanupFails()
    {
        const string body = """
            {"message":"Environment changed","projectId":"project","environment":{
                "id":"00000000-0000-4000-8000-000000000003","projectId":"project","name":"Development",
                "slug":"dev","position":1,"createdAt":"2026-10-09T10:00:00Z","updatedAt":"2026-10-09T10:00:00Z"}}
            """;
        var content = new FaultingContent(body, () => new IOException("Synthetic response cleanup fault."));
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK) { Content = content });
        await using var connection = Connect(wire);
        var target = new SecretReference(connection.Authority,
            new InfisicalEnvironmentAddress(projectId: "project", selector: "dev", InfisicalOrganizationSelector.Slug));
        var receipt = connection.CreateReceipt(target);

        var result = await new InfisicalPolicyClient(connection).CreateEnvironmentAsync(
            target, "Development", Phase5TestSupport.Admin(connection), receipt, 1);

        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.TransportFailure);
        await Assert.That(content.Disposals).IsEqualTo(1);
    }

    private static InfisicalConnection Connect(HttpMessageHandler wire) =>
        new(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });

    private sealed class FaultingContent(string body, Func<Exception> fail) : StringContent(body)
    {
        internal int Disposals { get; private set; }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing) return;
            Disposals++;
            throw fail();
        }
    }
}
