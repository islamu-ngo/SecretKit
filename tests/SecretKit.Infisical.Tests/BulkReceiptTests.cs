using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class BulkReceiptTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CaseCollidingBulkTargetsAreRejectedBeforeAnyEffect(bool destinationOnly)
    {
        using var wire = new BulkWire(
            """{"secrets":[{"secretKey":"KEY","type":"shared","workspace":"project","environment":"dev","version":1}]}""");
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var first = SecretMaterial.FromText("first-intent");
        using var second = SecretMaterial.FromText("second-intent");
        InfisicalBulkSecret[] inputs = destinationOnly
            ? [new("first", first, newName: "key"), new("second", second, newName: "KEY")]
            : [new("key", first), new("KEY", second)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Update);

        var result = await new InfisicalSecretClient(client).UpdateSecretsAsync(target, inputs, Phase5TestSupport.Admin(client), receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(receipt.Items.All(item => item.Evidence == DispatchEvidence.NotDispatched)).IsTrue();
        await Assert.That(wire.Values.Count).IsEqualTo(0);
    }

    [Test]
    [Arguments("foreign")]
    [Arguments("duplicate-row")]
    [Arguments("duplicate-field")]
    [Arguments("malformed")]
    [Arguments("nonpositive-version")]
    [Arguments("case-changed")]
    public async Task FirstSupportedRowRemainsObservableWhenLaterRowContradicts(string failure)
    {
        const string first = """{"secretKey":"first","type":"shared","workspace":"project","environment":"dev","version":1}""";
        string later = failure switch
        {
            "duplicate-row" => first,
            "duplicate-field" => """{"secretKey":"second","type":"shared","workspace":"project","environment":"dev","version":1,"version":2}""",
            "malformed" => "null",
            "nonpositive-version" => """{"secretKey":"second","type":"shared","workspace":"project","environment":"dev","version":0}""",
            "case-changed" => """{"secretKey":"SECOND","type":"shared","workspace":"project","environment":"dev","version":1}""",
            _ => """{"secretKey":"foreign","type":"shared","workspace":"project","environment":"dev","version":1}"""
        };
        using var wire = new BulkWire("{\"secrets\":[" + first + "," + later + "]}");
        await using InfisicalConnection client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("bulk-material");
        InfisicalBulkSecret[] inputs = [new("first", material), new("second", material)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Create);
        IReadOnlyList<InfisicalBulkItemObservation> before = receipt.Items;
        var result = await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs, Phase5TestSupport.Admin(client), receipt);
        await Assert.That(wire.Committed).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Items[0].Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(receipt.Items[0].Version).IsEqualTo("1");
        await Assert.That(receipt.Items[1].Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(before.All(item => item.Evidence == DispatchEvidence.NotDispatched)).IsTrue();
        await Assert.That(wire.Values["first"]).IsEqualTo("bulk-material");
        await Assert.That(wire.Values["second"]).IsEqualTo("bulk-material");
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.That(async () => await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs,
            Phase5TestSupport.Admin(client), receipt, canceled.Token)).Throws<OperationCanceledException>();
        await Assert.That(receipt.Items[0].Version).IsEqualTo("1");
        await Assert.That(receipt.Items[1].Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    [Arguments("duplicate-root")]
    [Arguments("duplicate-outside-rows")]
    [Arguments("malformed-tail")]
    public async Task InvalidEnvelopeCannotPublishAnyAppliedRow(string fault)
    {
        const string first = """{"secretKey":"first","type":"shared","workspace":"project","environment":"dev","version":1}""";
        string body = fault switch
        {
            "duplicate-root" => "{\"secrets\":[" + first + "],\"secrets\":[]}",
            "duplicate-outside-rows" => "{\"secrets\":[" + first + "],\"extra\":{\"x\":0,\"x\":1}}",
            _ => "{\"secrets\":[" + first + "]} trailing"
        };
        using var wire = new BulkWire(body);
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("bulk-material");
        InfisicalBulkSecret[] inputs = [new("first", material)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Create);

        var result = await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs, Phase5TestSupport.Admin(client), receipt);

        await Assert.That(wire.Committed).IsTrue();
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(receipt.Items.Single().Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(receipt.Items.Single().Version).IsNull();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ValidatedBulkRowsSurviveCancellationAtResponseEof(bool invalidLaterRow)
    {
        const string first = """{"secretKey":"first","type":"shared","workspace":"project","environment":"dev","version":1}""";
        const string second = """{"secretKey":"second","type":"shared","workspace":"project","environment":"dev","version":2}""";
        using var cancellation = new CancellationTokenSource();
        using var wire = new BulkWire("{\"secrets\":[" + first + "," + (invalidLaterRow ? "null" : second) + "]}")
        {
            CancelAtEof = cancellation
        };
        await using var client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("bulk-material");
        InfisicalBulkSecret[] inputs = [new("first", material), new("second", material)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Create);

        await Assert.That(async () => await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs,
            Phase5TestSupport.Admin(client), receipt, cancellation.Token)).Throws<OperationCanceledException>();

        await Assert.That(wire.Committed).IsTrue();
        await Assert.That(receipt.Items[0].Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(receipt.Items[0].Version).IsEqualTo("1");
        await Assert.That(receipt.Items[1].Evidence).IsEqualTo(
            invalidLaterRow ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied);
        await Assert.That(receipt.Items[1].Version).IsEqualTo(invalidLaterRow ? null : "2");
        await Assert.That(receipt.Evidence).IsEqualTo(
            invalidLaterRow ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied);
    }

    [Test]
    public async Task PostDispatchCancellationRetainsItemSnapshotsAndCommittedBackendState()
    {
        using var wire = new BulkWire("{}") { Hold = true };
        await using InfisicalConnection client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("canceled-bulk");
        InfisicalBulkSecret[] inputs = [new("first", material), new("second", material)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Create);
        using var canceled = new CancellationTokenSource();
        Task observed = wire.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task<SecretOutcome<InfisicalBulkObservation>> operation = new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs,
            Phase5TestSupport.Admin(client), receipt, canceled.Token).AsTask();
        try
        {
            await observed;
            IReadOnlyList<InfisicalBulkItemObservation> snapshot = receipt.Items;
            await Assert.That(snapshot.All(item => item.Evidence == DispatchEvidence.PossiblyDispatched)).IsTrue();
            canceled.Cancel();
            await Assert.That(async () => await operation).Throws<OperationCanceledException>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
            await Assert.That(receipt.Items.Count).IsEqualTo(2);
            await Assert.That(snapshot.All(item => item.Evidence == DispatchEvidence.PossiblyDispatched)).IsTrue();
            await Assert.That(wire.Values["first"]).IsEqualTo("canceled-bulk");
            await Assert.That(wire.Values["second"]).IsEqualTo("canceled-bulk");
        }
        finally { wire.Release.TrySetResult(); }
    }

    [Test]
    public async Task LostResponseRetainsUncertainItemsWithoutEnablingReplay()
    {
        using var wire = new BulkWire("{}") { LoseResponse = true };
        await using InfisicalConnection client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("lost-bulk");
        InfisicalBulkSecret[] inputs = [new("first", material)];
        var receipt = new InfisicalBulkReceipt(client, target, inputs, InfisicalBulkOperation.Create);
        var result = await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs, Phase5TestSupport.Admin(client), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Items.Single().Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(wire.Values["first"]).IsEqualTo("lost-bulk");
        var forbidden = new InfisicalNativeAuthority(client.Authority,
            new Phase5TestSupport.Tokens("unused", forbidden: true), "project");
        await Assert.That((await new InfisicalSecretClient(client).CreateSecretsAsync(target, inputs, forbidden, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments("client")]
    [Arguments("target")]
    [Arguments("order")]
    [Arguments("operation")]
    [Arguments("mode")]
    public async Task ForeignOrChangedIntentIsRejectedBeforeCredentialAcquisition(string mismatch)
    {
        using var wire = new BulkWire("{}");
        await using InfisicalConnection owner = Phase5TestSupport.Client(wire);
        await using InfisicalConnection other = Phase5TestSupport.Client(new BulkWire("{}"));
        var original = new SecretReference(owner.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        using var material = SecretMaterial.FromText("not-dispatched");
        InfisicalBulkSecret[] inputs = [new("first", material), new("second", material)];
        var receipt = new InfisicalBulkReceipt(owner, original, inputs,
            mismatch == "mode" ? InfisicalBulkOperation.Update : InfisicalBulkOperation.Create,
            mismatch == "mode" ? InfisicalBulkUpdateMode.Upsert : InfisicalBulkUpdateMode.FailOnNotFound);
        InfisicalConnection selected = mismatch == "client" ? other : owner;
        SecretReference target = mismatch is "client" or "target"
            ? new(selected.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/")) : original;
        InfisicalBulkSecret[] submitted = mismatch == "order" ? inputs.Reverse().ToArray() : inputs;
        var forbidden = new InfisicalNativeAuthority(selected.Authority,
            new Phase5TestSupport.Tokens("unused", forbidden: true), "project");
        var result = mismatch is "operation" or "mode"
            ? await new InfisicalSecretClient(selected).UpdateSecretsAsync(target, submitted, forbidden, receipt)
            : await new InfisicalSecretClient(selected).CreateSecretsAsync(target, submitted, forbidden, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(receipt.Items.All(item => item.Evidence == DispatchEvidence.NotDispatched)).IsTrue();
        await Assert.That(wire.Values.Count).IsEqualTo(0);
    }

    [Test]
    public async Task EmptyBatchDoesNotAcquireAndEmptyObservationCannotMeanAllApplied()
    {
        using var wire = new BulkWire("{}");
        await using InfisicalConnection client = Phase5TestSupport.Client(wire);
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        var receipt = new InfisicalBulkReceipt(client, target, [], InfisicalBulkOperation.Create);
        var forbidden = new InfisicalNativeAuthority(client.Authority,
            new Phase5TestSupport.Tokens("unused", forbidden: true), "project");
        await Assert.That((await new InfisicalSecretClient(client).CreateSecretsAsync(target, [], forbidden, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(new InfisicalBulkObservation([], null).AllApplied).IsFalse();
        await Assert.That(wire.Values.Count).IsEqualTo(0);
    }

    private sealed class BulkWire(string response) : HttpMessageHandler
    {
        internal bool Committed { get; private set; }
        internal bool Hold { get; init; }
        internal bool LoseResponse { get; init; }
        internal CancellationTokenSource? CancelAtEof { get; init; }
        internal Dictionary<string, string?> Values { get; } = new(StringComparer.Ordinal);
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
            foreach (JsonElement item in body.RootElement.GetProperty("secrets").EnumerateArray())
                Values[item.GetProperty("secretKey").GetString()!] = item.GetProperty("secretValue").GetString();
            Committed = true;
            Entered.TrySetResult();
            if (Hold) await Release.Task.WaitAsync(cancellationToken);
            if (LoseResponse) throw new HttpRequestException("Fixture lost its response after commit.");
            return new(HttpStatusCode.OK)
            {
                Content = CancelAtEof is { } cancellation
                    ? new StreamContent(new CancelOnEof(Encoding.UTF8.GetBytes(response), cancellation))
                    : new StringContent(response, Encoding.UTF8, "application/json")
            };
        }
        protected override void Dispose(bool disposing)
        {
            Release.TrySetResult();
            base.Dispose(disposing);
        }
    }

    private sealed class CancelOnEof(byte[] bytes, CancellationTokenSource cancellation) : MemoryStream(bytes)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            int read = await base.ReadAsync(buffer, token);
            if (read == 0) cancellation.Cancel();
            return read;
        }
    }
}
