using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalMutationOperationTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancellationKeepsTheOriginalReceiptAcrossALateCommit(bool update)
    {
        using var wire = new Wire { Hold = true };
        await using var connection = new InfisicalConnection(new("https://service.test"), new Tokens(), new(), null, wire);
        var client = new InfisicalSecretClient(connection);
        var target = new SecretReference(connection.Authority,
            new InfisicalSecretAddress(projectId: "p", environment: "e", folder: "/", key: "k"));
        using var value = SecretMaterial.FromText("value-canary");
        var operation = update ? client.PrepareUpdateValue(target, value) : client.PrepareCreate(target, value);
        var receipt = operation.Receipt;
        await Assert.That(async () => await operation.ExecuteAsync(new CancellationToken(canceled: true)))
            .Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);

        using var cancellation = new CancellationTokenSource();
        var pending = operation.ExecuteAsync(cancellation.Token).AsTask();
        try
        {
            await wire.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await cancellation.CancelAsync();
            await Assert.That(async () => await pending).Throws<OperationCanceledException>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
            await Assert.That(async () => await operation.ExecuteAsync()).Throws<InvalidOperationException>();
            await Assert.That(wire.Committed.Task.IsCompleted).IsFalse();
        }
        finally { wire.Release.TrySetResult(); }
        await Assert.That(await wire.Committed.Task).IsEqualTo("value-canary");
        await Assert.That(async () => await operation.ExecuteAsync()).Throws<InvalidOperationException>();
        await Assert.That(operation.Receipt).IsSameReferenceAs(receipt);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task PredispatchRecoveryRetainsReceiptAndDispatchedWritesCannotReplay()
    {
        var tokens = new Tokens { Fail = true };
        using var wire = new Wire();
        await using var client = new InfisicalConnection(new("https://service.test"), tokens, new(), null, wire);
        using var value = SecretMaterial.FromText("value-canary");
        var operation = new InfisicalSecretClient(client).PrepareCreate(new(client.Authority, new InfisicalSecretAddress(projectId: "p", environment: "e", folder: "/", key: "k")), value);
        Guid receiptId = operation.Receipt.LocalId;
        await Assert.That((await operation.ExecuteAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
        await Assert.That(operation.Receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        tokens.Fail = false;
        await Assert.That((await operation.ExecuteAsync()).IsSuccess).IsTrue();
        await Assert.That(operation.Receipt.LocalId).IsEqualTo(receiptId);
        await Assert.That(operation.Receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(async () => await operation.ExecuteAsync()).Throws<InvalidOperationException>();
        await Assert.That(wire.Requests).IsEqualTo(1);
        await Assert.That(operation.Receipt.LocalId).IsEqualTo(receiptId);
        await Assert.That(operation.Receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task ConcurrentExecutionsAreRejectedAndLostResponsesRemainUnreplayable()
    {
        using var wire = new Wire { Hold = true };
        await using var client = new InfisicalConnection(new("https://service.test"), new Tokens(), new(), null, wire);
        using var value = SecretMaterial.FromText("value-canary");
        var operation = new InfisicalSecretClient(client).PrepareUpdateValue(new(client.Authority, new InfisicalSecretAddress(projectId: "p", environment: "e", folder: "/", key: "k")), value);
        Guid receiptId = operation.Receipt.LocalId;
        Task<SecretOutcome<InfisicalStaticChange>> pending = operation.ExecuteAsync().AsTask();
        await wire.Entered.Task;
        try
        {
            await Assert.That(async () => await operation.ExecuteAsync()).Throws<InvalidOperationException>();
        }
        finally { wire.Release.SetResult(); }
        await Assert.That((await pending).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(operation.Receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(async () => await operation.ExecuteAsync()).Throws<InvalidOperationException>();
        await Assert.That(wire.Requests).IsEqualTo(1);
        await Assert.That(operation.Receipt.LocalId).IsEqualTo(receiptId);
        await Assert.That(operation.Receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    private sealed class Tokens : IInfisicalTokenSource
    {
        public bool Fail { get; set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(Fail ? SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.Unavailable)) :
                SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("token-canary"))));
    }
    private sealed class Wire : HttpMessageHandler
    {
        private int requests;
        public int Requests => Volatile.Read(ref requests);
        public bool Hold { get; init; }
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<string?> Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref requests);
            if (Hold)
            {
                // A server can apply an accepted request after the caller stops waiting.
                using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(CancellationToken.None));
                _ = CommitAsync(body.RootElement.GetProperty("secretValue").GetString());
                Entered.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
                throw new HttpRequestException("Lost response.");
            }
            return new(HttpStatusCode.OK) { Content = new StringContent("{\"secret\":{\"secretKey\":\"k\",\"workspace\":\"p\",\"environment\":\"e\",\"version\":1}}", Encoding.UTF8, "application/json") };
        }

        private async Task CommitAsync(string? value)
        {
            await Release.Task;
            Committed.SetResult(value);
        }
    }
}
