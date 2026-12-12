using SecretKit.Core;
using SecretKit.Extensions.Configuration;

namespace SecretKit.Configuration.Tests;

public sealed class GenerationCallbackOwnershipTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RevisionReservationIsImmediateAndHostCallbacksLeaveTheRevisionLock(bool dispose)
    {
        var gate = new Lock();
        var reader = new Reader(gate);
        var client = new Client(gate);
        bool validatedUnderLock = false;
        await using var coordinator = new SecretGenerationCoordinator<Client>(reader,
            new Dictionary<string, SecretReference> { ["key"] = new(reader.Authority, new Address()) },
            (_, _) =>
            {
                validatedUnderLock = gate.IsHeldByCurrentThread;
                return ValueTask.FromResult(SecretOutcome<Client>.Success(client));
            }, SecretGenerationStalePolicy.FailClosed, TimeSpan.FromMinutes(1), TimeProvider.System);

        Task<SecretGenerationObservation> activation;
        long reserved;
        lock (gate)
        {
            activation = coordinator.EnableAsync().AsTask();
            reserved = coordinator.Observe().DesiredRevision;
        }
        await Assert.That(reserved).IsEqualTo(1L);
        await Assert.That((await activation).Active).IsTrue();

        Task retirement;
        lock (gate)
            retirement = dispose ? coordinator.DisposeAsync().AsTask() : coordinator.DisableAsync().AsTask();
        await retirement;
        await Assert.That(reader.CalledUnderLock).IsFalse();
        await Assert.That(validatedUnderLock).IsFalse();
        await Assert.That(client.DisposedUnderLock).IsFalse();
        await Assert.That(client.Disposals).IsEqualTo(1);
    }

    private sealed class Address : SecretAddress;

    private sealed class Reader(Lock gate) : ISecretReader
    {
        public SecretAuthority Authority { get; } = new();
        internal bool CalledUnderLock { get; private set; }

        public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference,
            CancellationToken cancellationToken = default)
        {
            CalledUnderLock = gate.IsHeldByCurrentThread;
            return ValueTask.FromResult(SecretOutcome<SecretRead>.Success(new(SecretMaterial.FromText("synthetic"),
                new SecretObservation(reference, null, DateTimeOffset.UtcNow, SecretValidity.Valid))));
        }
    }

    private sealed class Client(Lock gate) : IAsyncDisposable
    {
        internal bool DisposedUnderLock { get; private set; }
        internal int Disposals { get; private set; }

        public ValueTask DisposeAsync()
        {
            DisposedUnderLock = gate.IsHeldByCurrentThread;
            Disposals++;
            return ValueTask.CompletedTask;
        }
    }
}
