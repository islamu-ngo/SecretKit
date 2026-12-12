namespace SecretKit.Infisical.Tests;

public sealed class RuntimeTransportOwnershipTests
{
    [Test]
    public async Task TransferredOwnerCanReenterAndCannotBlockStopAdmission()
    {
        var gate = new Lock();
        var owner = new TransportOwner(gate);
        var runtime = InfisicalRuntimeSession.CreateDeferred(new()
        {
            Origin = new("https://selected.test"),
            ClientId = "client",
            ProjectId = "project"
        }, _ => throw new InvalidOperationException("Authentication must not start."), owner);
        owner.Runtime = runtime;

        Task stopping;
        lock (gate) stopping = runtime.StopAsync();
        try
        {
            await owner.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.That(stopping.IsCompleted).IsFalse();
            await Assert.That(runtime.StopAsync()).IsSameReferenceAs(stopping);
            await Assert.That(owner.ReentrantStop!).IsSameReferenceAs(stopping);
            await Assert.That(owner.DisposedUnderLock).IsFalse();
        }
        finally { owner.Release.TrySetResult(); }
        await stopping.WaitAsync(TimeSpan.FromSeconds(5));
        await runtime.DisposeAsync();
        await Assert.That(owner.Disposals).IsEqualTo(1);
    }

    private sealed class TransportOwner(Lock gate) : IDisposable
    {
        internal InfisicalRuntimeSession Runtime { private get; set; } = null!;
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool DisposedUnderLock { get; private set; }
        internal Task? ReentrantStop { get; private set; }
        internal int Disposals { get; private set; }

        public void Dispose()
        {
            Disposals++;
            DisposedUnderLock = gate.IsHeldByCurrentThread;
            ReentrantStop = Runtime.StopAsync();
            Entered.TrySetResult();
            Release.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        }
    }
}
