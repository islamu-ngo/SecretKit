using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class ConnectionDrainTests
{
    [Test]
    public async Task RootWaitsForDirectAndScopedWorkWithoutClosingEachScope()
    {
        var root = new AsyncOperationDrain();
        var first = root.CreateScope();
        var second = root.CreateScope();
        using var direct = root.Enter();
        using var a = first.Enter();
        using var b = second.Enter();

        Task closed = root.Close();
        await Assert.That(root.Close()).IsSameReferenceAs(closed);
        await Assert.That(() => root.CreateScope()).Throws<ObjectDisposedException>();
        await Assert.That(() => root.Enter()).Throws<ObjectDisposedException>();
        await Assert.That(() => first.Enter()).Throws<ObjectDisposedException>();
        await Assert.That(() => second.Enter()).Throws<ObjectDisposedException>();
        direct.Dispose();
        a.Dispose();
        await Assert.That(closed.IsCompleted).IsFalse();
        b.Dispose();
        await Assert.That(closed.IsCompletedSuccessfully).IsTrue();
        await Assert.That(first.Close().IsCompletedSuccessfully).IsTrue();
    }

    [Test]
    public async Task ClosingOneScopeLeavesRootAndSiblingUsable()
    {
        var root = new AsyncOperationDrain();
        var scope = root.CreateScope();
        var sibling = root.CreateScope();
        using var first = scope.Enter();
        using var second = scope.Enter();
        Task closed = scope.Close();
        await Assert.That(scope.Close()).IsSameReferenceAs(closed);
        await Assert.That(() => scope.Enter()).Throws<ObjectDisposedException>();

        using var unrelated = sibling.Enter();
        using var direct = root.Enter();
        first.Dispose();
        first.Dispose();
        await Assert.That(closed.IsCompleted).IsFalse();
        second.Dispose();
        await Assert.That(closed.IsCompletedSuccessfully).IsTrue();
        using var next = sibling.Enter();
        Task all = root.Close();
        unrelated.Dispose();
        next.Dispose();
        await Assert.That(all.IsCompleted).IsFalse();
        direct.Dispose();
        await Assert.That(all.IsCompletedSuccessfully).IsTrue();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task RacingAdmissionIsEitherRejectedOrIncludedInClose(bool closeRoot)
    {
        var root = new AsyncOperationDrain();
        var scope = root.CreateScope();
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<IDisposable?> AdmitAsync()
        {
            await start.Task;
            try { return scope.Enter(); }
            catch (ObjectDisposedException) { return null; }
        }
        async Task<Task> CloseAsync()
        {
            await start.Task;
            return closeRoot ? root.Close() : scope.Close();
        }

        var entering = AdmitAsync();
        var closing = CloseAsync();
        start.SetResult();
        using var lease = await entering;
        Task closed = await closing;
        await Assert.That(closed.IsCompleted).IsEqualTo(lease is null);
        await Assert.That(() => scope.Enter()).Throws<ObjectDisposedException>();
        lease?.Dispose();
        await Assert.That(closed.IsCompletedSuccessfully).IsTrue();
    }
}
