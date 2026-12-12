namespace SecretKit.Internal;

internal sealed class AsyncOperationDrain
{
    private readonly Lock _gate = new();
    private readonly Count _root = new();

    internal Scope CreateScope()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_root.IsClosed, this);
            return new(this);
        }
    }

    internal IDisposable Enter() => Enter(null);

    private Lease Enter(Count? scope)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_root.IsClosed || scope?.IsClosed == true, this);
            var lease = new Lease(this, scope);
            _root.Add();
            scope?.Add();
            return lease;
        }
    }

    internal Task Close() => Close(_root);

    private Task Close(Count count)
    {
        lock (_gate) return count.Close();
    }

    internal sealed class Scope(AsyncOperationDrain owner)
    {
        private readonly Count _count = new();

        internal IDisposable Enter() => owner.Enter(_count);
        internal Task Close() => owner.Close(_count);
    }

    // Root and scope counts are always updated under the same owner's gate.
    private sealed class Count
    {
        private int _active;
        private TaskCompletionSource? _closed;

        internal bool IsClosed => _closed is not null;
        internal void Add() => _active++;

        internal void Release()
        {
            if (--_active == 0) _closed?.TrySetResult();
        }

        internal Task Close()
        {
            if (_closed is null)
            {
                _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
                if (_active == 0) _closed.SetResult();
            }
            return _closed.Task;
        }
    }

    private sealed class Lease(AsyncOperationDrain owner, Count? scope) : IDisposable
    {
        private AsyncOperationDrain? _owner = owner;

        public void Dispose()
        {
            AsyncOperationDrain? current = Interlocked.Exchange(location1: ref _owner, null);
            if (current is null) return;
            lock (current._gate)
            {
                scope?.Release();
                current._root.Release();
            }
        }
    }
}
