using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicClientState : IAsyncDisposable
{
    private readonly InfisicalDynamicClient _facade;
    private readonly Lock _gate = new();
    private readonly Dictionary<(DynamicDefinitionId DefinitionId, DynamicLeaseId LeaseId), WeakReference<InfisicalLeaseLifecycle>> _leases = [];
    private readonly Dictionary<DynamicDefinitionId, WeakReference<InfisicalDefinitionLifecycle>> _definitions = [];
    private readonly CancellationTokenSource _shutdown;
    private readonly AsyncOperationDrain.Scope _operations;
    private Task? _disposeTask;
    private bool _disposed;

    internal DynamicClientState(InfisicalDynamicClient facade, AsyncOperationDrain.Scope operations,
        TimeProvider time, TimeSpan shutdownTimeout, int maximumItems, CancellationToken shutdown)
    {
        _facade = facade;
        _time = time;
        _shutdownTimeout = shutdownTimeout;
        MaximumItems = maximumItems;
        _operations = operations;
        _shutdown = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
    }

    private readonly TimeProvider _time;
    private readonly TimeSpan _shutdownTimeout;
    internal int MaximumItems { get; }
    internal CancellationToken Shutdown => _shutdown.Token;
    internal IDisposable Enter() => _operations.Enter();

    internal void PrepareSend()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, _facade);
            foreach (var key in _leases.Where(pair => !pair.Value.TryGetTarget(out _)).Select(pair => pair.Key).ToArray())
                _leases.Remove(key);
            foreach (var key in _definitions.Where(pair => !pair.Value.TryGetTarget(out _)).Select(pair => pair.Key).ToArray())
                _definitions.Remove(key);
        }
    }

    internal InfisicalDynamicDefinition ObserveDefinition(InfisicalDynamicTarget target, DynamicDefinitionId id,
        InfisicalDynamicProvider provider, InfisicalLeaseDuration ttl, InfisicalLeaseDuration? max, decimal version,
        string? status)
    {
        InfisicalDefinitionLifecycle? lifecycle;
        lock (_gate)
        {
            if (!_definitions.TryGetValue(id, out WeakReference<InfisicalDefinitionLifecycle>? weak) ||
                !weak.TryGetTarget(out lifecycle))
            {
                lifecycle = new(target.DefinitionName);
                if (!_disposed) _definitions[id] = new(lifecycle);
            }
        }
        return new(target, id, provider, defaultTtl: ttl, maximumTtl: max, version, status, lifecycle);
    }

    internal InfisicalLeaseReference ObserveLease(InfisicalDynamicDefinition definition, DynamicLeaseId id,
        DateTimeOffset created, DateTimeOffset expires, decimal version, string? status)
    {
        lock (_gate)
        {
            var key = (definition.DefinitionId, id);
            if (!_leases.TryGetValue(key, out WeakReference<InfisicalLeaseLifecycle>? weak) ||
                !weak.TryGetTarget(out InfisicalLeaseLifecycle? lifecycle))
            {
                lifecycle = new(definition.Lifecycle, _time, createdAt: created, expiresAt: expires, version, status);
                if (!_disposed) _leases[key] = new(lifecycle);
            }
            return new(definition, id, lifecycle);
        }
    }

    public ValueTask DisposeAsync()
    {
        TaskCompletionSource completion;
        Task drained;
        lock (_gate)
        {
            if (_disposeTask is not null)
            {
                return new(_disposeTask);
            }
            _disposed = true;
            _leases.Clear();
            _definitions.Clear();
            drained = _operations.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, _shutdownTimeout, _time);
        return new(completion.Task);
    }
}
