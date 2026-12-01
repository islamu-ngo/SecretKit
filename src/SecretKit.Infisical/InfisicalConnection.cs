using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Owns one local authority, transport and operation lifetime. The selected token source remains host-owned.</summary>
public sealed class InfisicalConnection : IAsyncDisposable
{
    internal Uri Origin { get; }
    internal IInfisicalTokenSource Tokens { get; }
    internal MutationReceiptIssuer Receipts { get; } = new();
    internal RuntimeWire Wire { get; }
    internal InfisicalTransportBinding Binding { get; }
    internal TimeProvider Time { get; }
    internal int ResponseLimit { get; }
    internal int RequestLimit { get; }
    internal TimeSpan OperationTimeout { get; }
    internal TimeSpan ShutdownTimeout { get; }
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Lock _gate = new();
    internal AsyncOperationDrain Drain { get; } = new();
    private bool _disposed;
    private Task? _disposeTask;
    private readonly TaskCompletionSource<Exception?> _retired = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task<Exception?> Retirement => _retired.Task;
    internal InfisicalRuntimeSession? RuntimeOwner { private get; init; }

    /// <summary>Creates a fixed-origin client without acquiring credentials; token source and borrowed transport remain host-owned.</summary>
    public InfisicalConnection(Uri origin, IInfisicalTokenSource tokens,
        InfisicalNetworkOptions? network = null, TimeProvider? timeProvider = null)
        : this(origin, tokens, network ?? new InfisicalNetworkOptions(), timeProvider, null, true)
    {
    }

    internal InfisicalConnection(Uri origin, IInfisicalTokenSource tokens,
        InfisicalNetworkOptions network, TimeProvider? timeProvider, HttpMessageHandler? testHandler)
        : this(origin, tokens, network, timeProvider, testHandler, true)
    {
    }

    private InfisicalConnection(Uri origin, IInfisicalTokenSource tokens,
        InfisicalNetworkOptions network, TimeProvider? timeProvider, HttpMessageHandler? testHandler,
        bool ownsHandler)
    {
        ArgumentNullException.ThrowIfNull(origin);
        ArgumentNullException.ThrowIfNull(tokens);
        ArgumentNullException.ThrowIfNull(network);
        InfisicalTransportBinding.ValidateOrigin(origin, network);

        if (!TransferLimits.IsValidByteBudget(network.MaximumResponseBytes) ||
            !TransferLimits.IsValidTimeout(network.ShutdownTimeout))
        {
            throw new ArgumentException("Invalid response or shutdown budget.", nameof(network));
        }

        Origin = origin;
        Tokens = tokens;
        ResponseLimit = network.MaximumResponseBytes;
        RequestLimit = network.MaximumRequestBytes;
        OperationTimeout = network.OperationTimeout;
        ShutdownTimeout = network.ShutdownTimeout;
        Time = timeProvider ?? TimeProvider.System;
        Binding = new(origin, network, testHandler, ownsHandler);
        Wire = new(Binding.Client);
        Shutdown = _shutdown.Token;
        Dispatch = new(this);
    }

    /// <summary>Exact local authority used to bind references; it grants no provider permissions.</summary>
    public SecretAuthority Authority { get; } = new();

    /// <summary>Creates read-only local evidence for a mutation owned by this client; performs no I/O.</summary>
    /// <param name="target">The exact reference retained for the mutation.</param>
    /// <returns>Caller-held evidence that only this client can advance.</returns>
    /// <exception cref="ArgumentException">The target belongs to another client or provider.</exception>
    /// <remarks>This receipt grants no provider permission and is not a remote idempotency key.</remarks>
    public MutationReceipt CreateReceipt(SecretReference target)
    {
        ArgumentNullException.ThrowIfNull(target);
        lock (_gate) ObjectDisposedException.ThrowIf(_disposed, this);
        if (!target.BelongsTo(Authority) || target.Address is not (InfisicalSecretAddress or InfisicalNativeAddress))
            throw new ArgumentException("The mutation target must belong to this client.", nameof(target));
        return Receipts.Create(target);
    }

    /// <summary>Binds read and inventory access to reusable coordinates without performing I/O.</summary>
    public InfisicalSecretScope CreateScope(string projectId, string environment, string folder = "/") =>
        new(new InfisicalSecretClient(this), new InfisicalInventoryClient(this), projectId, environment, folder);

    internal InfisicalDispatch Dispatch { get; }
    internal CancellationToken Shutdown { get; }
    internal bool IsClosed { get { lock (_gate) return _disposed; } }

    internal void ThrowIfDisposed(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate) ObjectDisposedException.ThrowIf(_disposed, this);
    }

    /// <summary>Stops admission and shares one bounded shutdown result across callers.</summary>
    /// <remarks>Timeout may leave retained cleanup pending until callbacks and active operations finish.
    /// For a runtime-owned connection, disposal joins the runtime's aggregate retirement.
    /// Borrowed transports and token sources are not disposed; remote effects are not rolled back.</remarks>
    /// <exception cref="TimeoutException">The original shutdown deadline elapsed; eventual cleanup remains owned.</exception>
    public ValueTask DisposeAsync() => RuntimeOwner is { } runtime ? new(runtime.StopAsync()) : StopConnectionAsync();

    internal ValueTask StopConnectionAsync()
    {
        TaskCompletionSource completion;
        Task drained;
        lock (_gate)
        {
            if (_disposeTask is not null)
            {
                return new ValueTask(_disposeTask);
            }

            _disposed = true;
            drained = Drain.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, ShutdownTimeout, Time, Binding.Dispose, _retired);
        return new ValueTask(completion.Task);
    }

    /// <summary>Returns a fixed label without origin, identity or coordinates.</summary>
    public override string ToString() => "[InfisicalConnection]";
}
