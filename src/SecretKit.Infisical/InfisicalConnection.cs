using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Dynamic;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Owns one local authority, transport and operation lifetime. The selected token source remains host-owned.</summary>
/// <remarks>The Free preview targets direct raw shared reads, folder inventory and selected static writes.
/// Additional native families are experimental. A connection grants no project access by itself.</remarks>
public sealed class InfisicalConnection : IAsyncDisposable
{
    private readonly IInfisicalTokenSource _tokens;
    private readonly InfisicalTransportBinding _binding;
    internal MutationReceiptIssuer Receipts { get; } = new();
    internal InfisicalRequestChannel Transport { get; }
    internal InfisicalOperationTiming Timing { get; }
    internal InfisicalOperationAdmission Admission { get; }
    internal TimeSpan ShutdownTimeout { get; }
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Lock _gate = new();
    private readonly AsyncOperationDrain _drain = new();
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

        _tokens = tokens;
        Timing = new(network.OperationTimeout, timeProvider ?? TimeProvider.System);
        ShutdownTimeout = network.ShutdownTimeout;
        _binding = new(origin, network, testHandler, ownsHandler);
        Transport = new(origin, _binding, requestLimit: network.MaximumRequestBytes, responseLimit: network.MaximumResponseBytes);
        Admission = new(_drain, () => IsClosed, _shutdown.Token);
        Dispatch = new(Transport, tokens, Receipts, Authority, Admission, Timing);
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
        new(Authority, new InfisicalSecretClient(this), new InfisicalInventoryClient(this), new(projectId, environment, folder));

    internal InfisicalDispatch Dispatch { get; }
    private bool IsClosed { get { lock (_gate) return _disposed; } }

    internal DynamicClientState CreateDynamicState(InfisicalDynamicClient facade, int maximumItems) =>
        new(facade, Admission.CreateScope(), Timing.Clock, ShutdownTimeout, maximumItems, Admission.Shutdown);

    internal DynamicWire CreateDynamicWire(InfisicalDynamicScope scope, DynamicClientState state) =>
        new(scope, state, Transport, _tokens, Timing.Clock);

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
            drained = _drain.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, ShutdownTimeout, Timing.Clock, _binding.Dispose, _retired);
        return new ValueTask(completion.Task);
    }

    /// <summary>Returns a fixed label without origin, identity or coordinates.</summary>
    public override string ToString() => "[InfisicalConnection]";
}
