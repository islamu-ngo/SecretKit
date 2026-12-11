using SecretKit.Extensions.Configuration.Internal.Generations;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration;

/// <summary>Pins an application client for operations through a bounded callback lifetime.</summary>
/// <typeparam name="TClient">The independently owned client type.</typeparam>
public sealed class SecretGenerationLease<TClient> : IAsyncDisposable where TClient : class, IAsyncDisposable
{
    private readonly Lock _gate = new();
    private SecretClientGeneration<TClient>? _generation;
    private readonly long _revision;
    private TaskCompletionSource? _disposal;

    internal SecretGenerationLease(SecretClientGeneration<TClient> generation)
    {
        _generation = generation;
        _revision = generation.Revision;
    }

    /// <summary>The local accepted revision pinned by this lease, not a remote snapshot version.</summary>
    public long Revision => _revision;

    /// <summary>Runs an operation while retaining a pin even if this lease is concurrently disposed.</summary>
    /// <remarks>
    /// The callback borrows the client and must not retain or dispose it. Cancellation and callback
    /// exceptions propagate; nonfatal client retirement failures expose only bounded diagnostics.
    /// Do not await coordinator disposal inside this callback, which still owns an operation pin.
    /// </remarks>
    public async ValueTask<TResult> ExecuteAsync<TResult>(
        Func<TClient, CancellationToken, ValueTask<TResult>> action, CancellationToken cancellationToken = default)
    {
        // No use event: only defer retirement triggered by the operation pin.
        using var diagnostics = ConfigurationDiagnostics.Hold();
        ArgumentNullException.ThrowIfNull(action);
        SecretClientGeneration<TClient> generation;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_generation is null, this);
            generation = _generation;
            generation.AddReference();
        }
        bool operationFailed = false;
        bool operationFatal = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (generation.Time.GetUtcNow() >= generation.Deadline)
                throw new InvalidOperationException("The consumer generation deadline has elapsed.");
            return await ConfigurationDiagnostics.InvokeHostAsync(diagnostics, () => action(generation.Client, cancellationToken)).ConfigureAwait(false);
        }
        catch (Exception error)
        {
            operationFailed = true;
            operationFatal = FatalException.Find(error) is not null;
            throw;
        }
        finally
        {
            try { await generation.ReleaseAsync(diagnostics).ConfigureAwait(false); }
            catch (Exception error) when (operationFailed && (operationFatal || FatalException.Find(error) is null))
            {
                // Retirement is latched for shutdown. Only the first fatal cause can
                // supersede the normal precedence of the operation over cleanup.
            }
        }
    }

    /// <summary>Releases this lease once; already running operations retain their own client pins.</summary>
    public async ValueTask DisposeAsync()
    {
        using var diagnostics = ConfigurationDiagnostics.Hold();
        SecretClientGeneration<TClient>? generation;
        TaskCompletionSource completion;
        bool ownsRelease;
        lock (_gate)
        {
            ownsRelease = _disposal is null;
            completion = _disposal ??= new(TaskCreationOptions.RunContinuationsAsynchronously);
            generation = _generation;
            _generation = null;
        }
        if (ownsRelease)
        {
            try
            {
                if (generation is not null) await generation.ReleaseAsync(diagnostics).ConfigureAwait(false);
                completion.TrySetResult();
            }
            catch (Exception error)
            {
                completion.TrySetException(FatalException.Find(error) ??
                    new InvalidOperationException("Application client retirement failed."));
            }
        }
        await completion.Task.ConfigureAwait(false);
    }
}
