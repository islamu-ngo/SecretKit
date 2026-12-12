using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration.Internal.Snapshots;

internal sealed class SnapshotRefreshScheduler(SecretSelection[] selections, SecretCollectionOptions options, TimeProvider time)
{
    private static readonly TimeSpan DrainGrace = TimeSpan.FromMilliseconds(100);
    // One active attempt; waiting refreshes never start provider work on their own.
    private readonly Channel<byte> _admission = Channel.CreateBounded<byte>(1);
    private Task _settlement = Task.CompletedTask;

    internal async ValueTask<SecretOutcome<long>> RefreshAsync(SnapshotPublisher publisher,
        ConfigurationCollectionObservation observation, DiagnosticPublication.Scope diagnostics, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _admission.Writer.WriteAsync(0, cancellationToken).ConfigureAwait(false);
        try
        {
            publisher.CheckOpen();
            if (!_settlement.IsCompleted)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return publisher.CapacityRejected();
            }
            return await CollectAsync(publisher, observation, diagnostics, cancellationToken).ConfigureAwait(false);
        }
        finally { _admission.Reader.TryRead(out _); }
    }

    private async ValueTask<SecretOutcome<long>> CollectAsync(SnapshotPublisher publisher,
        ConfigurationCollectionObservation observation, DiagnosticPublication.Scope diagnostics, CancellationToken caller)
    {
        var started = time.GetUtcNow();
        var deadline = new CancellationTokenSource(options.CollectionTimeout, time);
        var collection = CancellationTokenSource.CreateLinkedTokenSource(token1: caller, token2: deadline.Token);
        using var candidate = new SnapshotCollector(options.MaximumMaterialBytes);
        var window = new ReadWindow(options.MaximumConcurrency, time, diagnostics, collection.Token);
        try
        {
            await ReduceAndSettleAsync(publisher, window, candidate, observation, collection.Token).ConfigureAwait(false);
            return publisher.Complete(candidate, started, observation, caller, deadline: deadline.Token);
        }
        catch (OperationCanceledException) when (caller.IsCancellationRequested)
        {
            publisher.Canceled(started);
            throw;
        }
        finally { _settlement = ReleaseAfterSettlementAsync(_settlement, collection, deadline); }
    }

    private async Task ReduceAndSettleAsync(SnapshotPublisher publisher, ReadWindow window, SnapshotCollector candidate,
        ConfigurationCollectionObservation observation, CancellationToken collection)
    {
        bool reductionFailed = false;
        Exception? reductionFatal = null;
        try
        {
            publisher.CheckOpen();
            await window.ReduceAsync(selections, candidate, observation).ConfigureAwait(false);
        }
        catch (Exception error)
        {
            reductionFailed = true;
            reductionFatal = FatalException.Find(error);
            if (reductionFatal is not null) ExceptionDispatchInfo.Throw(reductionFatal);
            throw;
        }
        finally
        {
            // Only unreduced slots go to settlement. One grace covers the entire window.
            _settlement = window.SettleAsync();
            if (!_settlement.IsCompleted)
            {
                try { await _settlement.WaitAsync(DrainGrace, time, CancellationToken.None).ConfigureAwait(false); }
                catch (Exception error) when (FatalException.Find(error) is { } fatal)
                {
                    // Outstanding deliveries stay owned by settlement, even if the grace timer fails.
                    if (reductionFatal is null) ExceptionDispatchInfo.Throw(fatal);
                }
                catch (TimeoutException) { /* Keep admission reserved until the last cleanup. */ }
                catch (Exception) when (reductionFailed || candidate.Failure is not null || collection.IsCancellationRequested)
                {
                    // Failed grace setup cannot replace the selected operation failure.
                    // The existing settlement still owns outstanding deliveries.
                }
            }
        }
    }

    private static async Task ReleaseAfterSettlementAsync(Task settlement, CancellationTokenSource collection,
        CancellationTokenSource deadline)
    {
        await settlement.ConfigureAwait(false);
        collection.Dispose();
        deadline.Dispose();
    }

    private sealed class ReadWindow(int concurrency, TimeProvider time, DiagnosticPublication.Scope diagnostics, CancellationToken token)
    {
        private readonly Task<SnapshotCollector.Delivery>?[] _slots = new Task<SnapshotCollector.Delivery>?[concurrency];
        private int _terminal;

        internal async Task ReduceAsync(SecretSelection[] selections, SnapshotCollector collector,
            ConfigurationCollectionObservation observation)
        {
            int admitted = 0;
            while (admitted < selections.Length && admitted < _slots.Length && CanAdmit)
            {
                _slots[admitted] = ReadAsync(selections[admitted]);
                admitted++;
            }
            for (int reduced = 0; reduced < admitted; reduced++)
            {
                int slot = reduced % _slots.Length;
                SnapshotCollector.Delivery delivery;
                try { delivery = await _slots[slot]!.WaitAsync(token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
                _slots[slot] = null;
                collector.Reduce(selections[reduced], delivery, observation, token);
                if (collector.Failure is not null || token.IsCancellationRequested) break;
                if (admitted < selections.Length && CanAdmit)
                {
                    _slots[slot] = ReadAsync(selections[admitted]);
                    admitted++;
                }
            }
        }

        private bool CanAdmit => Volatile.Read(ref _terminal) == 0 && !token.IsCancellationRequested;

        private async Task<SnapshotCollector.Delivery> ReadAsync(SecretSelection selection)
        {
            var delivery = await SnapshotCollector.ReadAsync(selection, time, diagnostics, token).ConfigureAwait(false);
            if (!delivery.Outcome.IsSuccess && !delivery.IsOptionalAbsence(selection)) Interlocked.Exchange(location1: ref _terminal, value: 1);
            return delivery;
        }

        internal Task SettleAsync() => Task.WhenAll(_slots.OfType<Task<SnapshotCollector.Delivery>>().Select(DisposeDeliveryAsync));

        private static async Task DisposeDeliveryAsync(Task<SnapshotCollector.Delivery> slot)
        {
            try
            {
                var delivery = await slot.ConfigureAwait(false);
                if (delivery.Outcome.IsSuccess) delivery.Outcome.Value.Dispose();
            }
            catch (Exception) { /* Observe a late fault; it cannot replace the primary failure. */ }
        }
    }
}
