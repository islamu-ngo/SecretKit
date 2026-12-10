using SecretKit.Telemetry.Internal;
using SecretKit.Core;

namespace SecretKit.Extensions.Configuration;

// One attempt owns the candidate until the publisher transfers it to a generation.
internal sealed class SnapshotCollector(int maximumBytes) : IDisposable
{
    private Dictionary<string, SecretRead?>? _entries = new(StringComparer.Ordinal);
    private int _bytes;
    internal SecretOutcome<long>? Failure { get; private set; }
    internal SecretRead? this[string key] => _entries![key];

    internal readonly record struct Delivery(SecretOutcome<SecretRead> Outcome, ConfigurationTermination Termination)
    {
        internal bool IsOptionalAbsence(SecretSelection selection) =>
            Outcome.Status == SecretStatus.Absent && selection.PresencePolicy == SecretPresencePolicy.Optional;
    }

    internal static async Task<Delivery> ReadAsync(SecretSelection selection, TimeProvider time,
        DiagnosticPublication.Scope diagnostics, CancellationToken token)
    {
        SecretOutcome<SecretRead> outcome;
        var termination = ConfigurationTermination.Completed;
        try
        {
            outcome = await ConfigurationDiagnostics.InvokeHostAsync(diagnostics,
                () => selection.Reader.ReadAsync(selection.Reference, token)).ConfigureAwait(false);
            if (outcome is null)
                outcome = SecretOutcome<SecretRead>.Failure(SecretStatus.Invalid,
                    reason: SecretFailureReason.InvalidResponse);
        }
        catch (Exception error)
        {
            // Caller/deadline precedence is applied by the collecting attempt.
            termination = error is OperationCanceledException
                ? ConfigurationTermination.DependencyCanceled : ConfigurationTermination.Faulted;
            outcome = SecretOutcome<SecretRead>.Failure(SecretStatus.Unavailable,
                reason: SecretFailureReason.TransportFailure);
        }
        if (outcome.IsSuccess)
        {
            SecretRead read = outcome.Value;
            try
            {
                if (!ReferenceEquals(read.Observation.Reference, selection.Reference))
                {
                    read.Dispose();
                    outcome = SecretOutcome<SecretRead>.Failure(SecretStatus.Invalid,
                        reason: SecretFailureReason.AuthorityMismatch);
                }
                else
                {
                    bool expired = read.Observation.Validity == SecretValidity.Expired ||
                        (read.Observation.Validity == SecretValidity.Valid &&
                            read.Observation.ExpiresAt is { } expiry && expiry <= time.GetUtcNow());
                    if (read.Observation.Validity != SecretValidity.Valid || expired)
                    {
                        read.Dispose();
                        outcome = SecretOutcome<SecretRead>.Failure(expired ? SecretStatus.Expired : SecretStatus.Invalid);
                    }
                }
            }
            catch
            {
                read.Dispose();
                throw;
            }
        }
        return new(outcome, termination);
    }

    internal void Reduce(SecretSelection selection, Delivery delivery, ConfigurationCollectionObservation observation,
        CancellationToken token)
    {
        if (!delivery.Outcome.IsSuccess)
        {
            if (delivery.IsOptionalAbsence(selection)) _entries!.Add(selection.ConsumerKey, null);
            else
            {
                Failure = delivery.Outcome.ConvertFailure<long>();
                observation.Termination = delivery.Termination;
            }
            return;
        }
        using SecretRead delivered = delivery.Outcome.Value;
        if (token.IsCancellationRequested) return;
        try
        {
            int bytes = delivered.Material.GetUtf8ByteCount();
            if (bytes > maximumBytes - _bytes)
            {
                Failure = SecretOutcome<long>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.CollectionLimitExceeded);
                return;
            }
            _entries!.Add(selection.ConsumerKey, new SecretRead(delivered.Material.Copy(), delivered.Observation));
            _bytes += bytes;
        }
        catch (Exception error) when (error is ArgumentException or ObjectDisposedException)
        {
            Failure = SecretOutcome<long>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.InvalidResponse);
        }
    }

    internal SecretSnapshotGeneration Transfer(long generation, DateTimeOffset started, DateTimeOffset completed)
    {
        var next = new SecretSnapshotGeneration(generation, _entries!, started, completed);
        _entries = null;
        return next;
    }

    public void Dispose()
    {
        if (_entries is null) return;
        foreach (var read in _entries.Values)
        {
            try { read?.Dispose(); }
            catch (Exception) { /* Continue releasing the remaining candidate entries. */ }
        }
        _entries = null;
    }
}
