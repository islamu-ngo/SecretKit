using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Extensions.Configuration.Internal.Snapshots;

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
            selection.PresencePolicy == SecretPresencePolicy.Optional &&
            Outcome.Error?.Code == SecretErrorCode.Absent;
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
                outcome = SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.InvalidResponse));
        }
        catch (Exception error)
        {
            // Caller/deadline precedence is applied by the collecting attempt.
            termination = error is OperationCanceledException
                ? ConfigurationTermination.DependencyCanceled : ConfigurationTermination.Faulted;
            outcome = SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.TransportFailure));
        }
        if (outcome.IsSuccess) outcome = ValidateRead(outcome, selection, time);
        return new(outcome, termination);
    }

    private static SecretOutcome<SecretRead> ValidateRead(SecretOutcome<SecretRead> outcome,
        SecretSelection selection, TimeProvider time)
    {
        SecretRead read = outcome.Value;
        try
        {
            if (ObservationError(read, selection) is { } error) return Reject(error);
            if (read.Observation.ExpiresAt is { } expiry && expiry <= time.GetUtcNow())
                return Reject(SecretErrorCode.Expired);
            return outcome;
        }
        catch
        {
            // Until this validation succeeds, a clock failure still leaves the read in our custody.
            read.Dispose();
            throw;
        }

        SecretOutcome<SecretRead> Reject(SecretErrorCode code)
        {
            read.Dispose();
            return SecretOutcome<SecretRead>.Failure(new SecretError(code));
        }
    }

    internal static SecretErrorCode? ObservationError(SecretRead read, SecretSelection selection)
    {
        if (!ReferenceEquals(read.Observation.Reference, selection.Reference)) return SecretErrorCode.AuthorityMismatch;
        return read.Observation.Validity switch
        {
            SecretValidity.Valid => null,
            SecretValidity.Expired => SecretErrorCode.Expired,
            _ => SecretErrorCode.Invalid
        };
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
                Failure = SecretOutcome<long>.Failure(new SecretError(SecretErrorCode.CollectionLimitExceeded));
                return;
            }
            _entries!.Add(selection.ConsumerKey, new SecretRead(delivered.Material.Copy(), delivered.Observation));
            _bytes += bytes;
        }
        catch (Exception error) when (error is ArgumentException or ObjectDisposedException)
        {
            Failure = SecretOutcome<long>.Failure(new SecretError(SecretErrorCode.InvalidResponse));
        }
    }

    internal SecretSnapshotGeneration Transfer(long generation, DateTimeOffset started, DateTimeOffset completed)
    {
        var next = new SecretSnapshotGeneration(generation, _entries!, startedAt: started, completedAt: completed);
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
