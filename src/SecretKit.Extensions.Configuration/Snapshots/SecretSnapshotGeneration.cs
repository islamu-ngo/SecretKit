using System.Diagnostics.CodeAnalysis;
using SecretKit.Core;
using SecretKit.Extensions.Configuration.Internal.Generations;

namespace SecretKit.Extensions.Configuration.Internal.Snapshots;

internal sealed class SecretSnapshotGeneration
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, SecretRead?> _entries;
    private readonly GenerationPins _pins = new();

    internal SecretSnapshotGeneration(long generation, Dictionary<string, SecretRead?> entries,
        DateTimeOffset startedAt, DateTimeOffset completedAt)
    {
        Generation = generation;
        _entries = entries;
        StartedAt = startedAt;
        CompletedAt = completedAt;
    }

    internal long Generation { get; }
    internal DateTimeOffset StartedAt { get; }
    internal DateTimeOffset CompletedAt { get; }
    internal int Count => _entries.Values.Count(read => read is not null);
    internal int SelectionCount => _entries.Count;

    // Only the loader's current-pointer lock can acquire a new reference.
    internal SecretSnapshotHandle Acquire()
    {
        lock (_gate)
        {
            _pins.Retain();
            return new SecretSnapshotHandle(this);
        }
    }

    internal void ValidateKey(string key)
    {
        if (!_entries.ContainsKey(key))
            throw new ArgumentException("Consumer key is not in this generation.");
    }

    internal SecretOutcome<SecretRead> ReadOutcome(string key)
    {
        lock (_gate)
        {
            ValidateKey(key);
            SecretRead? read = _entries[key];
            return read is null ? SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Absent)) :
                SecretOutcome<SecretRead>.Success(new SecretRead(read.Material.Copy(), read.Observation));
        }
    }

    internal bool TryGetObservation(string key, [NotNullWhen(true)] out SecretObservation? observation)
    {
        lock (_gate)
        {
            ValidateKey(key);
            observation = _entries[key]?.Observation;
            return observation is not null;
        }
    }

    internal void Release()
    {
        lock (_gate)
        {
            if (!_pins.ReleaseLast()) return;
            foreach (SecretRead? read in _entries.Values) read?.Dispose();
            _entries.Clear();
        }
    }
}
