using SecretKit.Core;

namespace SecretKit.Testing;

/// <summary>A test-only reader with explicit authority and independently owned read copies.</summary>
public class InMemorySecretReader : ISecretReader, IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<object, (SecretAddress Address, SecretMaterial Material)> _values = [];
    private readonly TimeProvider _clock;
    private SecretError? _failure;
    private bool _disposed;

    public InMemorySecretReader(TimeProvider? clock = null) => _clock = clock ?? TimeProvider.System;

    public SecretAuthority Authority { get; } = new();

    public SecretErrorCode? Failure
    {
        get { lock (_gate) return _failure?.Code; }
        set
        {
            SecretError? error = value is { } code ? new(code) : null;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _failure = error;
            }
        }
    }

    public void Set(SecretAddress address, SecretMaterial material)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(material);
        object key = SelectKey(address) ?? throw new ArgumentException("Unsupported address type.", nameof(address));
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            SecretMaterial copy = material.Copy();
            if (_values.Remove(key, out var previous)) previous.Material.Dispose();
            _values.Add(key, (address, copy));
        }
    }

    public bool Remove(SecretAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        object key = SelectKey(address) ?? throw new ArgumentException("Unsupported address type.", nameof(address));
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_values.Remove(key, out var value)) return false;
            value.Material.Dispose();
            return true;
        }
    }

    public ValueTask<SecretOutcome<SecretRead>> ReadAsync(SecretReference reference,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            SecretError? error = Find(reference, out SecretMaterial? value);
            return ValueTask.FromResult(error is null
                ? SecretOutcome<SecretRead>.Success(new(value!.Copy(), Observe(reference)))
                : SecretOutcome<SecretRead>.Failure(error));
        }
    }

    public ValueTask<SecretOutcome<SecretObservation>> InspectAsync(SecretReference reference,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            SecretError? error = Find(reference, out _);
            return ValueTask.FromResult(error is null
                ? SecretOutcome<SecretObservation>.Success(Observe(reference))
                : SecretOutcome<SecretObservation>.Failure(error));
        }
    }

    protected virtual object? SelectKey(SecretAddress address) => address;

    protected ValueTask<SecretOutcome<SecretInventory>> InspectCollection(SecretInventoryScope scope,
        Func<SecretAddress, bool> includes, int maximumItems, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!scope.BelongsTo(Authority))
                return ValueTask.FromResult(SecretOutcome<SecretInventory>.Failure(new(SecretErrorCode.AuthorityMismatch)));
            if (_failure is { } failure)
                return ValueTask.FromResult(SecretOutcome<SecretInventory>.Failure(failure));
            DateTimeOffset now = _clock.GetUtcNow();
            SecretObservation[] observations = _values.Values.Where(entry => includes(entry.Address))
                .Take(maximumItems + 1).Select(entry => Observe(new(Authority, entry.Address))).ToArray();
            return ValueTask.FromResult(SecretOutcome<SecretInventory>.Success(new(
                observations.Take(maximumItems), startedAt: now, completedAt: now, observations.Length <= maximumItems)));
        }
    }

    private SecretError? Find(SecretReference reference, out SecretMaterial? value)
    {
        value = null;
        if (!reference.BelongsTo(Authority)) return new(SecretErrorCode.AuthorityMismatch);
        if (SelectKey(reference.Address) is not { } key) return new(SecretErrorCode.Invalid);
        if (_failure is { } error) return error;
        if (!_values.TryGetValue(key, out var entry)) return new(SecretErrorCode.Absent);
        value = entry.Material;
        return null;
    }

    private SecretObservation Observe(SecretReference reference) =>
        new(reference, null, _clock.GetUtcNow(), SecretValidity.Valid);

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (var entry in _values.Values) entry.Material.Dispose();
            _values.Clear();
        }
    }
}
