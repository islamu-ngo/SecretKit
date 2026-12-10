using SecretKit.Core;

namespace SecretKit.Infisical;

/// <summary>Reusable native coordinates without a material cache or implicit identity selection.</summary>
public sealed class InfisicalSecretScope
{
    private readonly ISecretReader _reader;
    private readonly ISecretInventory _inventory;
    private readonly SecretAuthority _owner;
    private readonly InfisicalInventoryScope _scope;

    internal InfisicalSecretScope(SecretAuthority owner, ISecretReader reader, ISecretInventory inventory,
        string projectId, string environment, string folder = "/")
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(owner);
        if (!ReferenceEquals(reader.Authority, owner) || !ReferenceEquals(inventory.Authority, owner))
            throw new ArgumentException("Both capabilities must belong to the owning authority.");
        _reader = reader;
        _inventory = inventory;
        _owner = owner;
        _scope = new(owner, projectId, environment, folder);
    }

    /// <summary>Reads independently owned material; the caller disposes a successful read.</summary>
    public ValueTask<SecretOutcome<SecretRead>> ReadAsync(string key, CancellationToken cancellationToken = default) =>
        _reader.ReadAsync(Reference(key), cancellationToken);

    /// <summary>Reads a required secret or throws a coordinate-free classified failure.</summary>
    public ValueTask<SecretRead> GetSecretAsync(string key, CancellationToken cancellationToken = default) =>
        _reader.GetSecretAsync(Reference(key), cancellationToken);

    /// <summary>Finds value-free metadata in bounded direct-folder inventory without acquiring secret material.</summary>
    /// <remarks>An omitted item remains Unknown even in a complete visible list. This does not establish value-read permission.</remarks>
    /// <param name="key">The exact key to select.</param>
    /// <param name="maximumItems">The maximum number of items to scan, from 1 through 10,000.</param>
    /// <param name="cancellationToken">Cancels inspection.</param>
    /// <returns>The key outcome and completeness of the same successful scan, or a scan failure without metadata.</returns>
    public async ValueTask<SecretOutcome<InfisicalScopedInspection>> InspectAsync(string key, int maximumItems = 1000,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SecretReference reference = Reference(key);
        var selection = new InfisicalInventoryScope(_owner, _scope.ProjectId, _scope.Environment, _scope.Folder, maximumItems);
        SecretOutcome<SecretInventory> outcome = await _inventory.InspectAsync(selection, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (!outcome.IsSuccess)
            return outcome.ConvertFailure<InfisicalScopedInspection>();
        SecretObservation? selected = null;
        foreach (SecretObservation observation in outcome.Value.Items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!observation.Reference.BelongsTo(_owner) ||
                observation.Reference.Address is not InfisicalSecretAddress address ||
                address.ProjectId != _scope.ProjectId || address.Environment != _scope.Environment || address.Folder != _scope.Folder)
                return SecretOutcome<InfisicalScopedInspection>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
            if (address.Key == key)
                selected ??= new(reference, observation.Version, observation.ObservedAt, observation.Validity, observation.ExpiresAt);
        }
        var keyOutcome = selected is null
            ? SecretOutcome<SecretObservation>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.NotFoundOrInaccessible)
            : SecretOutcome<SecretObservation>.Success(selected);
        return SecretOutcome<InfisicalScopedInspection>.Success(new(keyOutcome, outcome.Value.IsComplete, maximumItems));
    }

    private SecretReference Reference(string key) => new(_owner,
        new InfisicalSecretAddress(_scope.ProjectId, _scope.Environment, _scope.Folder, key));

    /// <summary>Returns a fixed marker without coordinates or authority details.</summary>
    public override string ToString() => "[InfisicalSecretScope]";
}

/// <summary>Value-free selection and completeness from a single successful scoped inventory scan.</summary>
public sealed class InfisicalScopedInspection
{
    internal InfisicalScopedInspection(SecretOutcome<SecretObservation> selection, bool isComplete, int maximumItems)
    {
        Selection = selection;
        IsComplete = isComplete;
        MaximumItems = maximumItems;
    }

    /// <summary>The selected key's metadata, or Unknown if the scan did not observe the key.</summary>
    public SecretOutcome<SecretObservation> Selection { get; }
    /// <summary>Whether the selected folder scan was complete for the calling authority.</summary>
    public bool IsComplete { get; }
    /// <summary>The requested item limit applied to this scan.</summary>
    public int MaximumItems { get; }
}
