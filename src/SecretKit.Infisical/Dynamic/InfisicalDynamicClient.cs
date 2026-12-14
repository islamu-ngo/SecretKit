using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Internal.Dynamic;

namespace SecretKit.Infisical;

/// <summary>
/// Explicit native lifecycle in one exact scope. Token source and injected handler remain host-owned.
/// Safe networking is the default; explicit host-controlled pipelines retain host policy.
/// No automatic leases, cleanup requests, persistence, fallback or background work.
/// </summary>
/// <remarks>Experimental. This family is outside the Infisical Free preview qualification scope.</remarks>
public sealed class InfisicalDynamicClient : IAsyncDisposable
{
    private readonly DynamicClientState _state;
    private readonly DynamicDefinitions _definitions;
    private readonly DynamicLeases _leases;
    private readonly DynamicSqlIssuance _sql;

    /// <summary>Borrows a connection for native lifecycle operations in the selected scope.</summary>
    public InfisicalDynamicClient(InfisicalConnection connection, InfisicalDynamicScope scope, int maximumItems = 128)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(scope);
        if (maximumItems is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(maximumItems));
        Scope = scope;
        _state = connection.CreateDynamicState(this, maximumItems);
        var wire = connection.CreateDynamicWire(scope, _state);
        var projection = new DynamicProjection(this, _state);
        _definitions = new(this, _state, wire, projection, connection.Timing);
        _leases = new(this, _state, wire, projection, connection.Timing);
        _sql = new(this, _state, wire, projection, connection.Timing);
    }

    /// <summary>The immutable host-selected scope used for request and response correlation.</summary>
    [JsonIgnore] public InfisicalDynamicScope Scope { get; }
    /// <summary>Creates a locally client-bound definition selector without inspecting or issuing anything.</summary>
    public InfisicalDynamicTarget Definition(string name) => new(this, DynamicDefinitionName.Require(name));

    /// <summary>Lists bounded validated definitions without issuing leases; malformed or duplicate entries are Invalid.</summary>
    public ValueTask<SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>> ListDefinitionsAsync(
        CancellationToken cancellationToken = default) =>
        _definitions.ListDefinitionsAsync(cancellationToken);

    /// <summary>Inspects a target owned by this exact client; mismatched scope or resource evidence is Invalid.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDefinition>> InspectDefinitionAsync(
        InfisicalDynamicTarget target, CancellationToken cancellationToken = default) =>
        _definitions.InspectDefinitionAsync(target, cancellationToken);

    /// <summary>Creates a typed definition with explicit TTL policy and caller-retained dispatch evidence.</summary>
    /// <remarks>The profile remains caller-owned. Unvalidated mutation responses are Unknown, not proof of rollback;
    /// cancellation propagates and the receipt remains available without automatic replay.</remarks>
    public ValueTask<SecretOutcome<InfisicalDynamicDefinition>> CreateDefinitionAsync(
        InfisicalDynamicTarget target, InfisicalDynamicProfile profile, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        NativeDynamicDefinitionOptions? options = null, CancellationToken cancellationToken = default) =>
        _definitions.CreateDefinitionAsync(target, profile, defaultTtl, maximumTtl, receipt, options, cancellationToken);

    /// <summary>Replaces TTL policy, including an explicit null maximum.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionPolicyAsync(
        InfisicalDynamicDefinition definition, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        CancellationToken cancellationToken = default) =>
        _definitions.UpdateDefinitionPolicyAsync(definition, defaultTtl, maximumTtl, receipt, cancellationToken);

    /// <summary>Applies an explicit native patch, validating returned identity and provider without guessing missing evidence.</summary>
    /// <remarks>The caller owns patch material and the receipt; uncertain mutation responses remain Unknown.</remarks>
    public ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionAsync(
        InfisicalDynamicDefinition definition, NativeDynamicDefinitionPatch patch,
        InfisicalDynamicMutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _definitions.UpdateDefinitionAsync(definition, patch, receipt, cancellationToken);

    /// <summary>Deletes the selected definition with explicit dispatch evidence; forced removal does not prove external revocation.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDeletion>> DeleteDefinitionAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default) =>
        _definitions.DeleteDefinitionAsync(definition, receipt, forceRecordRemoval, cancellationToken);

    /// <summary>Lists bounded lease metadata for this client's definition without acquiring credentials.</summary>
    public ValueTask<SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>> ListLeasesAsync(
        InfisicalDynamicDefinition definition, CancellationToken cancellationToken = default) =>
        _leases.ListLeasesAsync(definition, cancellationToken);

    /// <summary>Inspects a retained reference without issuance; validates exact lease and definition correspondence.</summary>
    public ValueTask<SecretOutcome<InfisicalLeaseObservation>> InspectLeaseAsync(
        InfisicalLeaseReference reference, CancellationToken cancellationToken = default) =>
        _leases.InspectLeaseAsync(reference, cancellationToken);

    /// <summary>
    /// Explicit issuance for the documented SQL database credential shape. Other material contracts
    /// are not guessed from the metadata's unspecified data field.
    /// </summary>
    public ValueTask<SecretOutcome<InfisicalDatabaseLease>> AcquireDatabaseAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default) =>
        _sql.AcquireDatabaseAsync(definition, receipt, ttl, cancellationToken);

    /// <summary>Explicit renewal uses returned expireAt, never a locally fabricated extension.</summary>
    public ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default) =>
        _leases.RenewAsync(lease, receipt, ttl, cancellationToken);

    /// <summary>Metadata-only renewal for any admitted definition; never acquires or returns credentials.</summary>
    public ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewLeaseAsync(
        InfisicalLeaseObservation previous, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default) =>
        _leases.RenewLeaseAsync(previous, receipt, ttl, cancellationToken);

    /// <summary>Remote cleanup is explicit; force removes the record without proving external revocation.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default) =>
        _leases.RevokeAsync(lease, receipt, forceRecordRemoval, cancellationToken);

    /// <summary>Explicit cleanup of an inspected or retained reference, including after local material disposal.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeLeaseAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default) =>
        _leases.RevokeLeaseAsync(reference, receipt, forceRecordRemoval, cancellationToken);

    internal bool ValidMutation(InfisicalDynamicTarget? target, InfisicalLeaseReference? lease,
        InfisicalDynamicMutationReceipt receipt, InfisicalDynamicOperation operation, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        token.ThrowIfCancellationRequested();
        return (target?.Owner ?? lease?.Definition.Target.Owner) == this && receipt.Matches(target, lease, operation);
    }

    /// <summary>Closes admission and shares one bounded drain result without revoking remote leases.</summary>
    /// <remarks>Timeout leaves owned cleanup pending until callbacks and work return. Borrowed resources
    /// remain host-owned; the caller must still perform explicit remote cleanup.</remarks>
    /// <exception cref="TimeoutException">The original shutdown bound elapsed before cleanup finished.</exception>
    public ValueTask DisposeAsync() => _state.DisposeAsync();

    /// <summary>Returns a fixed label without scope or identity.</summary>
    public override string ToString() => "[InfisicalDynamicClient]";
}
