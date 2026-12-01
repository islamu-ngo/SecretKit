using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>
/// Explicit native lifecycle in one exact scope. Token source and injected handler remain host-owned.
/// Safe networking is the default; explicit host-controlled pipelines retain host policy.
/// No automatic leases, cleanup requests, persistence, fallback or background work.
/// </summary>
public sealed class InfisicalDynamicClient : IAsyncDisposable
{
    private const int MaximumSchemaMembers = 1024;
    private const string DefinitionPath = "/api/v1/dynamic-secrets";
    private const string LeasePath = DefinitionPath + "/leases";
    private readonly InfisicalConnection _connection;
    private readonly int _maximumItems;
    private readonly Lock _gate = new();
    private readonly Dictionary<(Guid DefinitionId, Guid LeaseId), WeakReference<InfisicalLeaseLifecycle>> _leases = [];
    private readonly Dictionary<Guid, WeakReference<InfisicalDefinitionLifecycle>> _definitions = [];
    private readonly CancellationTokenSource _shutdown;
    private readonly AsyncOperationDrain.Scope _operations;
    private Task? _disposeTask;
    private bool _disposed;

    /// <summary>Borrows a connection for native lifecycle operations in the selected scope.</summary>
    public InfisicalDynamicClient(InfisicalConnection connection, InfisicalDynamicScope scope, int maximumItems = 128)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(scope);
        if (maximumItems is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(maximumItems));
        Scope = scope;
        _maximumItems = maximumItems;
        _connection = connection;
        _operations = connection.Drain.CreateScope();
        _shutdown = CancellationTokenSource.CreateLinkedTokenSource(connection.Shutdown);
    }

    /// <summary>The immutable host-selected scope used for request and response correlation.</summary>
    [JsonIgnore] public InfisicalDynamicScope Scope { get; }
    /// <summary>Creates a locally client-bound definition selector without inspecting or issuing anything.</summary>
    public InfisicalDynamicTarget Definition(string name) => new(this, name);

    /// <summary>Lists bounded validated definitions without issuing leases; malformed or duplicate entries are Invalid.</summary>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>> ListDefinitionsAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: _shutdown.Token, caller: cancellationToken)
            .ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>> ExecuteAsync(OperationBudget budget)
        {
            var response = await SendTypedAsync(
                ReadIntent(DefinitionPath),
                _ => RuntimeWire.ListDynamicSecrets(Scope.ProjectSlug, Scope.Path, Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.ListDynamicSecretsResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalNativeList<InfisicalDynamicDefinition>>();
            }
            if (response.Value.DynamicSecrets is not { } items || items.Length > _maximumItems)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Failure(SecretStatus.Invalid);
            }
            var definitions = new List<InfisicalDynamicDefinition>();
            var ids = new HashSet<Guid>();
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in items)
            {
                budget.Check();
                var definition = item is null ? null : ProjectDefinition(item);
                if (definition is null || !ids.Add(definition.Id) || !names.Add(definition.Target.Name))
                {
                    return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Failure(SecretStatus.Invalid);
                }
                definitions.Add(definition);
            }
            return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Success(new(definitions, true));
        }
    }

    private InfisicalDynamicDefinition? ProjectDefinition(DynamicDefinitionWireRow row,
        InfisicalDynamicTarget? target = null, Guid? expectedId = null)
    {
        if ((target is null ? !ValidName(row.Name) : row.Name != target.Name) ||
            !Guid.TryParse(row.Id, out Guid id) || id == Guid.Empty || (expectedId is not null && id != expectedId) ||
            !Guid.TryParse(row.FolderId, out Guid folder) || folder != Scope.FolderId ||
            InfisicalDynamicProfile.ProviderFor(row.Type) is not { } provider ||
            InfisicalLeaseDuration.Parse(row.DefaultTtl) is not { } ttl ||
            row.Version < 0 || !DefinitionDate(row.CreatedAt, out _) || !DefinitionDate(row.UpdatedAt, out _))
            return null;

        var max = InfisicalLeaseDuration.Parse(row.MaxTtl);
        if (row.MaxTtl is not null && max is null || max?.Duration < ttl.Duration)
            return null;

        return ObserveDefinition(target ?? Definition(row.Name), id, provider, ttl, max, row.Version, row.Status);
    }

    /// <summary>Inspects a target owned by this exact client; mismatched scope or resource evidence is Invalid.</summary>
    public async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> InspectDefinitionAsync(
        InfisicalDynamicTarget target, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(target);
            budget.Check();
            if (target.Owner != this)
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
            }
            var response = await SendTypedAsync(
                ReadIntent(DefinitionPath + "/" + Uri.EscapeDataString(target.Name)),
                _ => RuntimeWire.GetDynamicSecret(target.Name, Scope.ProjectSlug, Scope.Path, Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.GetDynamicSecretResult).ConfigureAwait(false);
            return DefinitionResult(response, static wire => wire.DynamicSecret, target, null, null);
        }
    }

    /// <summary>Creates a typed definition with explicit TTL policy and caller-retained dispatch evidence.</summary>
    /// <remarks>The profile remains caller-owned. Unvalidated mutation responses are Unknown, not proof of rollback;
    /// cancellation propagates and the receipt remains available without automatic replay.</remarks>
    public async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> CreateDefinitionAsync(
        InfisicalDynamicTarget target, InfisicalDynamicProfile profile, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        NativeDynamicDefinitionOptions? options = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
            InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(profile);
            ArgumentNullException.ThrowIfNull(defaultTtl);
            if (!ValidMutation(target, null, receipt, InfisicalDynamicOperation.CreateDefinition, budget.Token) ||
                maximumTtl?.Duration < defaultTtl.Duration)
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(SecretStatus.Invalid, reason: target?.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            Func<int, byte[]> body = Body(writer =>
            {
                writer.WriteString("name", target.Name);
                writer.WriteString("defaultTTL", defaultTtl.Wire);
                if (maximumTtl is not null)
                {
                    writer.WriteString("maxTTL", maximumTtl.Wire);
                }
                writer.WriteStartObject("provider");
                writer.WriteString("type", profile.WireType);
                writer.WriteStartObject("inputs");
                profile.WriteInputs(writer);
                writer.WriteEndObject();
                writer.WriteEndObject();
                options?.Write(writer);
            });
            var response = await SendTypedAsync(
                new(HttpMethod.Post, DefinitionPath),
                content => RuntimeWire.CreateDynamicSecret(content!),
                body, receipt, budget, DynamicDefinitionWireContext.Default.CreateDynamicSecretResult).ConfigureAwait(false);
            return DefinitionResult(response, static wire => wire.DynamicSecret, target, null, receipt, profile.Provider);
        }
    }

    /// <summary>Replaces TTL policy, including an explicit null maximum.</summary>
    public async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionPolicyAsync(
        InfisicalDynamicDefinition definition, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentNullException.ThrowIfNull(defaultTtl);
        return await UpdateDefinitionAsync(definition, new NativeDynamicDefinitionPatch(defaultTtl, maximumTtl,
            clearMaximumTtl: maximumTtl is null), receipt, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies an explicit native patch, validating returned identity and provider without guessing missing evidence.</summary>
    /// <remarks>The caller owns patch material and the receipt; uncertain mutation responses remain Unknown.</remarks>
    public async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionAsync(
        InfisicalDynamicDefinition definition, NativeDynamicDefinitionPatch patch,
        InfisicalDynamicMutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        bool exclusive = false;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (admitted is not null)
            {
                if (exclusive) admitted.EndExclusive(receipt, patch.NewName, false);
                else admitted.EndChild();
            }
        }

        async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            ArgumentNullException.ThrowIfNull(patch);
            if (!ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.UpdateDefinition, budget.Token) ||
                (patch.Inputs is not null && patch.Inputs.Provider != definition.Provider) ||
                (!patch.ClearMaximumTtl &&
                    (patch.MaximumTtl ?? definition.MaximumTtl)?.Duration < (patch.DefaultTtl ?? definition.DefaultTtl).Duration))
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(SecretStatus.Invalid, reason: definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            exclusive = patch.NewName is not null;
            SecretStatus admission = definition.Lifecycle.Begin(definition.Target.Name, exclusive);
            if (admission != SecretStatus.Success)
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(admission);
            admitted = definition.Lifecycle;
            Func<int, byte[]> body = Body(writer =>
            {
                writer.WriteStartObject("data");
                patch.Write(writer);
                writer.WriteEndObject();
            });
            var response = await SendTypedAsync(
                new(HttpMethod.Patch, DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name)),
                content => RuntimeWire.UpdateDynamicSecret(definition.Target.Name, content!),
                body, receipt, budget, DynamicDefinitionWireContext.Default.UpdateDynamicSecretResult).ConfigureAwait(false);
            InfisicalDynamicTarget returnedTarget = patch.NewName is null ? definition.Target : Definition(patch.NewName);
            return DefinitionResult(response, static wire => wire.DynamicSecret, returnedTarget, definition.Id, receipt, definition.Provider);
        }
    }

    /// <summary>Deletes the selected definition with explicit dispatch evidence; forced removal does not prove external revocation.</summary>
    public async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> DeleteDefinitionAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);
        }
        finally { admitted?.EndExclusive(receipt, null, true); }

        async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            if (!ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.DeleteDefinition, budget.Token))
            {
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(SecretStatus.Invalid, reason: definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            SecretStatus admission = definition.Lifecycle.Begin(definition.Target.Name, true);
            if (admission != SecretStatus.Success)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(admission);
            admitted = definition.Lifecycle;
            var response = await SendTypedAsync(
                new(HttpMethod.Delete, DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name)),
                content => RuntimeWire.DeleteDynamicSecret(definition.Target.Name, content!),
                Body(writer => writer.WriteBoolean("isForced", forceRecordRemoval)), receipt,
                budget, DynamicDefinitionWireContext.Default.DeleteDynamicSecretResult).ConfigureAwait(false);
            SecretOutcome<InfisicalDynamicDefinition> result =
                DefinitionResult(response, static wire => wire.DynamicSecret, definition.Target, definition.Id, receipt, definition.Provider);
            return result.IsSuccess
                ? SecretOutcome<InfisicalDynamicDeletion>.Success(new(forceRecordRemoval, result.Value.Status))
                : result.ConvertFailure<InfisicalDynamicDeletion>();
        }
    }

    /// <summary>Lists bounded lease metadata for this client's definition without acquiring credentials.</summary>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>> ListLeasesAsync(
        InfisicalDynamicDefinition definition, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            budget.Check();
            if (definition.Target.Owner != this)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(SecretStatus.Invalid, reason: definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            var response = await SendTypedAsync(
                ReadIntent(DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name) + "/leases"),
                _ => RuntimeWire.ListDynamicSecretLeases(definition.Target.Name, Scope.ProjectSlug, Scope.Path, Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.ListDynamicSecretLeasesResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalNativeList<InfisicalLeaseObservation>>();
            }
            if (response.Value.Leases is not { } items || items.Length > _maximumItems)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(SecretStatus.Invalid);
            }
            var observations = new List<InfisicalLeaseObservation>();
            var ids = new HashSet<Guid>();
            foreach (var item in items)
            {
                budget.Check();
                if (item is null || !TryLease(item, definition, null, out InfisicalLeaseObservation? observation) ||
                    !ids.Add(observation!.Reference.Id))
                {
                    return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(SecretStatus.Invalid);
                }
                observations.Add(observation);
            }
            foreach (InfisicalLeaseObservation observation in observations)
                observation.Reference.Lifecycle.ObserveRead(observation);
            return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Success(new(observations, true));
        }
    }

    /// <summary>Inspects a retained reference without issuance; validates exact lease and definition correspondence.</summary>
    public async ValueTask<SecretOutcome<InfisicalLeaseObservation>> InspectLeaseAsync(
        InfisicalLeaseReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalLeaseObservation>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(reference);
            budget.Check();
            if (reference.Definition.Target.Owner != this)
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(SecretStatus.Invalid, reason: reference.Definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            var response = await SendTypedAsync(
                ReadIntent(LeasePath + "/" + reference.Id.ToString("D")),
                _ => RuntimeWire.GetDynamicSecretLease(reference.Id.ToString("D"), Scope.ProjectSlug, Scope.Path, Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.GetDynamicSecretLeaseResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalLeaseObservation>();
            }
            if (response.Value.Lease is not { } lease ||
                ProjectDefinition(lease.DynamicSecret, reference.Definition.Target, reference.Definition.Id) is null ||
                !TryLease(lease, reference.Definition, reference, out InfisicalLeaseObservation? observation))
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(SecretStatus.Invalid);
            }
            observation!.Reference.Lifecycle.ObserveRead(observation);
            return SecretOutcome<InfisicalLeaseObservation>.Success(observation);
        }
    }

    /// <summary>
    /// Explicit issuance for the documented SQL database credential shape. Other material contracts
    /// are not guessed from the metadata's unspecified data field.
    /// </summary>
    public async ValueTask<SecretOutcome<InfisicalDatabaseLease>> AcquireDatabaseAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        InfisicalDatabaseLease? unpublished = null;
        try
        {
            var result = await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);
            if (result.IsSuccess) unpublished = null;
            return result;
        }
        finally
        {
            unpublished?.Dispose();
            admitted?.EndChild();
        }

        async ValueTask<SecretOutcome<InfisicalDatabaseLease>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            if (!ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.Acquire, budget.Token))
            {
                return SecretOutcome<InfisicalDatabaseLease>.Failure(SecretStatus.Invalid, reason: definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            if (definition.Provider != InfisicalDynamicProvider.SqlDatabase)
            {
                return SecretOutcome<InfisicalDatabaseLease>.Failure(SecretStatus.ContractNotEstablished);
            }
            if (definition.MaximumTtl is { } maximum && (ttl ?? definition.DefaultTtl).Duration > maximum.Duration)
            {
                return SecretOutcome<InfisicalDatabaseLease>.Failure(SecretStatus.Invalid);
            }
            SecretStatus admission = definition.Lifecycle.Begin(definition.Target.Name, false);
            if (admission != SecretStatus.Success)
                return SecretOutcome<InfisicalDatabaseLease>.Failure(admission);
            admitted = definition.Lifecycle;
            using var custody = new WireMaterialScope(32);
            var response = await SendTypedAsync(
                new(HttpMethod.Post, LeasePath),
                content => RuntimeWire.CreateDynamicSecretLease(content!),
                Body(writer =>
                {
                    writer.WriteString("dynamicSecretName", definition.Target.Name);
                    if (ttl is not null)
                    {
                        writer.WriteString("ttl", ttl.Wire);
                    }
                }), receipt, budget, DynamicDefinitionWireContext.WithCustody(custody).CreateDynamicSecretLeaseResult)
                .ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalDatabaseLease>();
            }
            var wire = response.Value;
            if (wire.DynamicSecret is not { } returned ||
                ProjectDefinition(returned, definition.Target, definition.Id) is not { } current ||
                current.Provider != definition.Provider ||
                wire.Lease is not { } lease ||
                !TryLease(lease, current, null, out InfisicalLeaseObservation? observation) ||
                wire.Data is not { } data ||
                observation!.ExpiresAt <= _connection.Time.GetUtcNow())
            {
                return SecretOutcome<InfisicalDatabaseLease>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.InvalidResponse);
            }
            observation.Reference.Lifecycle.ObserveRead(observation);
            receipt.Record(DispatchEvidence.Applied);
            unpublished = new(observation, data.Username, data.Password);
            custody.Transfer();
            return SecretOutcome<InfisicalDatabaseLease>.Success(unpublished);
        }
    }

    /// <summary>Explicit renewal uses returned expireAt, never a locally fabricated extension.</summary>
    public ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        return RenewObservedAsync(lease.Reference, receipt, ttl, lease, cancellationToken);
    }

    /// <summary>Metadata-only renewal for any admitted definition; never acquires or returns credentials.</summary>
    public ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewLeaseAsync(
        InfisicalLeaseObservation previous, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(previous);
        return RenewObservedAsync(previous.Reference, receipt, ttl, null, cancellationToken);
    }

    private async ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewObservedAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl, InfisicalDatabaseLease? materialOwner, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);
        }
        finally { admitted?.EndChild(); }

        async ValueTask<SecretOutcome<InfisicalLeaseObservation>> ExecuteAsync(OperationBudget budget)
        {
            if (!ValidMutation(null, reference, receipt, InfisicalDynamicOperation.Renew, budget.Token))
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(SecretStatus.Invalid, reason: reference.Definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            InfisicalLeaseLifecycle lifecycle = reference.Lifecycle;
            DateTimeOffset now = _connection.Time.GetUtcNow();
            (DateTimeOffset CreatedAt, decimal Version) baseline;
            lock (lifecycle.Parent.Gate)
                lock (lifecycle.Gate)
                {
                    if (materialOwner?.IsDisposed == true)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(SecretStatus.Invalid);
                    SecretStatus parentAdmission = lifecycle.Parent.Begin(null, false);
                    if (parentAdmission != SecretStatus.Success)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(parentAdmission);
                    admitted = lifecycle.Parent;
                    SecretStatus admission = lifecycle.BeginMutation(true, now, out baseline);
                    if (admission != SecretStatus.Success)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(admission);
                }
            try
            {
                var response = await SendTypedAsync(
                    new(HttpMethod.Post, LeasePath + "/" + reference.Id.ToString("D") + "/renew"),
                    content => RuntimeWire.RenewDynamicSecretLease(reference.Id.ToString("D"), content!),
                    Body(writer =>
                    {
                        if (ttl is not null)
                        {
                            writer.WriteString("ttl", ttl.Wire);
                        }
                    }), receipt, budget, DynamicDefinitionWireContext.Default.RenewDynamicSecretLeaseResult).ConfigureAwait(false);
                if (!response.IsSuccess)
                {
                    return response.ConvertFailure<InfisicalLeaseObservation>();
                }
                if (response.Value.Lease is not { } returned ||
                    !TryLease(returned, reference.Definition, reference, out InfisicalLeaseObservation? observation) ||
                    observation!.ExpiresAt <= _connection.Time.GetUtcNow() ||
                    !lifecycle.ApplyRenewal(observation, baseline, receipt))
                {
                    return SecretOutcome<InfisicalLeaseObservation>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.InvalidResponse);
                }
                return SecretOutcome<InfisicalLeaseObservation>.Success(observation);
            }
            finally
            {
                lifecycle.FinishMutation(receipt, false);
            }
        }
    }

    /// <summary>Remote cleanup is explicit; force removes the record without proving external revocation.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        return RevokeReferenceAsync(lease.Reference, receipt, forceRecordRemoval, cancellationToken);
    }

    /// <summary>Explicit cleanup of an inspected or retained reference, including after local material disposal.</summary>
    public ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeLeaseAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        return RevokeReferenceAsync(reference, receipt, forceRecordRemoval, cancellationToken);
    }

    private async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeReferenceAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deferred = InfisicalDiagnostics.Defer();
        using var operationLease = _operations.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(_connection.OperationTimeout, _connection.Time,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: _shutdown.Token, caller: cancellationToken).ConfigureAwait(false);
        }
        finally { admitted?.EndChild(); }

        async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(reference);
            if (!ValidMutation(null, reference, receipt, InfisicalDynamicOperation.Revoke, budget.Token))
            {
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(SecretStatus.Invalid, reason: reference.Definition.Target.Owner != this
                    ? SecretFailureReason.AuthorityMismatch : SecretFailureReason.None);
            }
            InfisicalLeaseLifecycle lifecycle = reference.Lifecycle;
            SecretStatus parentAdmission = lifecycle.Parent.Begin(null, false, cleanup: true);
            if (parentAdmission != SecretStatus.Success)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(parentAdmission);
            admitted = lifecycle.Parent;
            SecretStatus admission = lifecycle.BeginMutation(false, _connection.Time.GetUtcNow(), out _);
            if (admission != SecretStatus.Success)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(admission);
            try
            {
                var response = await SendTypedAsync(
                    new(HttpMethod.Delete, LeasePath + "/" + reference.Id.ToString("D")),
                    content => RuntimeWire.RevokeDynamicSecretLease(reference.Id.ToString("D"), content!),
                    Body(writer => writer.WriteBoolean("isForced", forceRecordRemoval)), receipt,
                    budget, DynamicDefinitionWireContext.Default.RevokeDynamicSecretLeaseResult).ConfigureAwait(false);
                if (!response.IsSuccess)
                {
                    return response.ConvertFailure<InfisicalDynamicDeletion>();
                }
                if (response.Value.Lease is not { } returned ||
                    !TryLease(returned, reference.Definition, reference, out InfisicalLeaseObservation? observation))
                {
                    return SecretOutcome<InfisicalDynamicDeletion>.Failure(SecretStatus.Unknown, reason: SecretFailureReason.InvalidResponse);
                }
                receipt.Record(DispatchEvidence.Applied);
                return SecretOutcome<InfisicalDynamicDeletion>.Success(new(forceRecordRemoval, observation!.NativeStatus));
            }
            finally
            {
                lifecycle.FinishMutation(receipt, true);
            }
        }
    }

    private bool ValidMutation(InfisicalDynamicTarget? target, InfisicalLeaseReference? lease,
        InfisicalDynamicMutationReceipt receipt, InfisicalDynamicOperation operation, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        token.ThrowIfCancellationRequested();
        return (target?.Owner ?? lease?.Definition.Target.Owner) == this && receipt.Matches(target, lease, operation);
    }

    private SecretOutcome<InfisicalDynamicDefinition> DefinitionResult<T>(SecretOutcome<T> response,
        Func<T, DynamicDefinitionWireRow?> evidence,
        InfisicalDynamicTarget target, Guid? expectedId, InfisicalDynamicMutationReceipt? receipt,
        InfisicalDynamicProvider? expectedProvider = null) where T : notnull
    {
        if (!response.IsSuccess)
        {
            return response.ConvertFailure<InfisicalDynamicDefinition>();
        }
        if (evidence(response.Value) is not { } returned ||
            ProjectDefinition(returned, target, expectedId) is not { } definition ||
            (expectedProvider is not null && definition.Provider != expectedProvider))
        {
            return SecretOutcome<InfisicalDynamicDefinition>.Failure(receipt is null ? SecretStatus.Invalid : SecretStatus.Unknown,
                reason: SecretFailureReason.InvalidResponse);
        }
        receipt?.Record(DispatchEvidence.Applied);
        return SecretOutcome<InfisicalDynamicDefinition>.Success(definition);
    }

    private InfisicalDynamicDefinition ObserveDefinition(InfisicalDynamicTarget target, Guid id,
        InfisicalDynamicProvider provider, InfisicalLeaseDuration ttl, InfisicalLeaseDuration? max, decimal version,
        string? status)
    {
        InfisicalDefinitionLifecycle? lifecycle;
        lock (_gate)
        {
            if (!_definitions.TryGetValue(id, out WeakReference<InfisicalDefinitionLifecycle>? weak) ||
                !weak.TryGetTarget(out lifecycle))
            {
                lifecycle = new(target.Name);
                if (!_disposed) _definitions[id] = new(lifecycle);
            }
        }
        return new(target, id, provider, ttl, max, version, status, lifecycle);
    }

    private bool TryLease(DynamicLeaseWireRow row, InfisicalDynamicDefinition definition,
        InfisicalLeaseReference? expected, out InfisicalLeaseObservation? observation)
    {
        observation = null;
        if (!Guid.TryParse(row.Id, out Guid id) || id == Guid.Empty || (expected is not null && expected.Id != id) ||
            !Guid.TryParse(row.DynamicSecretId, out Guid definitionId) || definitionId != definition.Id ||
            !DefinitionDate(row.CreatedAt, out DateTimeOffset created) ||
            !DefinitionDate(row.ExpireAt, out DateTimeOffset expires) || expires <= created ||
            !DefinitionDate(row.UpdatedAt, out _) || row.Version < 0 ||
            (definition.MaximumTtl is { } max && expires - created > max.Duration))
        {
            return false;
        }
        string? status = row.Status;
        decimal version = row.Version;
        InfisicalLeaseReference reference;
        if (expected is not null)
            reference = expected;
        else
        {
            lock (_gate)
            {
                var key = (definition.Id, id);
                if (!_leases.TryGetValue(key, out WeakReference<InfisicalLeaseLifecycle>? weak) ||
                    !weak.TryGetTarget(out InfisicalLeaseLifecycle? lifecycle))
                {
                    lifecycle = new(definition.Lifecycle, _connection.Time, created, expires, version, status);
                    if (!_disposed) _leases[key] = new(lifecycle);
                }
                reference = new(definition, id, lifecycle);
            }
        }
        observation = new(reference, created, expires, version, status);
        return true;
    }

    private Func<int, byte[]> Body(Action<Utf8JsonWriter> fields) => maximum =>
        InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("projectSlug", Scope.ProjectSlug);
            writer.WriteString("environmentSlug", Scope.EnvironmentSlug);
            writer.WriteString("path", Scope.Path);
            fields(writer);
            writer.WriteEndObject();
        }, maximum);

    private InfisicalNativeRequestIntent ReadIntent(string path) => new(HttpMethod.Get, path,
        new Dictionary<string, string>
        {
            ["projectSlug"] = Scope.ProjectSlug,
            ["environmentSlug"] = Scope.EnvironmentSlug,
            ["path"] = Scope.Path
        });

    private ValueTask<SecretOutcome<T>> SendTypedAsync<T>(InfisicalNativeRequestIntent intent,
        Func<HttpContent?, HttpRequestMessage> operation, Func<int, byte[]>? serialize,
        InfisicalDynamicMutationReceipt? receipt, OperationBudget budget, JsonTypeInfo<T> metadata)
        where T : class, IWireResponse
    {
        return SendCoreAsync(intent, operation, serialize, receipt, budget, ReadBodyAsync);

        // Read through EOF before mutation evidence is interpreted by the owner.
        async ValueTask<SecretOutcome<T>> ReadBodyAsync(HttpResponseMessage response, CancellationToken token)
        {
            try
            {
                var limits = new StreamingJsonLimits(MaximumSchemaMembers, 1024, 65536);
                T? parsed = receipt is null
                    ? await WireMaterialScope.ReadAsync(response, _connection.ResponseLimit, metadata, token, limits).ConfigureAwait(false)
                    : await WireMaterialScope.ReadAcknowledgementAsync(response, _connection.ResponseLimit, metadata, token, limits).ConfigureAwait(false);
                return parsed is null
                    ? Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.ResponseTooLarge)
                    : SecretOutcome<T>.Success(parsed);
            }
            catch (JsonException error) when (error is not StructuralJsonException &&
                (int)response.StatusCode == T.SuccessStatus)
            {
                return receipt is null
                    ? SecretOutcome<T>.Failure(SecretStatus.Invalid)
                    : Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            }
        }
    }

    internal async ValueTask<SecretOutcome<T>> SendCoreAsync<T>(InfisicalNativeRequestIntent intent,
        Func<HttpContent?, HttpRequestMessage> operation,
        Func<int, byte[]>? serialize, InfisicalDynamicMutationReceipt? receipt, OperationBudget linked,
        Func<HttpResponseMessage, CancellationToken, ValueTask<SecretOutcome<T>>> readBody) where T : notnull
    {
        byte[]? payload = null;
        try
        {
            linked.Check();
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                foreach (var key in _leases.Where(pair => !pair.Value.TryGetTarget(out _)).Select(pair => pair.Key).ToArray())
                    _leases.Remove(key);
                foreach (Guid key in _definitions.Where(pair => !pair.Value.TryGetTarget(out _)).Select(pair => pair.Key).ToArray())
                    _definitions.Remove(key);
            }
            payload = serialize?.Invoke(_connection.RequestLimit);
            linked.Check();
            if (payload is { Length: 0 })
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.RequestTooLarge);
            using ByteArrayContent? content = payload is null ? null : new ByteArrayContent(payload);
            if (payload is not null)
            {
                content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }
            linked.Check();
            using HttpRequestMessage request = operation(content);
            if (!intent.TryBind(request, _connection.Origin))
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            SecretOutcome<InfisicalAccessToken> supplied =
                await _connection.Tokens.GetTokenAsync(linked.Token).ConfigureAwait(false);
            if (!supplied.IsSuccess)
            {
                linked.Check();
                return SecretOutcome<T>.Failure(supplied.Status, supplied.RetryAfter,
                    supplied.Reason == SecretFailureReason.None ? SecretFailureReason.CredentialUnavailable : supplied.Reason,
                    supplied.CorrelationId);
            }
            using InfisicalAccessToken access = supplied.Value;
            linked.Check();
            if (access.ExpiresAt <= _connection.Time.GetUtcNow())
                return Failure<T>(SecretStatus.Expired, receipt);
            if (InfisicalBearer.CreateHeader(access.Material) is not { } authorization)
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            request.Headers.Authorization = authorization;
            linked.Check();
            if (receipt is not null) request.Options.Set(SecretKitRequestOptions.NonIdempotentKey, true);
            if (receipt is not null && !receipt.Begin())
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            using HttpResponseMessage response = await _connection.Binding.Client.SendAsync(request,
                HttpCompletionOption.ResponseHeadersRead, linked.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } returnedUri &&
                returnedUri != request.RequestUri)
            {
                return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
            }
            if (!response.IsSuccessStatusCode)
            {
                SecretStatus status = (int)response.StatusCode switch
                {
                    400 or 422 => SecretStatus.Invalid,
                    401 or 403 => SecretStatus.Denied,
                    404 => SecretStatus.Unknown,
                    409 => SecretStatus.Conflict,
                    429 => SecretStatus.Throttled,
                    >= 500 => SecretStatus.Unavailable,
                    _ => SecretStatus.Invalid
                };
                if (receipt is not null && (int)response.StatusCode is >= 400 and < 500)
                {
                    receipt.Record(status == SecretStatus.Conflict ? DispatchEvidence.Conflict : DispatchEvidence.Rejected);
                }
                if (receipt?.Evidence == DispatchEvidence.PossiblyDispatched) status = SecretStatus.Unknown;
                return await InfisicalFailureResponse.ReadAsync<T>(response, _connection.ResponseLimit, _connection.Time,
                    status, cancellationToken: linked.Token).ConfigureAwait(false);
            }
            return await readBody(response, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Failure<T>(SecretStatus.Unavailable, receipt, linked.CancellationReason());
        }
        catch (HttpRequestException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Unavailable, receipt, SecretFailureReason.TransportFailure);
        }
        catch (IOException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Unavailable, receipt, SecretFailureReason.TransportFailure);
        }
        catch (JsonException)
        {
            linked.Check();
            return Failure<T>(SecretStatus.Invalid, receipt, SecretFailureReason.InvalidResponse);
        }
        finally
        {
            if (payload is not null)
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    private static SecretOutcome<T> Failure<T>(SecretStatus status, InfisicalDynamicMutationReceipt? receipt,
        SecretFailureReason reason = SecretFailureReason.None, TimeSpan? retryAfter = null) where T : notnull
    {
        if (receipt?.Evidence == DispatchEvidence.PossiblyDispatched) status = SecretStatus.Unknown;
        return SecretOutcome<T>.Failure(status,
            status is SecretStatus.Throttled or SecretStatus.Unavailable ? retryAfter : null, reason);
    }
    private static bool DefinitionDate(string? text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text,
            ["yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd'T'HH:mm:ssK"],
            CultureInfo.InvariantCulture, DateTimeStyles.None, out value);
    private static bool ValidName(string? name) => !string.IsNullOrWhiteSpace(name) &&
        name.Length <= 64 && name is not ("." or "..") && !name.Any(char.IsControl);

    /// <summary>Closes admission and shares one bounded drain result without revoking remote leases.</summary>
    /// <remarks>Timeout leaves owned cleanup pending until callbacks and work return. Borrowed resources
    /// remain host-owned; the caller must still perform explicit remote cleanup.</remarks>
    /// <exception cref="TimeoutException">The original shutdown bound elapsed before cleanup finished.</exception>
    public ValueTask DisposeAsync()
    {
        TaskCompletionSource completion;
        Task drained;
        lock (_gate)
        {
            if (_disposeTask is not null)
            {
                return new(_disposeTask);
            }
            _disposed = true;
            _leases.Clear();
            _definitions.Clear();
            drained = _operations.Close();
            completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            _disposeTask = completion.Task;
        }
        InfisicalShutdown.Start(completion, drained, _shutdown, _connection.ShutdownTimeout, _connection.Time);
        return new(completion.Task);
    }
    /// <summary>Returns a fixed label without scope or identity.</summary>
    public override string ToString() => "[InfisicalDynamicClient]";
}
