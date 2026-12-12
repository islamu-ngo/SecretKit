using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicSqlIssuance(InfisicalDynamicClient facade, DynamicClientState state,
    DynamicWire wire, DynamicProjection projection, InfisicalOperationTiming timing)
{
    internal async ValueTask<SecretOutcome<InfisicalDatabaseLease>> AcquireDatabaseAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        InfisicalDatabaseLease? unpublished = null;
        try
        {
            var result = await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);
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
            var admission = Admit(definition, receipt, ttl, budget);
            if (admission is { } admissionCode)
                return SecretOutcome<InfisicalDatabaseLease>.Failure(new SecretError(admissionCode));
            admitted = definition.Lifecycle;
            using var custody = new WireMaterialScope(32);
            var outcome = await IssueAsync(definition, receipt, ttl, custody, budget).ConfigureAwait(false);
            if (outcome.IsSuccess)
            {
                unpublished = outcome.Value;
                custody.Transfer();
            }
            return outcome;
        }
    }

    private SecretErrorCode? Admit(InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl, OperationBudget budget)
    {
        if (!facade.ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.Acquire, budget.Token))
            return definition.Target.Owner != facade ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid;
        if (definition.Provider != InfisicalDynamicProvider.SqlDatabase)
            return SecretErrorCode.ContractNotEstablished;
        if (definition.MaximumTtl is { } maximum && (ttl ?? definition.DefaultTtl).Duration > maximum.Duration)
            return SecretErrorCode.Invalid;
        return definition.Lifecycle.Begin(definition.Target.DefinitionName, DefinitionPermit.Child);
    }

    private async ValueTask<SecretOutcome<InfisicalDatabaseLease>> IssueAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl, WireMaterialScope custody, OperationBudget budget)
    {
        var response = await wire.SendTypedAsync(
            new(HttpMethod.Post, DynamicWire.LeasePath),
            content => RuntimeWire.CreateDynamicSecretLease(content!),
            wire.Body(writer =>
            {
                writer.WriteString(propertyName: "dynamicSecretName", value: definition.Target.Name);
                if (ttl is not null)
                {
                    writer.WriteString(propertyName: "ttl", value: ttl.Wire);
                }
            }), receipt, budget, DynamicDefinitionWireContext.WithCustody(custody).CreateDynamicSecretLeaseResult)
            .ConfigureAwait(false);
        if (!response.IsSuccess)
        {
            return response.ConvertFailure<InfisicalDatabaseLease>();
        }
        var acknowledgement = response.Value;
        if (acknowledgement.DynamicSecret is not { } returned ||
            projection.ProjectDefinition(returned, definition.Target, definition.DefinitionId) is not { } current ||
            current.Provider != definition.Provider ||
            acknowledgement.Lease is not { } lease ||
            !projection.TryLease(lease, current, null, out InfisicalLeaseObservation? observation) ||
            acknowledgement.Data is not { } data ||
            observation!.ExpiresAt <= timing.Clock.GetUtcNow())
        {
            return SecretOutcome<InfisicalDatabaseLease>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }
        observation.Reference.Lifecycle.ObserveRead(observation);
        receipt.Record(DispatchEvidence.Applied);
        return SecretOutcome<InfisicalDatabaseLease>.Success(new(observation, data.Username, data.Password));
    }
}
