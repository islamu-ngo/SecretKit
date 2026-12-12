using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicLeases(InfisicalDynamicClient facade, DynamicClientState state,
    DynamicWire wire, DynamicProjection projection, InfisicalOperationTiming timing)
{
    internal async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>> ListLeasesAsync(
        InfisicalDynamicDefinition definition, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            budget.Check();
            if (definition.Target.Owner != facade)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
            }
            var response = await wire.SendTypedAsync(
                wire.ReadIntent(DynamicWire.DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name) + "/leases"),
                _ => RuntimeWire.ListDynamicSecretLeases(definition.Target.Name, facade.Scope.ProjectSlug, facade.Scope.Path, facade.Scope.EnvironmentSlug),
                serialize: null, receipt: null, budget, DynamicDefinitionWireContext.Default.ListDynamicSecretLeasesResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalNativeList<InfisicalLeaseObservation>>();
            }
            if (response.Value.Leases is not { } items || items.Length > state.MaximumItems)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            var observations = new List<InfisicalLeaseObservation>();
            var ids = new HashSet<DynamicLeaseId>();
            foreach (var item in items)
            {
                budget.Check();
                if (item is null || !projection.TryLease(item, definition, null, out InfisicalLeaseObservation? observation) ||
                    !ids.Add(observation!.Reference.LeaseId))
                {
                    return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Failure(new SecretError(SecretErrorCode.Invalid));
                }
                observations.Add(observation);
            }
            foreach (InfisicalLeaseObservation observation in observations)
                observation.Reference.Lifecycle.ObserveRead(observation);
            return SecretOutcome<InfisicalNativeList<InfisicalLeaseObservation>>.Success(new(observations, complete: true));
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalLeaseObservation>> InspectLeaseAsync(
        InfisicalLeaseReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalLeaseObservation>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(reference);
            budget.Check();
            if (reference.Definition.Target.Owner != facade)
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
            }
            var response = await wire.SendTypedAsync(
                wire.ReadIntent(DynamicWire.LeasePath + "/" + reference.Id.ToString("D")),
                _ => RuntimeWire.GetDynamicSecretLease(leaseId: reference.Id.ToString("D"), facade.Scope.ProjectSlug, facade.Scope.Path, facade.Scope.EnvironmentSlug),
                serialize: null, receipt: null, budget, DynamicDefinitionWireContext.Default.GetDynamicSecretLeaseResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalLeaseObservation>();
            }
            if (response.Value.Lease is not { } lease ||
                projection.ProjectDefinition(lease.DynamicSecret, reference.Definition.Target, reference.Definition.DefinitionId) is null ||
                !projection.TryLease(lease, reference.Definition, reference, out InfisicalLeaseObservation? observation))
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            observation!.Reference.Lifecycle.ObserveRead(observation);
            return SecretOutcome<InfisicalLeaseObservation>.Success(observation);
        }
    }

    internal ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        InfisicalLeaseDuration? ttl = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        return RenewObservedAsync(lease.Reference, receipt, ttl, lease, cancellationToken);
    }

    internal ValueTask<SecretOutcome<InfisicalLeaseObservation>> RenewLeaseAsync(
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
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);
        }
        finally { admitted?.EndChild(); }

        async ValueTask<SecretOutcome<InfisicalLeaseObservation>> ExecuteAsync(OperationBudget budget)
        {
            if (!facade.ValidMutation(null, reference, receipt, InfisicalDynamicOperation.Renew, budget.Token))
            {
                return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(reference.Definition.Target.Owner != facade
                    ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid));
            }
            InfisicalLeaseLifecycle lifecycle = reference.Lifecycle;
            DateTimeOffset now = timing.Clock.GetUtcNow();
            (DateTimeOffset CreatedAt, decimal Version) baseline;
            lock (lifecycle.Parent.Gate)
                lock (lifecycle.Gate)
                {
                    if (materialOwner?.IsDisposed == true)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(SecretErrorCode.Invalid));
                    SecretErrorCode? parentAdmission = lifecycle.Parent.Begin(null, DefinitionPermit.Child);
                    if (parentAdmission is { } parentCode)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(parentCode));
                    admitted = lifecycle.Parent;
                    SecretErrorCode? admission = lifecycle.BeginMutation(renewal: true, now, out baseline);
                    if (admission is { } admissionCode)
                        return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(admissionCode));
                }
            try
            {
                return await SendRenewalAsync(reference, receipt, ttl, baseline, budget).ConfigureAwait(false);
            }
            finally
            {
                lifecycle.FinishMutation(receipt, revoked: false);
            }
        }
    }

    private async ValueTask<SecretOutcome<InfisicalLeaseObservation>> SendRenewalAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt, InfisicalLeaseDuration? ttl,
        (DateTimeOffset CreatedAt, decimal Version) baseline, OperationBudget budget)
    {
        var response = await wire.SendTypedAsync(
            new(HttpMethod.Post, DynamicWire.LeasePath + "/" + reference.Id.ToString("D") + "/renew"),
            content => RuntimeWire.RenewDynamicSecretLease(reference.Id.ToString("D"), content!),
            wire.Body(writer =>
            {
                if (ttl is not null)
                {
                    writer.WriteString(propertyName: "ttl", value: ttl.Wire);
                }
            }), receipt, budget, DynamicDefinitionWireContext.Default.RenewDynamicSecretLeaseResult).ConfigureAwait(false);
        if (!response.IsSuccess)
        {
            return response.ConvertFailure<InfisicalLeaseObservation>();
        }
        if (response.Value.Lease is not { } returned ||
            !projection.TryLease(returned, reference.Definition, reference, out InfisicalLeaseObservation? observation) ||
            observation!.ExpiresAt <= timing.Clock.GetUtcNow() ||
            !reference.Lifecycle.ApplyRenewal(observation, baseline, receipt))
        {
            return SecretOutcome<InfisicalLeaseObservation>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }
        return SecretOutcome<InfisicalLeaseObservation>.Success(observation);
    }

    internal ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeAsync(
        InfisicalDatabaseLease lease, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(lease);
        return RevokeReferenceAsync(lease.Reference, receipt, forceRecordRemoval, cancellationToken);
    }

    internal ValueTask<SecretOutcome<InfisicalDynamicDeletion>> RevokeLeaseAsync(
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
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);
        }
        finally { admitted?.EndChild(); }

        async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(reference);
            if (!facade.ValidMutation(null, reference, receipt, InfisicalDynamicOperation.Revoke, budget.Token))
            {
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(reference.Definition.Target.Owner != facade
                    ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid));
            }
            InfisicalLeaseLifecycle lifecycle = reference.Lifecycle;
            SecretErrorCode? parentAdmission = lifecycle.Parent.Begin(null, DefinitionPermit.Cleanup);
            if (parentAdmission is { } parentCode)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(parentCode));
            admitted = lifecycle.Parent;
            SecretErrorCode? admission = lifecycle.BeginMutation(renewal: false, timing.Clock.GetUtcNow(), out _);
            if (admission is { } admissionCode)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(admissionCode));
            try
            {
                return await SendRevocationAsync(reference, receipt, forceRecordRemoval, budget).ConfigureAwait(false);
            }
            finally
            {
                lifecycle.FinishMutation(receipt, revoked: true);
            }
        }
    }

    private async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> SendRevocationAsync(
        InfisicalLeaseReference reference, InfisicalDynamicMutationReceipt receipt, bool forceRecordRemoval,
        OperationBudget budget)
    {
        var response = await wire.SendTypedAsync(
            new(HttpMethod.Delete, DynamicWire.LeasePath + "/" + reference.Id.ToString("D")),
            content => RuntimeWire.RevokeDynamicSecretLease(reference.Id.ToString("D"), content!),
            wire.Body(writer => writer.WriteBoolean("isForced", forceRecordRemoval)), receipt,
            budget, DynamicDefinitionWireContext.Default.RevokeDynamicSecretLeaseResult).ConfigureAwait(false);
        if (!response.IsSuccess)
        {
            return response.ConvertFailure<InfisicalDynamicDeletion>();
        }
        if (response.Value.Lease is not { } returned ||
            !projection.TryLease(returned, reference.Definition, reference, out InfisicalLeaseObservation? observation))
        {
            return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }
        receipt.Record(DispatchEvidence.Applied);
        return SecretOutcome<InfisicalDynamicDeletion>.Success(new(forceRecordRemoval, observation!.NativeStatus));
    }
}
