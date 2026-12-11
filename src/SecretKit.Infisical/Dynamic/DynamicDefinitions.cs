using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed class DynamicDefinitions(InfisicalDynamicClient facade, DynamicClientState state,
    DynamicWire wire, DynamicProjection projection, InfisicalOperationTiming timing)
{
    internal async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>> ListDefinitionsAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: state.Shutdown, publication: publication, caller: cancellationToken)
            .ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>> ExecuteAsync(OperationBudget budget)
        {
            var response = await wire.SendTypedAsync(
                wire.ReadIntent(DynamicWire.DefinitionPath),
                _ => RuntimeWire.ListDynamicSecrets(facade.Scope.ProjectSlug, facade.Scope.Path, facade.Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.ListDynamicSecretsResult).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                return response.ConvertFailure<InfisicalNativeList<InfisicalDynamicDefinition>>();
            }
            if (response.Value.DynamicSecrets is not { } items || items.Length > state.MaximumItems)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            var definitions = new List<InfisicalDynamicDefinition>();
            var ids = new HashSet<Guid>();
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in items)
            {
                budget.Check();
                var definition = item is null ? null : projection.ProjectDefinition(item);
                if (definition is null || !ids.Add(definition.Id) || !names.Add(definition.Target.Name))
                {
                    return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Failure(new SecretError(SecretErrorCode.Invalid));
                }
                definitions.Add(definition);
            }
            return SecretOutcome<InfisicalNativeList<InfisicalDynamicDefinition>>.Success(new(definitions, true));
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> InspectDefinitionAsync(
        InfisicalDynamicTarget target, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Dynamic, ExecuteAsync, shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(target);
            budget.Check();
            if (target.Owner != facade)
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
            }
            var response = await wire.SendTypedAsync(
                wire.ReadIntent(DynamicWire.DefinitionPath + "/" + Uri.EscapeDataString(target.Name)),
                _ => RuntimeWire.GetDynamicSecret(target.Name, facade.Scope.ProjectSlug, facade.Scope.Path, facade.Scope.EnvironmentSlug),
                null, null, budget, DynamicDefinitionWireContext.Default.GetDynamicSecretResult).ConfigureAwait(false);
            return projection.DefinitionResult(response, static wire => wire.DynamicSecret, target, null, null);
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> CreateDefinitionAsync(
        InfisicalDynamicTarget target, InfisicalDynamicProfile profile, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        NativeDynamicDefinitionOptions? options = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(profile);
            ArgumentNullException.ThrowIfNull(defaultTtl);
            if (!facade.ValidMutation(target, null, receipt, InfisicalDynamicOperation.CreateDefinition, budget.Token) ||
                maximumTtl?.Duration < defaultTtl.Duration)
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(new SecretError(target?.Owner != facade
                    ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid));
            }
            Func<int, SecretOutcome<byte[]>> body = wire.Body(writer =>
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
            var response = await wire.SendTypedAsync(
                new(HttpMethod.Post, DynamicWire.DefinitionPath),
                content => RuntimeWire.CreateDynamicSecret(content!),
                body, receipt, budget, DynamicDefinitionWireContext.Default.CreateDynamicSecretResult).ConfigureAwait(false);
            return projection.DefinitionResult(response, static wire => wire.DynamicSecret, target, null, receipt, profile.Provider);
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionPolicyAsync(
        InfisicalDynamicDefinition definition, InfisicalLeaseDuration defaultTtl,
        InfisicalLeaseDuration? maximumTtl, InfisicalDynamicMutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentNullException.ThrowIfNull(defaultTtl);
        return await UpdateDefinitionAsync(definition, new NativeDynamicDefinitionPatch(defaultTtl, maximumTtl,
            clearMaximumTtl: maximumTtl is null), receipt, cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask<SecretOutcome<InfisicalDynamicDefinition>> UpdateDefinitionAsync(
        InfisicalDynamicDefinition definition, NativeDynamicDefinitionPatch patch,
        InfisicalDynamicMutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var publication = InfisicalDiagnostics.HoldPublication();
        using var operationLease = state.Enter();
        InfisicalDefinitionLifecycle? admitted = null;
        bool exclusive = false;
        try
        {
            return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
                InfisicalOperation.Dynamic, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
                shutdown: state.Shutdown, publication: publication, caller: cancellationToken).ConfigureAwait(false);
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
            if (!facade.ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.UpdateDefinition, budget.Token) ||
                (patch.Inputs is not null && patch.Inputs.Provider != definition.Provider) ||
                (!patch.ClearMaximumTtl &&
                    (patch.MaximumTtl ?? definition.MaximumTtl)?.Duration < (patch.DefaultTtl ?? definition.DefaultTtl).Duration))
            {
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(new SecretError(definition.Target.Owner != facade
                    ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid));
            }
            exclusive = patch.NewName is not null;
            SecretErrorCode? admission = definition.Lifecycle.Begin(definition.Target.Name, exclusive);
            if (admission is { } admissionCode)
                return SecretOutcome<InfisicalDynamicDefinition>.Failure(new SecretError(admissionCode));
            admitted = definition.Lifecycle;
            Func<int, SecretOutcome<byte[]>> body = wire.Body(writer =>
            {
                writer.WriteStartObject("data");
                patch.Write(writer);
                writer.WriteEndObject();
            });
            var response = await wire.SendTypedAsync(
                new(HttpMethod.Patch, DynamicWire.DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name)),
                content => RuntimeWire.UpdateDynamicSecret(definition.Target.Name, content!),
                body, receipt, budget, DynamicDefinitionWireContext.Default.UpdateDynamicSecretResult).ConfigureAwait(false);
            InfisicalDynamicTarget returnedTarget = patch.NewName is null ? definition.Target : facade.Definition(patch.NewName);
            return projection.DefinitionResult(response, static wire => wire.DynamicSecret, returnedTarget, definition.Id, receipt, definition.Provider);
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> DeleteDefinitionAsync(
        InfisicalDynamicDefinition definition, InfisicalDynamicMutationReceipt receipt,
        bool forceRecordRemoval = false, CancellationToken cancellationToken = default)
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
        finally { admitted?.EndExclusive(receipt, null, true); }

        async ValueTask<SecretOutcome<InfisicalDynamicDeletion>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(definition);
            if (!facade.ValidMutation(definition.Target, null, receipt, InfisicalDynamicOperation.DeleteDefinition, budget.Token))
            {
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(definition.Target.Owner != facade
                    ? SecretErrorCode.AuthorityMismatch : SecretErrorCode.Invalid));
            }
            SecretErrorCode? admission = definition.Lifecycle.Begin(definition.Target.Name, true);
            if (admission is { } admissionCode)
                return SecretOutcome<InfisicalDynamicDeletion>.Failure(new SecretError(admissionCode));
            admitted = definition.Lifecycle;
            var response = await wire.SendTypedAsync(
                new(HttpMethod.Delete, DynamicWire.DefinitionPath + "/" + Uri.EscapeDataString(definition.Target.Name)),
                content => RuntimeWire.DeleteDynamicSecret(definition.Target.Name, content!),
                wire.Body(writer => writer.WriteBoolean("isForced", forceRecordRemoval)), receipt,
                budget, DynamicDefinitionWireContext.Default.DeleteDynamicSecretResult).ConfigureAwait(false);
            SecretOutcome<InfisicalDynamicDefinition> result =
                projection.DefinitionResult(response, static wire => wire.DynamicSecret, definition.Target, definition.Id, receipt, definition.Provider);
            return result.IsSuccess
                ? SecretOutcome<InfisicalDynamicDeletion>.Success(new(forceRecordRemoval, result.Value.Status))
                : result.ConvertFailure<InfisicalDynamicDeletion>();
        }
    }
}
