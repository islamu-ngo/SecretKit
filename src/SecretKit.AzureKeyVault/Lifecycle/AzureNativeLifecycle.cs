using Azure.Security.KeyVault.Secrets;
using SecretKit.AzureKeyVault.Internal.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal.Lifecycle;

internal sealed class AzureNativeLifecycle(SecretClient _client, AzureMutationCoordinator _mutations, AzureSecretInventory inventory, AzureSecretCoordinates coordinates)
{
    internal async ValueTask<SecretOutcome<AzureSecretMetadata>> GetDeletedSecretAsync(
        SecretReference target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        if (!coordinates.NativeTarget(target, out var address))
        {
            return SecretOutcome<AzureSecretMetadata>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        if (address.Version is not null)
        {
            return SecretOutcome<AzureSecretMetadata>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }
        try
        {
            var deleted = (await _client.GetDeletedSecretAsync(address.Name, cancellationToken)
                .ConfigureAwait(false)).Value;
            var result = coordinates.DeletedMetadata(deleted, address);
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureSecretMetadata>.Success(result);
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureSecretMetadata>.Failure(AzureOperationFailure.Error(exception));
        }
    }

    internal ValueTask<SecretOutcome<AzureLifecycleResult>> StartDeleteSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _mutations.MutateNativeAsync(target, receipt, AzureMutationKind.StartDelete, AzureSetSecretPrecondition.None,
            async (client, address) =>
            {
                var operation = await client.StartDeleteSecretAsync(address.Name, cancellationToken).ConfigureAwait(false);
                var metadata = coordinates.DeletedMetadata(operation.Value, address);
                return new AzureLifecycleResult(new AzureLifecycleOperation(target, AzureLifecycleKind.Delete),
                    AzureLifecycleState.Pending, metadata);
            }, cancellationToken);

    internal ValueTask<SecretOutcome<AzureLifecycleResult>> StartRecoverDeletedSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _mutations.MutateNativeAsync(target, receipt, AzureMutationKind.StartRecovery, AzureSetSecretPrecondition.None,
            async (client, address) =>
            {
                var operation = await client.StartRecoverDeletedSecretAsync(address.Name, cancellationToken).ConfigureAwait(false);
                var metadata = coordinates.Metadata(operation.Value, address);
                return new AzureLifecycleResult(new AzureLifecycleOperation(target, AzureLifecycleKind.Recover),
                    AzureLifecycleState.Pending, metadata);
            }, cancellationToken);

    internal async ValueTask<SecretOutcome<AzureLifecycleResult>> CheckLifecycleStatusAsync(
        AzureLifecycleOperation operation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        cancellationToken.ThrowIfCancellationRequested();
        if (!coordinates.NativeTarget(operation.Target, out var address))
        {
            return SecretOutcome<AzureLifecycleResult>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        // Neither operation may observe a value-bearing bundle. A truncated list is
        // insufficient evidence of absence or of the latest recovered version.
        var scope = new AzureInventoryScope(coordinates.Authority);
        var result = operation.Kind == AzureLifecycleKind.Delete
            ? await inventory.GetDeletedSecretsAsync(scope, cancellationToken).ConfigureAwait(false)
            : await inventory.GetSecretVersionsAsync(operation.Target, scope, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (!result.IsSuccess && result.Error?.Code != SecretErrorCode.Absent)
            return result.ConvertFailure<AzureLifecycleResult>();
        if (result.IsSuccess && !result.Value.IsComplete)
            return SecretOutcome<AzureLifecycleResult>.Failure(new SecretError(SecretErrorCode.Unknown));

        AzureSecretMetadata? observed = result.IsSuccess ? Latest(result.Value, address) : null;
        return SecretOutcome<AzureLifecycleResult>.Success(new AzureLifecycleResult(operation,
            observed is null ? AzureLifecycleState.Pending : AzureLifecycleState.Applied, observed));
    }

    private static AzureSecretMetadata? Latest(AzureNativeInventory result, AzureSecretAddress address) =>
        result.Items.Where(item => item.Reference.Address is AzureSecretAddress candidate && address.Matches(candidate))
            .MaxBy(item => item.CreatedOn ?? DateTimeOffset.MinValue);

    internal ValueTask<SecretOutcome<AzurePurgeResult>> PurgeDeletedSecretAsync(
        SecretReference target, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _mutations.MutateNativeAsync(target, receipt, AzureMutationKind.Purge, AzureSetSecretPrecondition.None,
            async (client, address) =>
            {
                var response = await client.PurgeDeletedSecretAsync(address.Name, cancellationToken).ConfigureAwait(false);
                if (response.Status != 204)
                {
                    throw new NativeCoordinateException();
                }
                return new AzurePurgeResult();
            }, cancellationToken);
}
