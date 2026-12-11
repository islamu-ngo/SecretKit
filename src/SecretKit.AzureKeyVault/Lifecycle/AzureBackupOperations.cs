using System.Security.Cryptography;
using Azure.Core;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal.Lifecycle;

internal sealed class AzureBackupOperations(SecretClient _client, AzureMutationCoordinator _mutations, AzureSecretCoordinates coordinates, int _maximumResponseBytes)
{
    internal async ValueTask<SecretOutcome<AzureSecretBackup>> BackupSecretAsync(
        SecretReference target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        if (!coordinates.NativeTarget(target, out var address))
        {
            return SecretOutcome<AzureSecretBackup>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        if (address.Version is not null)
        {
            return SecretOutcome<AzureSecretBackup>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }
        byte[]? bytes = null;
        try
        {
            bytes = (await _client.BackupSecretAsync(address.Name, cancellationToken).ConfigureAwait(false)).Value;
            cancellationToken.ThrowIfCancellationRequested();
            if (bytes is null || bytes.Length == 0 || bytes.Length > _maximumResponseBytes)
            {
                return SecretOutcome<AzureSecretBackup>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return SecretOutcome<AzureSecretBackup>.Success(AzureSecretBackup.FromBytes(bytes));
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureSecretBackup>.Failure(AzureOperationFailure.Error(exception));
        }
        finally
        {
            if (bytes is not null)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    internal ValueTask<SecretOutcome<AzureSecretMetadata>> RestoreSecretBackupAsync(
        AzureRestoreSecretRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return _mutations.MutateNativeAsync(request.Target, receipt, false, request.Precondition, RequestMethod.Post,
            _ => "/secrets/restore", async (client, address) =>
            {
                byte[] bytes = request.Backup.Export();
                try
                {
                    if (bytes.Length > _maximumResponseBytes)
                    {
                        throw new ResponseBudgetExceededException();
                    }
                    var restored = (await client.RestoreSecretBackupAsync(bytes, cancellationToken)
                        .ConfigureAwait(false)).Value;
                    return coordinates.Metadata(restored, address, true);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }, cancellationToken);
    }
}
