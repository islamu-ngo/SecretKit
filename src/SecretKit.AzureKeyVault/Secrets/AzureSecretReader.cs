using Azure;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal.Secrets;

internal sealed class AzureSecretReader(SecretClient _client, AzureReadBindingPolicy _reads, AzureSecretCoordinates coordinates, TimeProvider _time)
{
    internal async ValueTask<SecretOutcome<SecretRead>> ReadAsync(
        SecretReference reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        cancellationToken.ThrowIfCancellationRequested();
        if (!reference.BelongsTo(coordinates.Authority) || reference.Address is not AzureSecretAddress address)
        {
            return SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Invalid));
        }

        using var read = _reads.Bind(address, cancellationToken);
        try
        {
            var response = await _client.GetSecretAsync(address.Name, address.Version, read.Token)
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            SecretProperties properties = response.Value.Properties;
            coordinates.ValidateProperties(properties, address, true);

            if (response.Value.Value is null)
            {
                return SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Unknown));
            }

            var observedAt = _time.GetUtcNow();
            var validity = AzureSecretCoordinates.Validity(response.Value.Properties, observedAt);
            if (validity != SecretValidity.Valid)
            {
                return SecretOutcome<SecretRead>.Failure(new SecretError(validity == SecretValidity.Expired
                    ? SecretErrorCode.Expired : SecretErrorCode.Invalid));
            }

            var observation = coordinates.Observe(response.Value.Properties, observedAt, reference);
            return SecretOutcome<SecretRead>.Success(
                new SecretRead(SecretMaterial.FromText(response.Value.Value), observation));
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (exception is RequestFailedException { Status: 404 } failure)
                return SecretOutcome<SecretRead>.Failure(new SecretError(read.Confirms(failure) ? SecretErrorCode.Absent : SecretErrorCode.Unknown));
            return SecretOutcome<SecretRead>.Failure(AzureOperationFailure.Error(exception));
        }
    }

    internal async ValueTask<SecretOutcome<SecretRead>> GetSecretVersionAsync(
        SecretReference target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        if (!coordinates.NativeTarget(target, out var address))
        {
            return SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        if (address.Version is null)
        {
            return SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }
        using var read = _reads.Bind(address, cancellationToken);
        try
        {
            var secret = (await _client.GetSecretAsync(address.Name, address.Version, read.Token)
                .ConfigureAwait(false)).Value;
            coordinates.ValidateProperties(secret.Properties, address, true);
            cancellationToken.ThrowIfCancellationRequested();
            if (secret.Value is null)
            {
                return SecretOutcome<SecretRead>.Failure(new SecretError(SecretErrorCode.Unknown));
            }
            return SecretOutcome<SecretRead>.Success(new SecretRead(SecretMaterial.FromText(secret.Value),
                coordinates.Observe(secret.Properties, _time.GetUtcNow())));
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (exception is RequestFailedException { Status: 404 } failure)
                return SecretOutcome<SecretRead>.Failure(new SecretError(read.Confirms(failure) ? SecretErrorCode.Absent : SecretErrorCode.Unknown));
            return SecretOutcome<SecretRead>.Failure(AzureOperationFailure.Error(exception));
        }
    }
}
