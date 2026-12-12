using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal.Secrets;

internal sealed class AzureSecretWriter(AzureMutationCoordinator _mutations, MutationReceiptIssuer _receipts, AzureSecretCoordinates coordinates)
{
    private const int MaximumSecretValueBytes = 25 * 1024;

    internal async ValueTask<SecretOutcome<AzureSetSecretResult>> SetSecretAsync(
        AzureSetSecretRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var admission = _mutations.Admit(request.Target, receipt, AzureMutationKind.Set, request.Precondition, cancellationToken);
        if (!admission.IsSuccess) return admission.ConvertFailure<AzureSetSecretResult>();
        using var context = admission.Value;
        try
        {
            // Budget and UTF-16 validity are checked on owned material; rejected values are never revealed.
            if (!WithinValueBudget(request.Material))
            {
                return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Invalid));
            }

            using var turn = await _mutations.EnterAsync(context, cancellationToken).ConfigureAwait(false);
            var response = await turn.Client.SetSecretAsync(context.Address.Name, value: request.Material.Reveal(), cancellationToken)
                .ConfigureAwait(false);
            var observed = coordinates.ReadVersion(response.Value.Properties, context.Address);
            var result = new AzureSetSecretResult(new SecretReference(coordinates.Authority, observed));
            _receipts.Record(receipt, context.Acknowledgement);
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureSetSecretResult>.Success(result);
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureSetSecretResult>.Failure(AzureOperationFailure.MutationFailure(receipt, context, exception));
        }
    }

    private static bool WithinValueBudget(SecretMaterial material)
    {
        try
        {
            return material.GetUtf8ByteCount() <= MaximumSecretValueBytes;
        }
        catch (ArgumentException error) when (AzureFailureClassification.CanTranslate(error))
        {
            return false;
        }
    }

    internal ValueTask<SecretOutcome<AzureSecretMetadata>> UpdatePropertiesAsync(
        AzureUpdatePropertiesRequest request, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var kind = request.Tags is { Count: 0 } ? AzureMutationKind.UpdateAndClearTags : AzureMutationKind.Update;
        return _mutations.MutateNativeAsync(request.Target, receipt, kind, request.Precondition,
            async (client, address) =>
            {
                var properties = new SecretProperties(new Uri(coordinates.Vault, address.Path))
                {
                    Enabled = request.Enabled,
                    NotBefore = request.NotBefore,
                    ExpiresOn = request.ExpiresOn,
                    ContentType = request.ContentType
                };
                if (request.Tags is not null)
                {
                    foreach (var tag in request.Tags)
                    {
                        properties.Tags.Add(tag.Key, tag.Value);
                    }
                }
                var updated = (await client.UpdateSecretPropertiesAsync(properties, cancellationToken)
                    .ConfigureAwait(false)).Value;
                return coordinates.Metadata(updated, address);
            }, cancellationToken);
    }
}
