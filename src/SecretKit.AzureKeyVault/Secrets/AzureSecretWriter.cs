using Azure.Core;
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
        ArgumentNullException.ThrowIfNull(receipt);
        if (!request.Target.BelongsTo(coordinates.Authority) ||
            request.Target.Address is not AzureSecretAddress address || !_mutations.TryAdmit(receipt, request.Target))
        {
            return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Invalid));
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!Enum.IsDefined(request.Precondition))
        {
            return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Invalid));
        }

        if (address.Version is not null || request.Precondition != AzureSetSecretPrecondition.None)
        {
            return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }

        using var context = new AzureMutationContext(receipt, request.Target, $"/secrets/{address.Name}", RequestMethod.Put, false);
        try
        {
            // Budget and UTF-16 validity are checked on owned material; rejected values are never revealed.
            if (!WithinValueBudget(request.Material))
            {
                return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Invalid));
            }

            using var turn = await _mutations.EnterAsync(context, cancellationToken).ConfigureAwait(false);
            var response = await turn.Client.SetSecretAsync(address.Name, request.Material.Reveal(), cancellationToken)
                .ConfigureAwait(false);
            SecretProperties properties = response.Value.Properties;
            if (properties.Id is null || !AzureOriginTransport.SameOrigin(coordinates.Vault, properties.Id) ||
                !string.Equals(properties.Name, address.Name, StringComparison.OrdinalIgnoreCase) ||
                properties.Version is not { Length: 32 } version || !version.All(char.IsAsciiHexDigit) ||
                properties.Id.AbsolutePath != $"/secrets/{properties.Name}/{version}" ||
                properties.Id.Query.Length != 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return SecretOutcome<AzureSetSecretResult>.Failure(new SecretError(SecretErrorCode.Unknown));
            }

            var result = new AzureSetSecretResult(
                new SecretReference(coordinates.Authority, new AzureSecretAddress(properties.Name, version)));
            _receipts.Record(receipt, DispatchEvidence.Applied);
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
        return _mutations.MutateNativeAsync(request.Target, receipt, true, request.Precondition, RequestMethod.Patch,
            address => $"/secrets/{address.Name}/{address.Version}", async (client, address) =>
            {
                var properties = new SecretProperties(new Uri(coordinates.Vault, $"secrets/{address.Name}/{address.Version}"))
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
                return coordinates.Metadata(updated, address, true);
            }, cancellationToken, clearTags: request.Tags is { Count: 0 });
    }
}
