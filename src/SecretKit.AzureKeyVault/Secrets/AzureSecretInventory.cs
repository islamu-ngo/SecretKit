using Azure;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal.Secrets;

internal sealed class AzureSecretInventory(SecretClient _client, AzureOriginTransport _originTransport, AzureSecretCoordinates coordinates, TimeProvider _time)
{
    internal async ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
        SecretInventoryScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        cancellationToken.ThrowIfCancellationRequested();
        if (!scope.BelongsTo(coordinates.Authority) || scope is not AzureInventoryScope limits)
        {
            return SecretOutcome<SecretInventory>.Failure(new SecretError(SecretErrorCode.Invalid));
        }

        var startedAt = _time.GetUtcNow();
        var items = new List<SecretObservation>();
        var pages = 0;
        var complete = false;
        try
        {
            await foreach (var page in _client.GetPropertiesOfSecretsAsync(cancellationToken)
                .AsPages(pageSizeHint: Math.Min(25, limits.MaximumItems)).ConfigureAwait(false))
            {
                cancellationToken.ThrowIfCancellationRequested();
                pages++;
                var remaining = limits.MaximumItems - items.Count;
                foreach (var properties in page.Values)
                {
                    coordinates.ValidateProperties(properties, null, false);

                    if (items.Count < limits.MaximumItems)
                        items.Add(coordinates.Observe(properties, _time.GetUtcNow()));
                }

                if (page.ContinuationToken is { } continuation &&
                    (!Uri.TryCreate(continuation, UriKind.Absolute, out var next) ||
                    !AzureOriginTransport.SameOrigin(coordinates.Vault, next) || next.AbsolutePath.TrimEnd('/') != "/secrets" ||
                    !_originTransport.MatchesInitialRevision(next)))
                {
                    return SecretOutcome<SecretInventory>.Failure(new SecretError(SecretErrorCode.Invalid));
                }
                complete = page.ContinuationToken is null && page.Values.Count <= remaining;
                if (page.ContinuationToken is null || pages == limits.MaximumPages ||
                    items.Count == limits.MaximumItems)
                {
                    break;
                }
            }

            return SecretOutcome<SecretInventory>.Success(new SecretInventory(
                items, startedAt, _time.GetUtcNow(), complete));
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<SecretInventory>.Failure(AzureOperationFailure.Error(exception));
        }
    }

    internal async ValueTask<SecretOutcome<AzureNativeInventory>> GetSecretVersionsAsync(
        SecretReference target, AzureInventoryScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(scope);
        cancellationToken.ThrowIfCancellationRequested();
        if (!coordinates.NativeTarget(target, out var address) || !scope.BelongsTo(coordinates.Authority))
        {
            return SecretOutcome<AzureNativeInventory>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        if (address.Version is not null)
        {
            return SecretOutcome<AzureNativeInventory>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }
        return await CollectNativeAsync(_client.GetPropertiesOfSecretVersionsAsync(address.Name, cancellationToken),
            scope, $"/secrets/{address.Name}/versions",
            properties => coordinates.Metadata(properties, address, true), cancellationToken).ConfigureAwait(false);
    }

    internal ValueTask<SecretOutcome<AzureNativeInventory>> GetDeletedSecretsAsync(
        AzureInventoryScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        cancellationToken.ThrowIfCancellationRequested();
        if (!scope.BelongsTo(coordinates.Authority))
        {
            return ValueTask.FromResult(SecretOutcome<AzureNativeInventory>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return CollectNativeAsync(_client.GetDeletedSecretsAsync(cancellationToken), scope, "/deletedsecrets",
            deleted => coordinates.DeletedMetadata(deleted, null), cancellationToken);
    }

    internal async ValueTask<SecretOutcome<AzureNativeInventory>> CollectNativeAsync<T>(
        AsyncPageable<T> source, AzureInventoryScope scope, string path, Func<T, AzureSecretMetadata> project,
        CancellationToken cancellationToken) where T : notnull
    {
        var startedAt = _time.GetUtcNow();
        var items = new List<AzureSecretMetadata>();
        var pages = 0;
        var complete = false;
        try
        {
            await foreach (var page in source.AsPages(pageSizeHint: Math.Min(25, scope.MaximumItems)).ConfigureAwait(false))
            {
                cancellationToken.ThrowIfCancellationRequested();
                pages++;
                int remaining = scope.MaximumItems - items.Count;
                foreach (var value in page.Values)
                {
                    // Validate every returned coordinate, including rows beyond the publication bound.
                    var metadata = project(value);
                    if (items.Count < scope.MaximumItems)
                    {
                        items.Add(metadata);
                    }
                }
                complete = page.ContinuationToken is null && page.Values.Count <= remaining;
                if (page.ContinuationToken is { } continuation &&
                    (!Uri.TryCreate(continuation, UriKind.Absolute, out var next) || !AzureOriginTransport.SameOrigin(coordinates.Vault, next) ||
                    next.AbsolutePath.TrimEnd('/') != path || !_originTransport.MatchesInitialRevision(next)))
                    throw new NativeCoordinateException();
                if (page.ContinuationToken is null || pages == scope.MaximumPages || items.Count == scope.MaximumItems)
                    break;
            }
            return SecretOutcome<AzureNativeInventory>.Success(
                new AzureNativeInventory(items, startedAt, _time.GetUtcNow(), complete));
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<AzureNativeInventory>.Failure(AzureOperationFailure.Error(exception));
        }
    }
}
