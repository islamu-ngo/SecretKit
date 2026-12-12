using Azure;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Internal;

internal static class ManagementPageReader
{
    internal static async ValueTask<ManagementInventory<T>> CollectAsync<TResource, T>(
        ControlledTransport transport, CollectionLimits limits, AsyncPageable<TResource> source,
        Func<TResource, T> project, List<T> items, CancellationToken cancellationToken)
        where TResource : notnull where T : notnull
    {
        var iterator = source.AsPages(pageSizeHint: Math.Min(val1: 100, val2: limits.MaximumItems))
            .GetAsyncEnumerator(cancellationToken);
        await using var lifetime = iterator.ConfigureAwait(false);
        for (int pages = 1; ; pages++)
        {
            using (AzureCallPipeline.Bind(transport))
                if (!await iterator.MoveNextAsync().ConfigureAwait(false))
                    return transport.HasContinuation ? Unsupported(items) : new(items, complete: true, null);

            var page = iterator.Current;
            int remaining = limits.MaximumItems - items.Count;
            Append(page, project, items, limits.MaximumItems, cancellationToken);
            if (page.ContinuationToken is null && transport.HasContinuation)
                return Unsupported(items);
            bool complete = page.ContinuationToken is null && page.Values.Count <= remaining;
            if (complete || pages >= limits.MaximumPages || items.Count >= limits.MaximumItems)
                return new(items, complete, null);
        }
    }

    private static ManagementInventory<T> Unsupported<T>(List<T> items) where T : notnull =>
        new(items, complete: false, new SecretError(SecretErrorCode.Unsupported));

    private static void Append<TResource, T>(Page<TResource> page, Func<TResource, T> project, List<T> items,
        int maximumItems, CancellationToken cancellationToken)
        where TResource : notnull where T : notnull
    {
        // Validate even overflow rows before publishing a partial page.
        foreach (var resource in page.Values)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var value = project(resource);
            if (items.Count < maximumItems) items.Add(value);
            else if (value is NotificationDeliveryAttribute attribute) attribute.Dispose();
        }
    }

    internal static void ThrowIfCanceled<T>(List<T> items, CancellationToken cancellationToken)
    {
        if (!cancellationToken.IsCancellationRequested) return;
        foreach (var attribute in items.OfType<NotificationDeliveryAttribute>()) attribute.Dispose();
        cancellationToken.ThrowIfCancellationRequested();
    }
}
