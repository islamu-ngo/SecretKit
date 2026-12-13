using SecretKit.Core;

namespace SecretKit.Internal;

internal static class HttpOperationMetadata
{
    internal static readonly HttpRequestOptionsKey<SecretOperationSemantics> Key = new("SecretKit.OperationSemantics");

    internal static void MarkMutation(HttpRequestMessage request) =>
        request.Options.Set(Key, SecretOperationSemantics.MayMutate);

    internal static bool AllowsReadRetry(IReadOnlyDictionary<string, object?> options) =>
        options.TryGetValue(Key.Key, out object? value) && value is SecretOperationSemantics.ReadOnly &&
        (!options.TryGetValue(HttpAttemptLimit.CountedByCaller.Key, out object? counted) || counted is false);
}
