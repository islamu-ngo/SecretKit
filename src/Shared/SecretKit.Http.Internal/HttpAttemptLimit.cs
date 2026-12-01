namespace SecretKit.Internal;

internal static class HttpAttemptLimit
{
    // The collection owner, not the resilience handler, accounts for each physical dispatch.
    internal static readonly HttpRequestOptionsKey<bool> CountedByCaller = new("SecretKit.CallerCountsAttempts");
}
