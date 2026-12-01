namespace SecretKit.Core;

/// <summary>Request-local effect metadata shared by providers and optional hosting integrations.</summary>
public static class SecretKitRequestOptions
{
    /// <summary>A true value forbids replay even for a nominally read-only HTTP method.</summary>
    public static HttpRequestOptionsKey<bool> NonIdempotentKey { get; } = new("SecretKit.NonIdempotent");
}
