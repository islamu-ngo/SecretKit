namespace SecretKit.Infisical.Dynamic;

/// <summary>Explicit gateway selection or clearing for a typed native profile.</summary>
public sealed class NativeGatewayOptions : NativeProfileOptions
{
    /// <summary>Copies selected gateway identifiers; clear flags send null and cannot accompany a value for the same field.</summary>
    public NativeGatewayOptions(string? gatewayId = null, string? gatewayPoolId = null,
        bool clearGatewayId = false, bool clearGatewayPoolId = false)
    {
        if (clearGatewayId && gatewayId is not null || clearGatewayPoolId && gatewayPoolId is not null)
            throw new ArgumentException("Contradictory native gateway selection.");
        Text("gatewayId", gatewayId); Text("gatewayPoolId", gatewayPoolId);
        if (clearGatewayId) Null("gatewayId");
        if (clearGatewayPoolId) Null("gatewayPoolId");
    }
}
