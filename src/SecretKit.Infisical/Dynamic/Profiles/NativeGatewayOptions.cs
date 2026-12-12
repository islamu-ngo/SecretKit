namespace SecretKit.Infisical.Dynamic;

/// <summary>Fields to send as explicit nulls when changing native gateway selection.</summary>
public readonly record struct NativeGatewayClear
{
    /// <summary>Remove the individual gateway selection.</summary>
    public bool GatewayId { get; init; }
    /// <summary>Remove the gateway pool selection.</summary>
    public bool GatewayPoolId { get; init; }

    internal void Validate(string? gatewayId, string? gatewayPoolId)
    {
        if (GatewayId && gatewayId is not null || GatewayPoolId && gatewayPoolId is not null)
            throw new ArgumentException("Contradictory native gateway selection.");
    }
}

/// <summary>Explicit gateway selection or clearing for a typed native profile.</summary>
public sealed class NativeGatewayOptions : NativeProfileOptions
{
    /// <summary>Copies selected gateway identifiers; clear flags send null and cannot accompany a value for the same field.</summary>
    public NativeGatewayOptions(string? gatewayId = null, string? gatewayPoolId = null,
        NativeGatewayClear clear = default)
    {
        clear.Validate(gatewayId, gatewayPoolId);
        Text(field: "gatewayId", value: gatewayId); Text(field: "gatewayPoolId", value: gatewayPoolId);
        if (clear.GatewayId) Null("gatewayId");
        if (clear.GatewayPoolId) Null("gatewayPoolId");
    }
}
