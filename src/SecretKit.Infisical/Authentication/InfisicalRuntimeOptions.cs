using System.Text.Json.Serialization;
using SecretKit.Infisical.Internal.Authentication;
using SecretKit.Infisical.Internal.Transport;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Immutable, explicit runtime context and independently established lifetime policy.</summary>
/// <remarks>Selection grants no provider authority. No option discovers credentials or starts maintenance.</remarks>
public sealed class InfisicalRuntimeOptions
{
    /// <summary>The explicitly selected provider origin.</summary>
    [JsonIgnore]
    public required Uri Origin { get; init; }

    /// <summary>The explicit Universal Auth client identity, required only for bootstrap opening; token handoff may omit it.</summary>
    [JsonIgnore]
    public string ClientId { get; init; } = string.Empty;

    /// <summary>The optional explicitly selected organization.</summary>
    [JsonIgnore]
    public string? OrganizationSlug { get; init; }

    /// <summary>Independently established policy for opening; a reported zero maximum does not establish periodicity.</summary>
    public InfisicalTokenLifetime Lifetime { get; init; }

    /// <summary>Independently verified periodic interval when opening a periodic session.</summary>
    public TimeSpan? Period { get; init; }

    /// <summary>Optional independently established absolute ceiling for periodic policy.</summary>
    public DateTimeOffset? AbsoluteLifetimeLimit { get; init; }

    /// <summary>Positive renewal margin, at most one day; reads never initiate renewal.</summary>
    public TimeSpan RenewBefore { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Explicit renewal request timeout, positive and at most one minute.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Frozen networking selection shared by owned children; supplied pipelines remain host-owned.</summary>
    [JsonIgnore]
    public InfisicalNetworkOptions Network { get; init; } = new();

    /// <summary>Clock for admission, expiry and the original aggregate shutdown deadline.</summary>
    [JsonIgnore]
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Checks the host's opening policy and any current periodic ceiling without acquiring credentials.</summary>
    /// <remarks>Validate bootstrap context separately. Fresh lifetime starts at login dispatch.
    /// Supplied tokens require their own original issuance evidence.</remarks>
    public bool HasValidOpeningPolicy()
    {
        if (!HasValidRenewalMargin) return false;
        if (Lifetime == InfisicalTokenLifetime.Finite) return Period is null && AbsoluteLifetimeLimit is null;
        if (Lifetime != InfisicalTokenLifetime.Periodic || Period is not { } period ||
            period <= RenewBefore || period > TimeSpan.FromDays(36500)) return false;
        if (AbsoluteLifetimeLimit is not { } ceiling) return true;
        try { return ceiling > TimeProvider.GetUtcNow(); }
        catch (Exception error) when (SessionRetirement.Fatal(error) is null) { return false; }
    }

    private bool HasValidRenewalMargin => RenewBefore > TimeSpan.Zero && RenewBefore <= TimeSpan.FromDays(1);

    /// <summary>Validates bootstrap context, origin and budgets without acquiring credentials or performing I/O.</summary>
    /// <remarks>Opening still requires separately admitted lifetime evidence and provider authorization.</remarks>
    /// <exception cref="ArgumentException">The context, transport selection or budgets are invalid.</exception>
    public void ValidateForBootstrap()
    {
        ValidateTransport();
        ValidateIdentifier(ClientId);
        ValidateContext();
    }

    /// <summary>Validates supplied-token context without requiring a bootstrap client identity or acquiring credentials.</summary>
    /// <remarks>The token's admitted lifetime evidence is validated separately.</remarks>
    /// <exception cref="ArgumentException">The context, transport selection or budgets are invalid.</exception>
    public void ValidateForTokenHandoff()
    {
        ValidateTransport();
        ValidateContext();
    }

    private void ValidateTransport()
    {
        ArgumentNullException.ThrowIfNull(Origin);
        ArgumentNullException.ThrowIfNull(Network);
        ArgumentNullException.ThrowIfNull(TimeProvider);
        InfisicalTransportBinding.ValidateOrigin(Origin, Network);
    }

    private static void ValidateIdentifier(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 1024 || value.Any(char.IsControl))
            throw new ArgumentException("Invalid runtime context or budget.");
    }

    private void ValidateContext()
    {
        if (OrganizationSlug is { } organization &&
                (organization.Length is < 1 or > 64 || organization.Any(char.IsControl)) ||
            !HasValidRenewalMargin ||
            !TransferLimits.IsValidTimeout(RequestTimeout) ||
            !TransferLimits.IsValidByteBudget(Network.MaximumResponseBytes) ||
            !TransferLimits.IsValidTimeout(Network.ShutdownTimeout))
            throw new ArgumentException("Invalid runtime context or budget.");
    }

    /// <summary>Returns a fixed label without selected coordinates or identity.</summary>
    public override string ToString() => "[InfisicalRuntimeOptions]";
}
