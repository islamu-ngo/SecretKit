namespace SecretKit.Infisical.Dynamic;

/// <summary>Independent Tailscale auth-key settings. Null omits a setting in optional inputs.</summary>
public readonly record struct NativeTailscaleKeySettings
{
    /// <summary>Whether the provider should allow reuse.</summary>
    public bool? Reusable { get; init; }
    /// <summary>Whether nodes should be preauthorized by the provider.</summary>
    public bool? Preauthorized { get; init; }
}

/// <summary>Copied Tailscale selectors and key flags, validated against the owning profile's credential type.</summary>
public sealed class NativeTailscaleOptions : NativeProfileOptions
{
    internal bool HasAuthKeyFlags { get; }
    internal bool HasAudience { get; }
    /// <summary>Copies optional tailnet, tags, description and audience; flags are explicit native inputs, not local policy.</summary>
    public NativeTailscaleOptions(string? tailnet = null, IReadOnlyList<string>? tags = null,
        string? description = null, string? audience = null, NativeTailscaleKeySettings settings = default)
    {
        HasAuthKeyFlags = settings.Reusable is not null || settings.Preauthorized is not null;
        HasAudience = audience is not null;
        if (tailnet is not null) Text(field: "tailnet", value: tailnet, required: true);
        Text(field: "description", value: description, 50); Text(field: "audience", value: audience); Strings("tags", tags);
        Flag("reusable", settings.Reusable); Flag("preauthorized", settings.Preauthorized);
    }
}
