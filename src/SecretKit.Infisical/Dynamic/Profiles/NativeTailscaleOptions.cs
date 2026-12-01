namespace SecretKit.Infisical.Dynamic;

/// <summary>Copied Tailscale selectors and key flags, validated against the owning profile's credential type.</summary>
public sealed class NativeTailscaleOptions : NativeProfileOptions
{
    internal bool HasAuthKeyFlags { get; }
    internal bool HasAudience { get; }
    /// <summary>Copies optional tailnet, tags, description and audience; flags are explicit native inputs, not local policy.</summary>
    public NativeTailscaleOptions(string? tailnet = null, IReadOnlyList<string>? tags = null,
        string? description = null, string? audience = null, bool? reusable = null, bool? preauthorized = null)
    {
        HasAuthKeyFlags = reusable is not null || preauthorized is not null;
        HasAudience = audience is not null;
        if (tailnet is not null) Text("tailnet", tailnet, required: true);
        Text("description", description, 50); Text("audience", audience); Strings("tags", tags);
        Flag("reusable", reusable); Flag("preauthorized", preauthorized);
    }
}
