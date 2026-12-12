namespace SecretKit.Infisical.Dynamic;

/// <summary>Owned Couchbase cluster/role inputs with copied bucket and password requirements.</summary>
public sealed class NativeCouchbaseDefinitionProfile : InfisicalDynamicProfile
{
    /// <summary>Copies API authority and cluster selectors; validates the stricter native Couchbase password requirements.</summary>
    public NativeCouchbaseDefinitionProfile(string url, string apiKey, string organizationId, string projectId,
        string clusterId, IReadOnlyList<string> roles, NativeCouchbaseBuckets? buckets = null,
        NativePasswordRequirements? passwordRequirements = null, Uri? trustedEndpointOrigin = null) : base(InfisicalDynamicProvider.Couchbase)
    {
        Endpoint(field: "url", value: url, trustedEndpointOrigin); Text(field: "auth.apiKey", value: apiKey); Text(field: "orgId", value: organizationId);
        Text(field: "projectId", value: projectId); Text(field: "clusterId", value: clusterId); Strings("roles", roles);
        Options(buckets); PasswordRequirements(passwordRequirements, couchbase: true);
    }
}

/// <summary>Copied Couchbase scope and optional collection selectors.</summary>
public sealed class NativeCouchbaseScope : NativeProfileOptions
{
    /// <summary>Copies a nonempty scope name and a bounded collection list.</summary>
    public NativeCouchbaseScope(string name, IReadOnlyList<string>? collections = null)
    {
        Text(field: "name", value: name, required: true); Strings("collections", collections);
    }
}

/// <summary>Copied Couchbase bucket with independently owned nested scope options.</summary>
public sealed class NativeCouchbaseBucket : NativeProfileOptions
{
    /// <summary>Copies the bucket name and nested scopes; callers retain their original scope objects.</summary>
    public NativeCouchbaseBucket(string name, IReadOnlyList<NativeCouchbaseScope>? scopes = null)
    {
        Text(field: "name", value: name, required: true); Objects("scopes", scopes);
    }
}

/// <summary>Explicit native text or structured bucket selection, never an arbitrary object map.</summary>
public sealed class NativeCouchbaseBuckets : NativeProfileOptions
{
    private NativeCouchbaseBuckets(string value) => Text(field: "buckets", value, required: true);
    private NativeCouchbaseBuckets(IReadOnlyList<NativeCouchbaseBucket> values)
    {
        ArgumentNullException.ThrowIfNull(values); Objects("buckets", values);
    }
    /// <summary>Copies the native bucket text form.</summary>
    public static NativeCouchbaseBuckets FromText(string value) => new(value);
    /// <summary>Copies a bounded structured bucket list and its nested fields.</summary>
    public static NativeCouchbaseBuckets FromBuckets(IReadOnlyList<NativeCouchbaseBucket> values) => new(values);
}
