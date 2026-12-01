namespace SecretKit.Infisical.Dynamic;

/// <summary>One copied AWS tag used in typed IAM options.</summary>
public sealed class NativeAwsTag : NativeProfileOptions
{
    /// <summary>Copies a bounded nonempty tag key and optional value.</summary>
    public NativeAwsTag(string key, string? value = null)
    {
        Text("key", key, 255, true); Text("value", value, 1020);
    }
}

/// <summary>Copied AWS IAM policy, group, tag and session fields; no AWS calls or local policy enforcement.</summary>
public sealed class NativeAwsIamOptions : NativeProfileOptions
{
    internal bool HasSessionPolicy { get; }
    /// <summary>Copies only explicit policy fields and nested tags; the owning profile validates session-policy compatibility.</summary>
    public NativeAwsIamOptions(string? awsPath = null, string? permissionBoundaryPolicyArn = null,
        string? policyArns = null, string? policyDocument = null, string? userGroups = null,
        IReadOnlyList<NativeAwsTag>? tags = null, string? sessionPolicyArns = null,
        string? sessionPolicyDocument = null)
    {
        HasSessionPolicy = sessionPolicyArns is not null || sessionPolicyDocument is not null;
        Text("awsPath", awsPath); Text("permissionBoundaryPolicyArn", permissionBoundaryPolicyArn);
        Text("policyArns", policyArns); Text("policyDocument", policyDocument); Text("userGroups", userGroups);
        Text("sessionPolicyArns", sessionPolicyArns); Text("sessionPolicyDocument", sessionPolicyDocument);
        Objects("tags", tags);
    }
}
