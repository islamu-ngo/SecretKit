namespace SecretKit.Infisical.Dynamic;

/// <summary>One copied AWS tag used in typed IAM options.</summary>
public sealed class NativeAwsTag : NativeProfileOptions
{
    /// <summary>Copies a bounded nonempty tag key and optional value.</summary>
    public NativeAwsTag(string key, string? value = null)
    {
        Text(field: "key", value: key, 255, required: true); Text(field: "value", value, 1020);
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
        Text(field: "awsPath", value: awsPath); Text(field: "permissionBoundaryPolicyArn", value: permissionBoundaryPolicyArn);
        Text(field: "policyArns", value: policyArns); Text(field: "policyDocument", value: policyDocument); Text(field: "userGroups", value: userGroups);
        Text(field: "sessionPolicyArns", value: sessionPolicyArns); Text(field: "sessionPolicyDocument", value: sessionPolicyDocument);
        Objects("tags", tags);
    }
}
