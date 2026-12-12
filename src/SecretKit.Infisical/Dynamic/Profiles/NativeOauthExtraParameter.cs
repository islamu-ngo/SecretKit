namespace SecretKit.Infisical.Dynamic;

/// <summary>One bounded copied OAuth extra-parameter pair.</summary>
public sealed class NativeOauthExtraParameter : NativeProfileOptions
{
    /// <summary>Copies a nonempty key and value without sending a token request.</summary>
    public NativeOauthExtraParameter(string key, string value)
    {
        Text(field: "key", value: key, 128, required: true); Text(field: "value", value, 2048, required: true);
    }
}
