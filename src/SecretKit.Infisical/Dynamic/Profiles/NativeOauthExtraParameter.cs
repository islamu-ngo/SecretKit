namespace SecretKit.Infisical.Dynamic;

/// <summary>One bounded copied OAuth extra-parameter pair.</summary>
public sealed class NativeOauthExtraParameter : NativeProfileOptions
{
    /// <summary>Copies a nonempty key and value without sending a token request.</summary>
    public NativeOauthExtraParameter(string key, string value)
    {
        Text("key", key, 128, true); Text("value", value, 2048, true);
    }
}
