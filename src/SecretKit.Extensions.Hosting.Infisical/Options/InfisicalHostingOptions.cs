using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical;

namespace SecretKit.Extensions.Hosting.Infisical;

/// <summary>Host composition of an explicit immutable runtime selection and one bootstrap material factory.</summary>
/// <remarks>The factory transfers freshly owned material and is invoked at most once per runtime.
/// Registration and options validation perform no credential acquisition or network I/O.</remarks>
public sealed class InfisicalHostingOptions
{
    /// <summary>Opts into one sequential retry for transient, explicitly marked, body-free single reads.
    /// The second observation can return a newer revision. Disabled by default.</summary>
    public bool RetryReads { get; set; }

    /// <summary>Uses an isolated SDK-primary factory even without retry. Read retry implies this selection.</summary>
    public bool UseHttpClientFactory { get; set; }

    /// <summary>Explicit identity, origin, network and independently established lifetime policy.</summary>
    [JsonIgnore]
    public InfisicalRuntimeOptions? Runtime { get; set; }

    /// <summary>Transfers one newly owned bootstrap material when authentication is explicitly admitted.</summary>
    [JsonIgnore]
    public Func<CancellationToken, ValueTask<SecretMaterial>>? ClientSecret { get; set; }

    /// <summary>Returns a fixed label without selected coordinates or credentials.</summary>
    public override string ToString() => "[InfisicalHostingOptions]";
}
