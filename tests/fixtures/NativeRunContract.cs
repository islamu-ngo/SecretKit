using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.TestFixtures;

public enum NativeIdentityRole { Setup, Runtime, Denied, Administrative, Observer }

public sealed record NativeProviderScope
{
    public required string Label { get; init; }
    public required string Provider { get; init; }
    public required string Deployment { get; init; }
    public required string ApiVersion { get; init; }
    public required string RuntimeIdentity { get; init; }
    public required string ObserverIdentity { get; init; }
    public required string SetupIdentity { get; init; }
    public required string DeniedIdentity { get; init; }
    public required string AdministrativeIdentity { get; init; }
}

public sealed record NativePrerequisiteKey(string Provider, string Scope, string Prerequisite);
public sealed record NativePrerequisiteResult(string Provider, string Scope, string Prerequisite, bool Confirmed);

public sealed record NativeRunRequest
{
    public required string Policy { get; init; }
    public required string Purpose { get; init; }
    public required string Provider { get; init; }
    public required string Kind { get; init; }
    public required string Platform { get; init; }
    public required string Version { get; init; }
    public required string SourceCommit { get; init; }
    public required string ScopeSha256 { get; init; }
    public required long RunId { get; init; }
    public required int RunAttempt { get; init; }
    public required long JobId { get; init; }
    public required NativeProviderScope[] Scopes { get; init; }
    public required NativeCaseDefinition[] Expected { get; init; }
    public required NativePrerequisiteKey[] Prerequisites { get; init; }

    [JsonIgnore] public JsonElement FixtureSettings { get; init; }
    public override string ToString() => "[NativeRunRequest]";

    public void Validate()
    {
        bool preview = Policy == "infisical-free-preview";
        if (Policy is not ("complete-live" or "infisical-free-preview") ||
            preview && (Purpose != "release-observation" || Provider != "Infisical") ||
            Purpose is not ("development-observation" or "release-observation") ||
            Provider is not ("Infisical" or "AzureKeyVault") ||
            Kind is not ("native-operations" or "live-conformance") ||
            Platform is not ("linux-x64-net10.0" or "windows-x64-net10.0") ||
            string.IsNullOrWhiteSpace(Version) || !Hash(SourceCommit, 40) || !Hash(ScopeSha256, 64) ||
            (Purpose == "release-observation" ? RunId <= 0 || RunAttempt <= 0 || JobId <= 0
                : RunId != 0 || RunAttempt != 0 || JobId != 0) ||
            Scopes.Length is 0 or > 64 || Expected.Length is 0 or > 65536 ||
            Scopes.Any(s => s.Provider != Provider || !ValidScope(s)) ||
            Scopes.Select(s => s.Label).Distinct(StringComparer.Ordinal).Count() != Scopes.Length ||
            Expected.Any(d => d.Key.Provider != Provider || !Scopes.Any(s => s.Label == d.Key.Scope) ||
                (preview ? d.ObservationKind is not ("real-provider" or "controlled-fault" or "local-refusal")
                    : d.ObservationKind is not null) ||
                string.IsNullOrWhiteSpace(d.Member) || d.Member.Length > 4096 ||
                !Label(d.Key.Operation) || string.IsNullOrWhiteSpace(d.Key.Variant) ||
                d.Key.Variant.Length > 4096 || !Label(d.Key.Case)) ||
            Expected.Select(d => d.Key).Distinct().Count() != Expected.Length ||
            Prerequisites.Length > 65536 ||
            Prerequisites.Any(p => p.Provider != Provider || !Scopes.Any(s => s.Label == p.Scope) ||
                !Label(p.Prerequisite)) || Prerequisites.Distinct().Count() != Prerequisites.Length)
            throw new InvalidOperationException("native-request-contract");
    }

    internal static bool ValidScope(NativeProviderScope s)
    {
        string[] identities = [s.SetupIdentity, s.RuntimeIdentity, s.DeniedIdentity,
            s.AdministrativeIdentity, s.ObserverIdentity];
        return Label(s.Label) && Label(s.Deployment) && Label(s.ApiVersion) &&
            identities.All(Label) && identities.Distinct(StringComparer.Ordinal).Count() == 5;
    }

    internal static bool Label(string value) => value is { Length: > 0 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');
    private static bool Hash(string value, int length) => value is not null && value.Length == length &&
        value.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
}

public sealed record NativeInstallationResult(string OperatingSystem, string Architecture, string Framework);
public sealed record NativeLifetimeObservation
{
    public required string IssuanceSha256 { get; init; }
    public required DateTimeOffset RequestStartedAt { get; init; }
    public required DateTimeOffset ReplyAt { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
    public required DateTimeOffset RenewedExpiresAt { get; init; }
    public required DateTimeOffset ExpiryObservedAt { get; init; }
    public required int MaximumTtlSeconds { get; init; }
}

public sealed record NativeRunResult
{
    public required string Policy { get; init; }
    public required string Purpose { get; init; }
    public required string Provider { get; init; }
    public required string Kind { get; init; }
    public required string Platform { get; init; }
    public required string Version { get; init; }
    public required string SourceCommit { get; init; }
    public required string ScopeSha256 { get; init; }
    public required long RunId { get; init; }
    public required int RunAttempt { get; init; }
    public required long JobId { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset CompletedAt { get; init; }
    public required NativeCaseResult[] Cases { get; init; }
    public required NativePrerequisiteResult[] Prerequisites { get; init; }
    public required NativeInstallationResult Installation { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public NativeLifetimeObservation? LifetimeObservation { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DeniedUseSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RecreatedUseSha256 { get; init; }
}

public sealed record NativeRunEnvelope(NativeRunRequest Request, JsonElement FixtureSettings)
{
    public override string ToString() => "[NativeRunEnvelope]";
}

public static class NativeRunProtocol
{
    public const int MaximumBytes = 32 * 1024 * 1024;
    internal const int ResultBytes = 16 * 1024 * 1024;
    public static JsonSerializerOptions JsonOptions { get; } = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        IgnoreReadOnlyProperties = true,
        MaxDepth = 32
    };

    internal static async Task<byte[]> ReadBoundedAsync(Stream stream, CancellationToken token)
    {
        byte[] chunk = new byte[8192];
        byte[] buffer = [];
        int length = 0;
        try
        {
            int count;
            while ((count = await stream.ReadAsync(chunk, token).ConfigureAwait(false)) != 0)
            {
                if (count > MaximumBytes - length) throw new InvalidOperationException("native-input-size");
                int required = length + count;
                if (required > buffer.Length)
                {
                    byte[] next = new byte[Math.Min(val1: MaximumBytes, val2: Math.Max(val1: required, val2: buffer.Length * 2))];
                    buffer.AsSpan(start: 0, length).CopyTo(next);
                    CryptographicOperations.ZeroMemory(buffer);
                    buffer = next;
                }
                chunk.AsSpan(start: 0, length: count).CopyTo(buffer.AsSpan(length));
                length = required;
            }
            return buffer.AsSpan(start: 0, length).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    internal static NativeRunEnvelope DecodePrivateInput(byte[] ownedFrame)
    {
        try { return Parse<NativeRunEnvelope>(ownedFrame); }
        finally { CryptographicOperations.ZeroMemory(ownedFrame); }
    }

    public static T Parse<T>(byte[] bytes)
    {
        if (bytes.Length is 0 or > MaximumBytes) throw new InvalidOperationException("native-input-size");
        using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 });
        RejectDuplicates(document.RootElement);
        return JsonSerializer.Deserialize<T>(bytes, JsonOptions) ?? throw new InvalidOperationException("native-input-contract");
    }

    public static void RejectDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidOperationException("native-input-duplicate");
                RejectDuplicates(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (JsonElement item in element.EnumerateArray()) RejectDuplicates(item);
    }
}

public sealed class NativePrerequisiteObservations
{
    private readonly Dictionary<NativePrerequisiteKey, bool> observed = [];
    public void Confirm(string provider, string scope, string prerequisite, NativeObservation observation)
    {
        if (!NativeRunRequest.Label(scope) || !NativeRunRequest.Label(prerequisite))
            throw new InvalidOperationException("native-prerequisite-contract");
        lock (observed)
        {
            var key = new NativePrerequisiteKey(provider, scope, prerequisite);
            bool matched = observation == NativeObservation.Matched;
            observed[key] = observed.TryGetValue(key, out bool previous) ? previous && matched : matched;
        }
    }

    public NativePrerequisiteResult[] Results(IReadOnlyList<NativePrerequisiteKey> expected)
    {
        lock (observed)
            return expected.Select(p => new NativePrerequisiteResult(p.Provider, p.Scope, p.Prerequisite,
                observed.GetValueOrDefault(p))).ToArray();
    }
}
