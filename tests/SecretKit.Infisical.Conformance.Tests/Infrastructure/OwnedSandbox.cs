using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

/// <summary>Test-only ownership boundary; it never provisions or retries a resource.</summary>
internal sealed partial class OwnedSandbox : IDisposable
{
    // Docker Hub linux/amd64 image manifest, not the multi-platform index.
    internal const string AppDigest = "sha256:9f764645381e531586e6a1a1d70baa11957c788ac14ad677e5410d782ac8d204";
    private readonly SecretMaterial _setupToken;

    internal OwnedSandbox(Uri origin, string owner, string organizationId, SecretMaterial setupToken)
    {
        if (origin.Scheme != "http" || origin.Host != "127.0.0.1" || origin.IsDefaultPort ||
            origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            origin.UserInfo.Length != 0)
            throw new InvalidOperationException("An explicit owned IPv4 loopback origin is required.");
        if (!owner.StartsWith("secretkit-sdk-", StringComparison.Ordinal) ||
            owner.Length != "secretkit-sdk-".Length + 8 ||
            owner["secretkit-sdk-".Length..].Any(character => !char.IsAsciiHexDigit(character)))
            throw new InvalidOperationException("An exact owned sandbox identifier is required.");
        if (!Guid.TryParseExact(input: organizationId, format: "D", out _))
            throw new InvalidOperationException("An explicit generated organization is required.");
        Origin = origin;
        Owner = owner;
        OrganizationId = organizationId;
        _setupToken = setupToken.Copy();
    }

    [JsonIgnore] internal Uri Origin { get; }
    [JsonIgnore] internal string Owner { get; }
    [JsonIgnore] internal string OrganizationId { get; }
    [JsonIgnore] internal bool Verified { get; private set; }
    internal SecretMaterial CopySetupToken() => _setupToken.Copy();

    internal async Task VerifyAsync(string workingDirectory, CancellationToken cancellationToken)
    {
        Verified = false;
        nativeInspection = null;
        var pod = await OwnedProcess.RunAsync("podman",
            ["--remote=false", "pod", "inspect", Owner, "--format", "{{json .Labels}}"], workingDirectory, cancellationToken: cancellationToken);
        var image = await OwnedProcess.RunAsync("podman", ["--remote=false", "container", "inspect", Owner + "-app", "--format", "{{.ImageDigest}}"],
            workingDirectory, cancellationToken: cancellationToken);
        var ports = await OwnedProcess.RunAsync("podman", ["--remote=false", "port", Owner + "-app"],
            workingDirectory, cancellationToken: cancellationToken);
        var mounts = await OwnedProcess.RunAsync("podman",
            ["--remote=false", "container", "inspect", Owner + "-app", Owner + "-postgres", Owner + "-redis",
                "--format", "{{json .Mounts}}"], workingDirectory, cancellationToken: cancellationToken);
        var volumes = await OwnedProcess.RunAsync("podman",
            ["--remote=false", "volume", "inspect", Owner + "-postgres-data", Owner + "-redis-data", "--format",
                """{"Name":{{json .Name}},"Driver":{{json .Driver}},"Labels":{{json .Labels}},"Options":{{json .Options}}}"""],
            workingDirectory, cancellationToken: cancellationToken);
        if (pod.ExitCode != 0 || image.ExitCode != 0 || ports.ExitCode != 0 ||
            mounts.ExitCode != 0 || volumes.ExitCode != 0)
            throw new InvalidOperationException("The pinned sandbox image or loopback ingress did not match.");
        ObserveInspection(podLabels: pod.Output, digest: image.Output, ingress: ports.Output, mounts: mounts.Output, volumes: volumes.Output);
        RecordNativeInspection(labels: pod.Output, image: image.Output, ingress: ports.Output, mounts: mounts.Output, volumes: volumes.Output);
    }

    internal void ObserveInspection(string podLabels, string digest, string ingress, string mounts, string volumes)
    {
        Verified = false;
        if (!HasOwnershipLabel(podLabels) ||
            digest.Trim() != AppDigest || ingress.Trim() != $"8080/tcp -> 127.0.0.1:{Origin.Port}" ||
            !HasOwnedStorage(mounts, volumes))
        {
            nativeInspection = null;
            throw new InvalidOperationException("Sandbox ownership was not established.");
        }
        Verified = true;
    }

    private bool HasOwnedStorage(string mounts, string volumes)
    {
        string[] mounted = mounts.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        string[] stored = volumes.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (mounted.Length != 3 || stored.Length != 2) return false;
        try
        {
            using var app = ParseInspection(mounted[0]);
            if (app.RootElement.ValueKind != JsonValueKind.Array || app.RootElement.GetArrayLength() != 0) return false;
            string[] components = ["postgres", "redis"];
            string[] destinations = ["/var/lib/postgresql/data", "/data"];
            for (int index = 0; index < components.Length; index++)
            {
                string name = Owner + "-" + components[index] + "-data";
                using var mountedDocument = ParseInspection(mounted[index + 1]);
                if (mountedDocument.RootElement.ValueKind != JsonValueKind.Array ||
                    mountedDocument.RootElement.GetArrayLength() != 1) return false;
                JsonElement mount = mountedDocument.RootElement[0];
                if (!StringProperty(mount, name: "Type", expected: "volume") || !StringProperty(mount, name: "Name", expected: name) ||
                    !StringProperty(mount, name: "Driver", expected: "local") ||
                    !StringProperty(mount, name: "Destination", expected: destinations[index]) ||
                    !mount.TryGetProperty("RW", out JsonElement writable) || writable.ValueKind != JsonValueKind.True)
                    return false;
                using var volumeDocument = ParseInspection(stored[index]);
                JsonElement volume = volumeDocument.RootElement;
                if (!StringProperty(volume, name: "Name", expected: name) || !StringProperty(volume, name: "Driver", expected: "local") ||
                    !volume.TryGetProperty("Labels", out JsonElement labels) ||
                    !StringProperty(labels, name: "secretkit-sdk-owner", expected: Owner) ||
                    !volume.TryGetProperty("Options", out JsonElement options) ||
                    (options.ValueKind != JsonValueKind.Null &&
                        (options.ValueKind != JsonValueKind.Object || options.EnumerateObject().Any())))
                    return false;
            }
            return true;
        }
        catch (JsonException) { return false; }
    }

    private static bool StringProperty(JsonElement value, string name, string expected) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out JsonElement property) &&
        property.ValueKind == JsonValueKind.String && property.ValueEquals(expected);

    private static JsonDocument ParseInspection(string value) =>
        JsonDocument.Parse(value, new JsonDocumentOptions { AllowDuplicateProperties = false });

    private static bool HasOwnershipLabel(string podLabels)
    {
        try
        {
            using var labels = ParseInspection(podLabels);
            if (labels.RootElement.ValueKind != JsonValueKind.Object)
                return false;

            var owned = false;
            foreach (var label in labels.RootElement.EnumerateObject())
            {
                if (!label.NameEquals("secretkit-sdk-owned"))
                    continue;
                if (owned || label.Value.ValueKind != JsonValueKind.String || label.Value.GetString() != "true")
                    return false;
                owned = true;
            }
            return owned;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public void Dispose() => _setupToken.Dispose();
    public override string ToString() => "[OwnedSandbox]";
}
