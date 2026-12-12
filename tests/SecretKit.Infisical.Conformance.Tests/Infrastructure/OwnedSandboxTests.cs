using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class OwnedSandboxTests
{
    // Docker Hub's linux/amd64 manifest for infisical/infisical:v0.167.14.
    private const string PinnedManifest = "sha256:9f764645381e531586e6a1a1d70baa11957c788ac14ad677e5410d782ac8d204";
    private const string OldManifest = "sha256:44cf26b0b556bc340fd6f86c17404a2ae9ed73e783d3dcd3a53977c54c9c5e83";
    private const string OwnedLabels = """{"secretkit-sdk-owned":"true"}""";
    private const string LoopbackIngress = "8080/tcp -> 127.0.0.1:12345";
    internal const string OwnedMounts = """
        []
        [{"Type":"volume","Name":"secretkit-sdk-12345678-postgres-data","Driver":"local","Destination":"/var/lib/postgresql/data","RW":true}]
        [{"Type":"volume","Name":"secretkit-sdk-12345678-redis-data","Driver":"local","Destination":"/data","RW":true}]
        """;
    internal const string OwnedVolumes = """
        {"Name":"secretkit-sdk-12345678-postgres-data","Driver":"local","Labels":{"secretkit-sdk-owner":"secretkit-sdk-12345678"},"Options":{}}
        {"Name":"secretkit-sdk-12345678-redis-data","Driver":"local","Labels":{"secretkit-sdk-owner":"secretkit-sdk-12345678"},"Options":{}}
        """;

    [Test]
    public async Task PinnedReleaseEstablishesVerifiedOwnership()
    {
        using var sandbox = CreateSandbox();

        sandbox.ObserveInspection(podLabels: OwnedLabels, digest: PinnedManifest, ingress: LoopbackIngress, mounts: OwnedMounts, volumes: OwnedVolumes);

        await Assert.That(sandbox.Verified).IsTrue();
    }

    [Test]
    [Arguments(OwnedLabels, OldManifest, LoopbackIngress)]
    [Arguments("{}", PinnedManifest, LoopbackIngress)]
    [Arguments("""{"secretkit-sdk-owned":true}""", PinnedManifest, LoopbackIngress)]
    [Arguments("""{"secretkit-sdk-owned":"false","secretkit-sdk-owned":"true"}""", PinnedManifest, LoopbackIngress)]
    [Arguments(OwnedLabels, PinnedManifest, "8080/tcp -> 0.0.0.0:12345")]
    [Arguments(OwnedLabels, PinnedManifest, "8080/tcp -> 127.0.0.1:12346")]
    [Arguments(OwnedLabels, PinnedManifest, "8080/udp -> 127.0.0.1:12345")]
    [Arguments(OwnedLabels, PinnedManifest, "8081/tcp -> 127.0.0.1:12345")]
    [Arguments(OwnedLabels, PinnedManifest, LoopbackIngress + "\n5432/tcp -> 127.0.0.1:12346")]
    public async Task UntrustedInspectionDoesNotEstablishOwnership(string labels, string digest, string ingress)
    {
        using var sandbox = CreateSandbox();

        await Assert.That(() => sandbox.ObserveInspection(podLabels: labels, digest, ingress, mounts: OwnedMounts, volumes: OwnedVolumes))
            .Throws<InvalidOperationException>();
        await Assert.That(sandbox.Verified).IsFalse();
    }

    [Test]
    public async Task FailedReinspectionRevokesPreviouslyVerifiedOwnership()
    {
        using var sandbox = CreateSandbox();
        sandbox.ObserveInspection(podLabels: OwnedLabels, digest: OwnedSandbox.AppDigest, ingress: LoopbackIngress, mounts: OwnedMounts, volumes: OwnedVolumes);

        await Assert.That(() => sandbox.ObserveInspection(podLabels: "{}", digest: OwnedSandbox.AppDigest, ingress: LoopbackIngress, mounts: OwnedMounts, volumes: OwnedVolumes))
            .Throws<InvalidOperationException>();
        await Assert.That(sandbox.Verified).IsFalse();
    }

    [Test]
    [Arguments("shared-name")]
    [Arguments("foreign-owner")]
    [Arguments("bind-mount")]
    [Arguments("foreign-driver")]
    [Arguments("bind-options")]
    [Arguments("app-mount")]
    [Arguments("duplicate-key")]
    public async Task UnownedStorageRevokesVerifiedOwnership(string fault)
    {
        using var sandbox = CreateSandbox();
        sandbox.ObserveInspection(podLabels: OwnedLabels, digest: PinnedManifest, ingress: LoopbackIngress, mounts: OwnedMounts, volumes: OwnedVolumes);
        string mounts = OwnedMounts, volumes = OwnedVolumes;
        switch (fault)
        {
            case "shared-name": mounts = mounts.Replace(oldValue: "secretkit-sdk-12345678-postgres-data", newValue: "postgres-data", StringComparison.Ordinal); break;
            case "foreign-owner": volumes = volumes.Replace(oldValue: "secretkit-sdk-owner\":\"secretkit-sdk-12345678", newValue: "secretkit-sdk-owner\":\"secretkit-sdk-87654321", StringComparison.Ordinal); break;
            case "bind-mount": mounts = mounts.Replace(oldValue: "\"Type\":\"volume\"", newValue: "\"Type\":\"bind\"", StringComparison.Ordinal); break;
            case "foreign-driver": volumes = volumes.Replace(oldValue: "\"Driver\":\"local\"", newValue: "\"Driver\":\"other\"", StringComparison.Ordinal); break;
            case "bind-options": volumes = volumes.Replace(oldValue: "\"Options\":{}", newValue: "\"Options\":{\"type\":\"none\",\"device\":\"/foreign\",\"o\":\"bind\"}", StringComparison.Ordinal); break;
            case "app-mount": mounts = mounts.Replace(oldValue: "[]", newValue: "[{}]", StringComparison.Ordinal); break;
            case "duplicate-key": volumes = volumes.Replace(oldValue: "\"Driver\":\"local\"", newValue: "\"Driver\":\"other\",\"Driver\":\"local\"", StringComparison.Ordinal); break;
            default: throw new ArgumentOutOfRangeException(nameof(fault));
        }
        await Assert.That(() => sandbox.ObserveInspection(podLabels: OwnedLabels, digest: PinnedManifest, ingress: LoopbackIngress, mounts, volumes))
            .Throws<InvalidOperationException>();
        await Assert.That(sandbox.Verified).IsFalse();
    }

    private static OwnedSandbox CreateSandbox()
    {
        using var token = SecretMaterial.FromText("generated");
        return new(new Uri("http://127.0.0.1:12345"), owner: "secretkit-sdk-12345678",
            organizationId: "10000000-0000-0000-0000-000000000001", token);
    }

    [Test]
    [Arguments("http://example.com:12345")]
    [Arguments("http://localhost:12345")]
    [Arguments("https://127.0.0.1:12345")]
    [Arguments("http://127.0.0.1")]
    [Arguments("http://127.0.0.1:12345/path")]
    [Arguments("http://127.0.0.1:12345?production=true")]
    [Arguments("http://user:password@127.0.0.1:12345")]
    public async Task UntrustedOriginsFailBeforeAnyProcessOrDispatch(string origin)
    {
        using var token = SecretMaterial.FromText("generated");
        await Assert.That(() => new OwnedSandbox(new Uri(origin), owner: "secretkit-sdk-12345678",
            organizationId: "10000000-0000-0000-0000-000000000001", token)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("unrelated")]
    [Arguments("secretkit-sdk-1234567z")]
    [Arguments("secretkit-sdk-12345678/other")]
    public async Task NonownedIdentifiersFailBeforeAnyProcessOrDispatch(string owner)
    {
        using var token = SecretMaterial.FromText("generated");
        await Assert.That(() => new OwnedSandbox(new Uri("http://127.0.0.1:12345"), owner,
            organizationId: "10000000-0000-0000-0000-000000000001", token)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task FixtureFormattingAndSerializationDoNotExportAuthority()
    {
        string generated = Guid.NewGuid().ToString("N");
        using var token = SecretMaterial.FromText(generated);
        using var sandbox = new OwnedSandbox(new Uri("http://127.0.0.1:12345"), owner: "secretkit-sdk-12345678",
            organizationId: "10000000-0000-0000-0000-000000000001", token);
        token.Dispose();
        using var copied = sandbox.CopySetupToken();
        await Assert.That(copied.Reveal()).IsEqualTo(generated);
        await Assert.That(JsonSerializer.Serialize(sandbox)).IsEqualTo("{}");
        await Assert.That(sandbox.ToString()).IsEqualTo("[OwnedSandbox]");
    }
}
