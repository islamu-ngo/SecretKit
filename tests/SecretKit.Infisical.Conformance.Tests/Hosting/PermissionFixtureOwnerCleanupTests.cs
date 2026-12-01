using System.Net.Sockets;
using System.Text;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class PermissionFixtureOwnerCleanupTests
{
    [Test]
    public async Task FaultedTransportStillClearsOwnedImportMaterial()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var fixture = new InfisicalImportPermissionFixture();
        bool disposalAttempted = false;
        try
        {
            using var capability = SecretMaterial.FromText("import-capability");
            var root = fixture.Root(ImportPermissionContract.Operations[0],
                ImportPermissionAction.Read, "independent-effect");
            var source = fixture.Source.CreateClient();
            await source.StepAsync(root, ImportPermissionStep.Reserve, capability, deadline.Token);
            await source.StepAsync(root, ImportPermissionStep.Open, null, deadline.Token);
            var material = fixture.Copies.Where(bytes => bytes.Any(value => value != 0)).ToArray();
            await Assert.That(material.Length).IsGreaterThan(0);

            using var socket = new TcpClient();
            await socket.ConnectAsync(fixture.Origin.Host, fixture.Origin.Port, deadline.Token);
            var stream = socket.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                "GET / HTTP/1.1\r\nHost: fixture\r\nContent-Length: -1\r\nConnection: close\r\n\r\n"),
                deadline.Token);
            await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);

            disposalAttempted = true;
            await Assert.That(async () => await fixture.DisposeAsync()).Throws<NativeCaseFailureException>();
            await Assert.That(material.All(bytes => bytes.All(value => value == 0))).IsTrue();
        }
        finally
        {
            if (!disposalAttempted) await fixture.DisposeAsync();
        }
    }
}
