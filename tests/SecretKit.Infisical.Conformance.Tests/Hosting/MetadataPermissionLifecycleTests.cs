using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class MetadataPermissionLifecycleTests
{
    [Test]
    public async Task SourceCloseWaitsForAdmittedLeaseFrameBeforeSigningTerminalOwnership()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = deadline.Token;
        var bodyAllocated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int bodyLength = 0;
        await using var fixture = new InfisicalMetadataPermissionFixture(observeFrameBuffer: bytes =>
        {
            if (bytes.Length == bodyLength) bodyAllocated.TrySetResult();
        });
        var c = InfisicalMetadataPermissionGateTests.Cases().First();
        var root = fixture.Root(c.Operation, c.Variant, c.Boundary);
        using var capability = SecretMaterial.FromText("metadata-capability");
        await using var trial = await MetadataPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root,
            capability, _ => { }, token);
        await trial.BeginAsync(after: false, token);
        var row = trial.Rows(false).Single(r => r.Name == "same-entry");
        var body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            dynamicSecretName = row.Name,
            projectSlug = row.ProjectSlug,
            environmentSlug = row.Environment,
            path = row.Path
        });
        bodyLength = body.Length;
        using var client = new TcpClient();
        await client.ConnectAsync(fixture.Origin.Host, fixture.Origin.Port, token);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes("POST /api/v1/dynamic-secrets/leases HTTP/1.1\r\n" +
            $"Authorization: Bearer observer\r\nContent-Length: {bodyLength}\r\n\r\n"), token);
        await stream.WriteAsync(body.AsMemory(start: 0, length: bodyLength - 1), token);
        await bodyAllocated.Task.WaitAsync(token);

        int owned = fixture.Remaining;
        var close = trial.DisposeAsync().AsTask();
        try
        {
            await Assert.That(fixture.Closes).IsEqualTo(0);
            await Assert.That(close.IsCompleted).IsFalse();
            await Assert.That(fixture.Remaining).IsEqualTo(owned);
        }
        finally { await stream.WriteAsync(body.AsMemory(bodyLength - 1), token); }

        await close.WaitAsync(token); // Verifies the signed owner, its inventory and all four journal seals.
        await Assert.That(fixture.Copies.All(b => b.All(value => value == 0))).IsTrue();
        await Assert.That(fixture.Closes).IsEqualTo(1);
        await Assert.That(fixture.Remaining).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
        using var response = new MemoryStream();
        await stream.CopyToAsync(response, token);
        await Assert.That(Encoding.ASCII.GetString(response.ToArray()).StartsWith(
            "HTTP/1.1 403 Fixture\r\n", StringComparison.Ordinal)).IsTrue();
    }
}
