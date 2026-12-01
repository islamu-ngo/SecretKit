using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class PermissionFixtureHttpServerTests
{
    [Test]
    [Arguments(0)]
    [Arguments(131072)]
    public async Task CompleteFrameDispatchesActualMaterialAndRetiresSocket(int length)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var copies = new ConcurrentBag<byte[]>();
        string payload = length == 0 ? "" : "{\"id\":7}".PadRight(length);
        await using var server = new PermissionFixtureHttpServer((method, uri, bearer, document, raw) =>
        {
            bool bound = method == "POST" && uri.PathAndQuery == "/permission?q=1" && bearer == "wire-marker"
                && document.GetRawText() == (length == 0 ? "{}" : "{\"id\":7}")
                && raw.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(payload));
            return (bound ? 207 : 400, new { bound });
        }, copies.Add);
        using var client = new TcpClient();
        await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
        var stream = client.GetStream();
        string headers = $"POST /permission?q=1 HTTP/1.1\r\nauthorization: Bearer wire-marker\r\ncontent-length: {length}\r\nConnection: close\r\nX-Pad: ";
        if (length == 0) headers = headers.PadRight(32768 - 4, 'x');
        await stream.WriteAsync(Encoding.ASCII.GetBytes(headers + "\r\n\r\n"), deadline.Token);
        await stream.WriteAsync(Encoding.UTF8.GetBytes(payload), deadline.Token);

        using var response = new MemoryStream();
        await stream.CopyToAsync(response, deadline.Token); // EOF, not just the advertised length.
        string[] parts = Encoding.UTF8.GetString(response.ToArray()).Split("\r\n\r\n");
        await Assert.That(parts[0]).IsEqualTo($"HTTP/1.1 207 Fixture\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(parts[1])}\r\nConnection: close");
        using var result = JsonDocument.Parse(parts[1]);
        await Assert.That(result.RootElement.GetProperty("bound").GetBoolean()).IsTrue();
        await server.DrainAsync();
        await Assert.That(copies.Select(b => b.Length).Order().SequenceEqual(new[] { 32768, length, Encoding.UTF8.GetByteCount(parts[1]) }.Order())).IsTrue();
        await Assert.That(copies.All(b => b.All(value => value == 0))).IsTrue();
    }

    [Test]
    [Arguments("Bearer wire-marker", 200)]
    [Arguments("Basic wire-marker", 403)]
    [Arguments("bearer wire-marker", 403)]
    public async Task OnlyTheExpectedBearerSchemeSuppliesTheFixturePrincipal(string authorization, int status)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var server = new PermissionFixtureHttpServer(
            (_, _, bearer, _, _) => (bearer == "wire-marker" ? 200 : 403, new { }), static _ => { });
        using var client = new TcpClient();
        await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"GET /permission HTTP/1.1\r\nAuthorization: {authorization}\r\nConnection: close\r\n\r\n"), deadline.Token);

        using var response = new StreamReader(stream);
        await Assert.That(await response.ReadLineAsync(deadline.Token)).IsEqualTo($"HTTP/1.1 {status} Fixture");
    }

    [Test]
    public async Task TwoMutationsShareOneSocketUntilIdleDrainRetiresIt()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var copies = new ConcurrentBag<byte[]>();
        int total = 0;
        await using var server = new PermissionFixtureHttpServer((_, _, _, json, _) =>
            (200, total += json.GetInt32()), copies.Add);
        using var client = new TcpClient();
        await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
        var stream = client.GetStream();
        foreach (var (body, sum) in new[] { (2, 2), (3, 5) })
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n{body}"), deadline.Token);
            string expected = $"HTTP/1.1 200 Fixture\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n{sum}";
            var bytes = new byte[Encoding.ASCII.GetByteCount(expected)];
            await stream.ReadExactlyAsync(bytes, deadline.Token);
            await Assert.That(Encoding.ASCII.GetString(bytes)).IsEqualTo(expected);
        }
        await server.DrainAsync().WaitAsync(deadline.Token);
        await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);
        await Assert.That(copies.Count).IsEqualTo(6);
        await Assert.That(copies.All(b => b.All(value => value == 0))).IsTrue();
    }

    [Test]
    public async Task DrainWaitsForAdmittedMutationBeforeOwnerRetires()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var bodyAdmitted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var copies = new ConcurrentBag<byte[]>();
        int stored = 0;
        await using var server = new PermissionFixtureHttpServer((_, _, _, json, _) =>
            (201, stored = json.GetInt32()), bytes =>
            {
                copies.Add(bytes);
                if (bytes.Length == 2) bodyAdmitted.TrySetResult();
            });
        using var client = new TcpClient();
        await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
        var stream = client.GetStream();
        await stream.WriteAsync("POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n4"u8.ToArray(), deadline.Token);
        await bodyAdmitted.Task.WaitAsync(deadline.Token);
        var drain = server.DrainAsync();
        await Assert.That(drain.IsCompleted).IsFalse();
        await stream.WriteAsync("2"u8.ToArray(), deadline.Token);
        await drain.WaitAsync(deadline.Token);
        await Assert.That(stored).IsEqualTo(42);
        using var response = new MemoryStream();
        await stream.CopyToAsync(response, deadline.Token);
        await Assert.That(Encoding.ASCII.GetString(response.ToArray())).IsEqualTo(
            "HTTP/1.1 201 Fixture\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n42");
        await Assert.That(copies.All(b => b.All(value => value == 0))).IsTrue();
    }

    [Test]
    public async Task ConcurrentDisposalJoinsDispatchBeforeOwnerRetires()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var copies = new ConcurrentBag<byte[]>();
        int stored = 0;
        await using var server = new PermissionFixtureHttpServer((_, _, _, json, _) =>
        {
            entered.SetResult();
            release.Wait(deadline.Token);
            return (200, stored = json.GetInt32());
        }, copies.Add);
        using var client = new TcpClient();
        await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
        await client.GetStream().WriteAsync("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n7"u8.ToArray(), deadline.Token);
        await entered.Task.WaitAsync(deadline.Token);
        var drain = server.DrainAsync();
        var first = server.DisposeAsync().AsTask();
        var second = server.DisposeAsync().AsTask();
        try { await Assert.That(drain.IsCompleted || first.IsCompleted || second.IsCompleted).IsFalse(); }
        finally { release.Set(); }
        await Task.WhenAll(drain, first, second).WaitAsync(deadline.Token);
        await Assert.That(stored).IsEqualTo(7);
        await Assert.That(copies.Count).IsEqualTo(3);
        await Assert.That(copies.All(b => b.All(value => value == 0))).IsTrue();
    }

    [Test]
    [Arguments(-1)]
    [Arguments(131073)]
    public async Task InvalidLengthFaultsTheDrainBeforeBodyAllocation(int length)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var copies = new ConcurrentBag<byte[]>();
        var server = new PermissionFixtureHttpServer((_, _, _, _, _) => throw new InvalidOperationException(), copies.Add);
        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n"), deadline.Token);
            client.Client.Shutdown(SocketShutdown.Send);
            await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);
        }
        finally
        {
            await Assert.That(async () => await server.DisposeAsync()).Throws<NativeCaseFailureException>();
        }
        await Assert.That(copies.Single().All(value => value == 0)).IsTrue();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task IncompleteBodyIsRetiredWithoutDispatch(bool shutdown)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var bodyRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var copies = new ConcurrentBag<byte[]>();
        var server = new PermissionFixtureHttpServer((_, _, _, _, _) => throw new InvalidOperationException(), bytes =>
        {
            copies.Add(bytes);
            if (bytes.Length == 10) bodyRead.TrySetResult();
        });
        using var client = new TcpClient();
        NetworkStream stream;
        try
        {
            await client.ConnectAsync(server.Origin.Host, server.Origin.Port, deadline.Token);
            stream = client.GetStream();
            await stream.WriteAsync("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n"u8.ToArray(), deadline.Token);
            await bodyRead.Task.WaitAsync(deadline.Token);
            if (!shutdown)
            {
                await stream.WriteAsync("{"u8.ToArray(), deadline.Token);
                client.Client.Shutdown(SocketShutdown.Send);
                await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);
            }
        }
        finally
        {
            await server.DisposeAsync().AsTask().WaitAsync(deadline.Token);
        }
        await Assert.That(await stream.ReadAsync(new byte[1], deadline.Token)).IsEqualTo(0);
        await Assert.That(copies.Count).IsEqualTo(2);
        await Assert.That(copies.All(b => b.All(value => value == 0))).IsTrue();
    }
}
