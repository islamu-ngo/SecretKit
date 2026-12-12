using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class PermissionFixtureHttpServer : IAsyncDisposable
{
    // The owner consumes the borrowed JSON and bytes synchronously under its own policy lock.
    internal delegate (int Status, object Body) Dispatch(string method, Uri uri, string bearer, JsonElement json, byte[] body);

    private readonly Dispatch dispatch;
    private readonly Action<byte[]> track;
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly object gate = new();
    private readonly List<(CancellationTokenSource Retire, Task Work)> connections = [];
    private readonly Task accept;
    private readonly Lazy<Task> disposal;
    internal Uri Origin { get; }
    internal CancellationToken Stopping => shutdown.Token;

    internal PermissionFixtureHttpServer(Dispatch dispatch, Action<byte[]> track)
    {
        this.dispatch = dispatch;
        this.track = track;
        listener.Start();
        Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        accept = AcceptAsync();
        disposal = new(StopAsync);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
            {
                var socket = await listener.AcceptTcpClientAsync(Stopping);
                lock (gate)
                {
                    var retire = new CancellationTokenSource();
                    // Publish the worker before a drain can miss any of its dispatches.
                    connections.Add((retire, Task.Run(() => ServeAsync(socket, retire.Token))));
                }
            }
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient socket, CancellationToken retire)
    {
        using (socket)
        {
            socket.NoDelay = true; // Headers and the tracked body are separate writes.
            var stream = socket.GetStream();
            try
            {
                while (!retire.IsCancellationRequested && !Stopping.IsCancellationRequested)
                {
                    if (!await ServeFrameAsync(stream, retire)) return;
                }
            }
            catch (IOException) { }
            catch (OperationCanceledException) when (retire.IsCancellationRequested || shutdown.IsCancellationRequested) { }
        }
    }

    private async Task<bool> ServeFrameAsync(NetworkStream stream, CancellationToken retire)
    {
        byte[] header = new byte[32768], body = [], response = [];
        try
        {
            // Only the first-byte wait is idle. Once admitted, an ordinary drain must
            // let the entire frame dispatch, respond and clear before retiring the socket.
            if (await stream.ReadAsync(header.AsMemory(start: 0, length: 1), retire) == 0) return false;
            track(header);
            int count = 1;
            while (count < 4 || !header.AsSpan(start: count - 4, length: 4).SequenceEqual("\r\n\r\n"u8))
            {
                if (count == header.Length) throw new NativeCaseFailureException("observer-unavailable");
                if (await stream.ReadAsync(header.AsMemory(start: count, length: 1), Stopping) == 0) return false;
                count++;
            }
            string[] lines = Encoding.ASCII.GetString(header, index: 0, count).Split("\r\n");
            string[] request = lines[0].Split(' ');
            var lengths = lines.Where(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).ToArray();
            int length = 0;
            if (lengths.Length > 1 || lines.Any(l => l.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase)) ||
                (lengths.Length == 1 && !int.TryParse(lengths[0].AsSpan("Content-Length:".Length).Trim(), out length)) ||
                length is < 0 or > 131072)
                throw new NativeCaseFailureException("observer-unavailable");
            body = new byte[length];
            track(body);
            await stream.ReadExactlyAsync(body, Stopping);
            const string authorizationHeader = "Authorization:";
            const string bearerScheme = "Bearer ";
            string? authorizationLine = lines.FirstOrDefault(l => l.StartsWith(authorizationHeader, StringComparison.OrdinalIgnoreCase));
            string? authorization = authorizationLine?[authorizationHeader.Length..].Trim();
            string bearer = authorization is not null && authorization.StartsWith(bearerScheme, StringComparison.Ordinal)
                ? authorization[bearerScheme.Length..]
                : "";
            using var document = JsonDocument.Parse(length == 0 ? "{}"u8.ToArray() : body);
            var result = dispatch(request[0], new Uri(Origin, request[1]), bearer, document.RootElement, body);
            response = JsonSerializer.SerializeToUtf8Bytes(result.Body);
            track(response);
            bool close = retire.IsCancellationRequested || request.Last() != "HTTP/1.1" ||
                lines.Where(l => l.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                    .SelectMany(l => l["Connection:".Length..].Split(',', StringSplitOptions.TrimEntries))
                    .Contains("close", StringComparer.OrdinalIgnoreCase);
            string connection = close ? "Connection: close\r\n" : "";
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {result.Status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\n{connection}\r\n"), Stopping);
            await stream.WriteAsync(response, Stopping);
            return !close;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(header);
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(response);
        }
    }

    internal Task DrainAsync()
    {
        lock (gate)
        {
            foreach (var connection in connections) connection.Retire.Cancel();
            return Task.WhenAll(connections.Select(c => c.Work));
        }
    }

    public ValueTask DisposeAsync() => new(disposal.Value);

    private async Task StopAsync()
    {
        shutdown.Cancel();
        listener.Stop();
        try
        {
            try { await accept; }
            catch (SocketException) when (shutdown.IsCancellationRequested) { }
            finally { await DrainAsync(); }
        }
        finally
        {
            lock (gate)
            {
                foreach (var connection in connections) connection.Retire.Dispose();
                connections.Clear();
            }
            shutdown.Dispose();
        }
    }
}
