using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace SecretKit.Infisical.Conformance.Tests;

// Independent controlled issuer. The native login, storage mutation, capture and
// response delivery are different events; closing a response never undoes issuance.
internal sealed class InfisicalAuthenticationIssuanceServer : IAsyncDisposable
{
    internal const string Identity = "a1111111-1111-4111-8111-111111111111";
    internal const string Organization = "b1111111-1111-4111-8111-111111111111";
    internal const string Metadata = "c1111111-1111-4111-8111-111111111111";
    internal const string Name = "sk-auth-a1111111111141118111111111111111";
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly ConcurrentBag<Task> connections = [];
    private readonly Task accepting;
    private readonly TcpListener? tlsListener;
    private readonly Task? acceptingTls;
    private readonly X509Certificate2? serverCertificate;
    private readonly X509Certificate2? allowedCertificate;
    private readonly X509Certificate2? deniedCertificate;
    private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource delivered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object state = new();
    private bool fenced;
    internal TaskCompletionSource Received { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource TransportArrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Uri Origin { get; }
    internal Uri ControlOrigin { get; }
    internal ConcurrentQueue<string> PeerCertificates { get; } = [];
    internal string AllowedCertificateHash => allowedCertificate!.GetCertHashString(HashAlgorithmName.SHA256);
    internal string DeniedCertificateHash => deniedCertificate!.GetCertHashString(HashAlgorithmName.SHA256);
    private bool exists = true;
    private bool applied;
    private bool apply = true;
    private bool holdResponse = true;
    private bool holdHeaders;
    private bool blockIngress;
    private int maximumTtl = 1200;
    private bool revoked;
    private int logins;
    private int setupIdentityReads;
    private string requestId = "";
    private string method = "";
    private string selectedIdentity = "";
    internal bool Exists { get { lock (state) return exists; } set { lock (state) exists = value; } }
    internal bool Applied { get { lock (state) return applied; } }
    internal bool Apply { get { lock (state) return apply; } set { lock (state) apply = value; } }
    internal bool HoldResponse { get { lock (state) return holdResponse; } set { lock (state) holdResponse = value; } }
    internal bool HoldHeaders { get { lock (state) return holdHeaders; } set { lock (state) holdHeaders = value; } }
    internal bool BlockIngress { get { lock (state) return blockIngress; } set { lock (state) blockIngress = value; } }
    internal int MaximumTtl { get { lock (state) return maximumTtl; } set { lock (state) maximumTtl = value; } }
    internal bool Revoked { get { lock (state) return revoked; } set { lock (state) revoked = value; } }
    internal int Logins { get { lock (state) return logins; } }
    internal int SetupIdentityReads { get { lock (state) return setupIdentityReads; } }
    internal string Credential { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    internal string RequestId { get { lock (state) return requestId; } }
    internal string Method { get { lock (state) return method; } }
    internal string SelectedIdentity { get { lock (state) return selectedIdentity; } }
    internal Action? Issued { get; set; }
    internal ConcurrentQueue<(string Request, string Credential, string Key, bool Allowed)> Reads { get; } = [];
    internal sealed record ServerSnapshot
    {
        public required bool Exists { get; init; }
        public required bool Applied { get; init; }
        public required bool Apply { get; init; }
        public required bool HoldResponse { get; init; }
        public required bool HoldHeaders { get; init; }
        public required int MaximumTtl { get; init; }
        public required bool Revoked { get; init; }
        public required int Logins { get; init; }
        public required string RequestId { get; init; }
        public required string Method { get; init; }
        public required string SelectedIdentity { get; init; }
    }
    internal ServerSnapshot Snapshot()
    {
        lock (state) return new()
        {
            Exists = exists,
            Applied = applied,
            Apply = apply,
            HoldResponse = holdResponse,
            HoldHeaders = holdHeaders,
            MaximumTtl = maximumTtl,
            Revoked = revoked,
            Logins = logins,
            RequestId = requestId,
            Method = method,
            SelectedIdentity = selectedIdentity
        };
    }
    internal void RecordLateLogin()
    {
        lock (state)
        {
            logins++;
            requestId = Guid.NewGuid().ToString("N");
        }
    }

    internal InfisicalAuthenticationIssuanceServer(bool tls = false)
    {
        listener.Start();
        ControlOrigin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        Origin = ControlOrigin;
        accepting = AcceptAsync(listener, tls: false);
        if (tls)
        {
            serverCertificate = Certificate("localhost", server: true);
            allowedCertificate = Certificate("allowed", server: false);
            deniedCertificate = Certificate("denied", server: false);
            tlsListener = new(IPAddress.Loopback, 0);
            tlsListener.Start();
            Origin = new($"https://127.0.0.1:{((IPEndPoint)tlsListener.LocalEndpoint).Port}/");
            acceptingTls = AcceptAsync(tlsListener, tls: true);
        }
    }

    private static X509Certificate2 Certificate(string name, bool server)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")], critical: true));
        if (server)
        {
            var names = new SubjectAlternativeNameBuilder(); names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
        }
        return request.CreateSelfSigned(notBefore: DateTimeOffset.UtcNow.AddDays(-1), notAfter: DateTimeOffset.UtcNow.AddDays(1));
    }
    internal ProofCertificatePacket Packet(bool denied)
    {
        byte[] bytes = (denied ? deniedCertificate! : allowedCertificate!).Export(X509ContentType.Pkcs12, "owned-fixture");
        try { return new(Pkcs12Base64: Convert.ToBase64String(bytes), Password: "owned-fixture"); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal void TrustServer(SocketsHttpHandler handler) =>
        handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
            certificate is not null && certificate.GetCertHashString(HashAlgorithmName.SHA256) ==
                serverCertificate!.GetCertHashString(HashAlgorithmName.SHA256);

    private async Task AcceptAsync(TcpListener selected, bool tls)
    {
        try
        {
            while (true) connections.Add(ServeAsync(await selected.AcceptTcpClientAsync(shutdown.Token), tls));
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient socket, bool tls)
    {
        using (socket)
        {
            byte[] header = new byte[32768], one = new byte[1], body = [], payload = [];
            bool login = false;
            try
            {
                using var encrypted = tls ? new SslStream(socket.GetStream(), leaveInnerStreamOpen: false, (_, certificate, _, _) =>
                    certificate is not null && (certificate.GetCertHashString(HashAlgorithmName.SHA256) == AllowedCertificateHash ||
                        certificate.GetCertHashString(HashAlgorithmName.SHA256) == DeniedCertificateHash)) : null;
                if (encrypted is not null)
                    await encrypted.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCertificate,
                        ClientCertificateRequired = true,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    }, shutdown.Token);
                Stream stream = encrypted is null ? socket.GetStream() : encrypted;
                int count = 0;
                while (count < header.Length)
                {
                    if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                    header[count++] = one[0];
                    if (count >= 4 && header.AsSpan(start: count - 4, length: 4).SequenceEqual("\r\n\r\n"u8)) break;
                }
                if (count == header.Length) throw new InvalidOperationException("fixture-header-budget");
                string[] lines = Encoding.ASCII.GetString(header, index: 0, count).Split("\r\n");
                string[] first = lines[0].Split(' ');
                string authorization = lines.FirstOrDefault(l => l.StartsWith("Authorization:",
                    StringComparison.OrdinalIgnoreCase))?.Split(' ').Last() ?? "";
                string? lengthHeader = lines.FirstOrDefault(l => l.StartsWith("Content-Length:",
                    StringComparison.OrdinalIgnoreCase))?.Split(':', 2)[1].Trim();
                int length = 0;
                if (lengthHeader is not null &&
                    (!int.TryParse(lengthHeader, NumberStyles.None, CultureInfo.InvariantCulture, out length) ||
                        length > 131072))
                    throw new InvalidOperationException("fixture-body-budget");
                body = new byte[length];
                await stream.ReadExactlyAsync(body, shutdown.Token);
                using var json = JsonDocument.Parse(length == 0 ? "{}"u8.ToArray() : body);
                string path = new Uri(Origin, first[1]).AbsolutePath;
                login = path.EndsWith("/login", StringComparison.Ordinal);
                if (login)
                {
                    if (encrypted?.RemoteCertificate is { } peer)
                        PeerCertificates.Enqueue(peer.GetCertHashString(HashAlgorithmName.SHA256));
                    TransportArrived.TrySetResult();
                    if (BlockIngress) await release.Task.WaitAsync(shutdown.Token);
                }
                var response = Handle(verb: first[0], path, credential: authorization, json.RootElement,
                    encrypted?.RemoteCertificate?.GetCertHashString(HashAlgorithmName.SHA256));
                payload = JsonSerializer.SerializeToUtf8Bytes(response.Body);
                if (login && HoldHeaders)
                {
                    await release.Task.WaitAsync(shutdown.Token);
                    return; // Independent original response loss, before headers.
                }
                byte[] responseHeader = Encoding.ASCII.GetBytes($"HTTP/1.1 {response.Status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(responseHeader, shutdown.Token);
                if (login && HoldResponse) await release.Task.WaitAsync(shutdown.Token);
                else await stream.WriteAsync(payload, shutdown.Token);
            }
            catch (IOException) { }
            catch (AuthenticationException) { }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            finally
            {
                CryptographicOperations.ZeroMemory(header);
                CryptographicOperations.ZeroMemory(body);
                CryptographicOperations.ZeroMemory(payload);
                if (login) delivered.TrySetResult();
            }
        }
    }

    private (int Status, object Body) Handle(string verb, string path, string credential, JsonElement body, string? peer)
    {
        if (verb == "GET" && path == "/api/v1/identities")
        {
            lock (state)
                if (!exists) return (200, new { identities = Array.Empty<object>(), totalCount = 0 });
        }
        if (path == "/api/v1/identities/" + Identity)
        {
            lock (state)
            {
                if (!exists) return (404, new { });
                if (verb == "GET") setupIdentityReads++;
                var identity = new
                {
                    id = Identity,
                    orgId = Organization,
                    name = Name,
                    hasDeleteProtection = false,
                    createdAt = "2026-10-14T00:00:00Z",
                    updatedAt = "2026-10-14T00:00:00Z"
                };
                if (verb == "DELETE")
                {
                    if (credential != "administrative") return (403, new { });
                    exists = false; revoked = true;
                    return (200, new { identity });
                }
                return (200, new
                {
                    identity = new
                    {
                        id = Metadata,
                        orgId = Organization,
                        identityId = Identity,
                        role = "member",
                        createdAt = "2026-10-14T00:00:00Z",
                        updatedAt = "2026-10-14T00:00:00Z",
                        identity = new
                        {
                            id = Identity,
                            orgId = Organization,
                            name = Name,
                            hasDeleteProtection = false,
                            authMethods = Array.Empty<string>(),
                            activeLockoutAuthMethods = Array.Empty<string>()
                        }
                    }
                });
            }
        }
        if (path == "/api/v1/auth/token-auth/identities/" + Identity + "/tokens")
        {
            lock (state)
                return (200, new
                {
                    tokens = applied && exists ? new[] { new { id = Metadata, identityId = selectedIdentity,
                    authMethod = method, accessTokenTTL = 600, accessTokenMaxTTL = maximumTtl, accessTokenPeriod = 0,
                    accessTokenNumUses = 0, accessTokenNumUsesLimit = 0, isAccessTokenRevoked = revoked,
                    createdAt = "2026-10-14T00:00:00Z", updatedAt = "2026-10-14T00:00:00Z" } } : []
                });
        }
        if (path.EndsWith("/login", StringComparison.Ordinal))
        {
            Action? onIssued = null;
            (int Status, object Body) reply;
            lock (state)
            {
                logins++;
                if (fenced) return (403, new { });
                requestId = Guid.NewGuid().ToString("N");
                method = path.Split('/')[4];
                selectedIdentity = body.TryGetProperty("identityId", out var selected) ? selected.GetString()! : Identity;
                applied = apply && exists && !body.GetRawText().Contains("denied-proof", StringComparison.Ordinal) &&
                    (method != "tls-cert-auth" || peer == AllowedCertificateHash);
                if (applied) onIssued = Issued;
                reply = applied ? (200, new
                {
                    accessToken = Credential,
                    tokenType = "Bearer",
                    expiresIn = 600,
                    accessTokenMaxTTL = maximumTtl
                }) : (403, new { });
            }
            onIssued?.Invoke();
            Received.TrySetResult();
            return reply;
        }
        if (path.StartsWith("/api/v4/secrets/", StringComparison.Ordinal))
        {
            string key = path.Split('/').Last();
            bool allowed;
            lock (state)
                allowed = credential is "observer" or "setup" or "runtime" ||
                    credential == Credential && applied && !revoked && key == "ALLOWED";
            Reads.Enqueue((Guid.NewGuid().ToString("N"), credential, key, allowed));
            return allowed ? (200, new
            {
                secret = new
                {
                    id = key,
                    _id = key,
                    workspace = "project",
                    environment = "dev",
                    secretPath = "/",
                    type = "shared",
                    secretComment = "",
                    createdAt = "2026-10-14T00:00:00Z",
                    updatedAt = "2026-10-14T00:00:00Z",
                    secretKey = key,
                    version = 1,
                    secretValueHidden = false,
                    secretValue = "owned-material"
                }
            }) : (403, new { });
        }
        return (404, new { });
    }

    internal async ValueTask DrainAsync(CancellationToken token)
    {
        release.TrySetResult();
        if (TransportArrived.Task.IsCompleted) await delivered.Task.WaitAsync(token);
    }

    internal void FenceIssuance()
    {
        lock (state) fenced = true;
    }

    public async ValueTask DisposeAsync()
    {
        release.TrySetResult();
        await shutdown.CancelAsync();
        await accepting;
        if (acceptingTls is not null) await acceptingTls;
        listener.Stop();
        tlsListener?.Stop();
        await Task.WhenAll(connections);
        deniedCertificate?.Dispose(); allowedCertificate?.Dispose(); serverCertificate?.Dispose();
        shutdown.Dispose();
    }
}
