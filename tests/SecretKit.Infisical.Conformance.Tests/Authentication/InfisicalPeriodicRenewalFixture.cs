using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// An independently journaled controlled provider. Actual public SDK traffic
// reaches this socket; source facts are read from backend rows and request work,
// never from trial/effect expectations. This is not native qualification.
internal sealed class InfisicalPeriodicRenewalFixture : IAsyncDisposable
{
    internal static readonly DateTimeOffset Epoch = new(2040, 1, 1, 0, 0, 0, TimeSpan.Zero);
    internal static readonly JsonSerializerOptions Json = new(InfisicalLifecycleFamilies.Options)
    { IgnoreReadOnlyProperties = false };
    private readonly object gate = new();
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly ConcurrentBag<Task> connections = [];
    private readonly Task accept;
    private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource terminal = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Dictionary<string, Credential> credentials = new(StringComparer.Ordinal);
    private bool armed;
    private bool fenced;
    private bool suppressResponse;
    private string selected = "";
    private PeriodicRenewalRoot? root;
    private Credential? captured;
    private string window = "";
    internal TaskCompletionSource Arrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal ManualClock Clock { get; } = new(Epoch.AddSeconds(20));
    internal Uri Origin { get; }
    internal string Mode { get; }
    internal string Variant { get; }
    internal InfisicalPeriodicRenewalFixtureSource Source { get; }
    internal List<RequestEntry> Requests { get; } = [];
    internal List<CommitEntry> Commits { get; } = [];
    internal List<(string Row, string Key, bool Accepted)> Reads { get; } = [];
    internal List<string> Terminals { get; } = [];
    private int foreignRequests;
    private int destructiveCleanupEntries;
    internal int ForeignRequests { get { lock (gate) return foreignRequests; } }
    private bool BorrowedPreservedLocked => credentials.ContainsKey("runtime") && credentials.ContainsKey("denied") &&
        credentials["runtime"].Identity == "borrowed-identity" && credentials["runtime"].CanRead &&
        credentials["denied"].Identity == "denied-identity" && !credentials["denied"].CanRead;
    internal bool BorrowedPreserved { get { lock (gate) return BorrowedPreservedLocked; } }
    internal bool Fenced { get { lock (gate) return fenced; } }
    private bool ExcludesLateWorkLocked => fenced && foreignRequests == 0;
    internal bool ExcludesLateWork { get { lock (gate) return ExcludesLateWorkLocked; } }
    internal bool InventoryComplete => Mode != "incomplete-inventory";
    private bool OriginalTerminalLocked => Requests.Count == 0 || terminal.Task.IsCompletedSuccessfully;
    internal bool OriginalTerminal { get { lock (gate) return OriginalTerminalLocked; } }
    private int PendingWorkLocked => !OriginalTerminalLocked || (Mode == "pending-work" && Requests.Count > 0) ? 1 : 0;
    internal int PendingWork { get { lock (gate) return PendingWorkLocked; } }
    internal int PendingDeliveries => Mode == "pending-delivery" ? 1 : 0;
    private int CapturedResourcesLocked => credentials.Values.Count(c => c.Owned);
    internal int CapturedResources { get { lock (gate) return CapturedResourcesLocked; } }
    internal int DestructiveCleanupEntries { get { lock (gate) return destructiveCleanupEntries; } }
    private (PeriodicRenewalStamp Stamp, string CensusHash)? grant;
    internal PeriodicRenewalStamp? RecoveryFence { get { lock (gate) return grant?.Stamp; } }
    private int renewalPosts;
    internal int RenewalPosts => Volatile.Read(ref renewalPosts);
    internal PeriodicRenewalLifetime Baseline { get; }
    internal PeriodicRenewalLifetime Current { get { lock (gate) return credentials[selected].Lifetime; } }
    internal string SelectedHandle { get { lock (gate) return credentials[selected].Handle; } }
    internal Credential? Captured { get { lock (gate) return captured; } }
    internal string RequestId { get { lock (gate) return Requests.Count == 0 ? "" : Requests[0].RequestId; } }
    internal string Window { get { lock (gate) return window; } }

    internal sealed record RequestEntry(string RequestId, string Window, string Nonce,
        string Row, string Identity, string CredentialHandle);
    internal sealed record CommitEntry(string RequestId, string Row, DateTimeOffset Before,
        DateTimeOffset After, string CapturedRow);
    internal sealed class Credential(string row, string identity, SecretMaterial material,
        PeriodicRenewalLifetime lifetime, bool canRead, bool owned) : IDisposable
    {
        internal string Row { get; } = row;
        internal string Identity { get; } = identity;
        internal string Handle { get; } = Guid.NewGuid().ToString("N");
        internal SecretMaterial Material { get; } = material;
        internal PeriodicRenewalLifetime Lifetime { get; set; } = lifetime;
        internal bool CanRead { get; } = canRead;
        internal bool Owned { get; } = owned;
        public void Dispose() => Material.Dispose();
    }

    private readonly TimeSpan renewalStep;
    internal InfisicalPeriodicRenewalFixture(string variant = "lifetime.Finite", string mode = "good",
        TimeSpan? renewalStep = null)
    {
        this.renewalStep = renewalStep ?? TimeSpan.FromSeconds(60);
        Variant = variant;
        Mode = mode;
        bool periodic = variant.StartsWith("lifetime.Periodic.", StringComparison.Ordinal);
        Baseline = new(Epoch, Epoch.AddSeconds(60),
            variant == "lifetime.Unknown.recovery-required" ? InfisicalTokenLifetime.Unknown :
                periodic ? InfisicalTokenLifetime.Periodic : InfisicalTokenLifetime.Finite,
            periodic ? TimeSpan.Zero : TimeSpan.FromSeconds(120),
            periodic ? TimeSpan.FromSeconds(60) : null,
            variant == "lifetime.Periodic.absolute-limit" ? Epoch.AddSeconds(120) : null);
        credentials.Add("runtime", new("runtime-row", "borrowed-identity",
            SecretMaterial.FromText("runtime"), Baseline, true, false));
        credentials.Add("denied", new("denied-row", "denied-identity",
            SecretMaterial.FromText("denied"), Baseline, false, false));
        Source = new(this);
        listener.Start();
        Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        accept = AcceptAsync();
    }

    internal InfisicalPeriodicTokenSessionEffects.SessionInput SessionInput() => new(
        new("project", "project", "env", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "/borrowed"),
        new()
        {
            OriginalIssuedAt = Baseline.OriginalIssuedAt,
            ExpiresAt = Baseline.ExpiresAt,
            Lifetime = Baseline.Lifetime,
            ReportedMaximumTtl = Baseline.ReportedMaximumTtl,
            Period = Baseline.Period,
            AbsoluteLifetimeLimit = Baseline.AbsoluteLifetimeLimit
        }, 10, 15, Variant == "session.recovery-required", "canary-value");

    internal PeriodicRenewalInput Input(bool denied = false) => new("controlled-deployment",
        "periodic-original-source", "controlled-epoch", PeriodicRenewalSourceKind.ControlledFixture,
        denied ? "denied-identity" : "borrowed-identity", denied ? "denied-row" : "runtime-row",
        "private-capability", "allowed", "forbidden");

    internal Credential Open(PeriodicRenewalRoot value, string material, string capability)
    {
        lock (gate)
        {
            if (root is not null || capability != "private-capability" ||
                !credentials.TryGetValue(material, out var credential) ||
                value.TokenRow != credential.Row || value.IdentityId != credential.Identity ||
                value.Deployment != "controlled-deployment" || value.Epoch != "controlled-epoch" ||
                value.Source != PeriodicRenewalSourceKind.ControlledFixture)
                throw new InvalidOperationException("fixture-binding");
            root = value;
            selected = material;
            return credential;
        }
    }

    internal string Arm()
    {
        lock (gate)
        {
            if (armed || root is null || fenced) throw new InvalidOperationException("fixture-arm");
            armed = true;
            return window = Guid.NewGuid().ToString("N");
        }
    }

    internal async ValueTask FenceAsync(CancellationToken token)
    {
        bool waitOriginal;
        lock (gate)
        {
            armed = false;
            fenced = true;
            suppressResponse = true;
            release.TrySetResult();
            waitOriginal = Requests.Count != 0;
        }
        if (waitOriginal) await terminal.Task.WaitAsync(token);
    }

    internal RequestEntry OriginalRequest()
    {
        lock (gate) return Requests.Single();
    }

    internal PeriodicRenewalSettlement SettleSnapshot(PeriodicRenewalArm arm, PeriodicRenewalReceipt receipt,
        Func<PeriodicRenewalStamp> createStamp)
    {
        lock (gate)
        {
            var outcome = Commits.Count == 0 ? PeriodicRenewalOutcome.NonApplied :
                Mode == "partial" ? PeriodicRenewalOutcome.Partial : PeriodicRenewalOutcome.Applied;
            string reqId = Requests.Count == 0 ? "" : Requests[0].RequestId;
            return new(createStamp(), arm, receipt, reqId, credentials[selected].Handle, outcome,
                Requests.Count, Commits.Count, foreignRequests, PendingWorkLocked,
                PendingDeliveries, OriginalTerminalLocked, ExcludesLateWorkLocked, InventoryComplete,
                Requests.Count <= 1, BorrowedPreservedLocked, credentials[selected].Lifetime,
                captured?.Lifetime, captured?.Row, captured?.Handle);
        }
    }

    internal PeriodicRenewalDelivery DeliverySnapshot(string material, Func<PeriodicRenewalStamp> createStamp)
    {
        lock (gate)
        {
            var credential = credentials.GetValueOrDefault(material);
            return new(createStamp(), window, credential?.Row ?? "", credential?.Handle ?? "",
                credential?.Lifetime ?? Baseline, credential is not null);
        }
    }

    internal async ValueTask<PeriodicRenewalRecovery> RecoverAsync(PeriodicRenewalRoot closing,
        Func<PeriodicRenewalStamp> createStamp, Func<(int Registrations, bool CopyRetained)> readSource,
        CancellationToken token)
    {
        lock (gate) PeriodicRenewalTrial.Require(root == closing, "cleanup-incomplete");
        await FenceAsync(token);
        lock (gate)
        {
            var stamp = createStamp();
            var (registrations, copyRetained) = readSource();
            var recovery = CensusLocked(stamp, registrations, copyRetained);
            grant = recovery.Releasable ? (stamp, recovery.Fingerprint()) : null;
            return recovery;
        }
    }

    private PeriodicRenewalRecovery CensusLocked(PeriodicRenewalStamp stamp, int registrations, bool copyRetained)
    {
        var ownedCaptures = credentials.Values.Where(c => c.Owned)
            .OrderBy(c => c.Row, StringComparer.Ordinal)
            .ThenBy(c => c.Handle, StringComparer.Ordinal)
            .Select(c => new PeriodicRenewalCapturedCredential(c.Row, c.Handle, c.Lifetime))
            .ToArray();
        string reqId = Requests.Count == 0 ? "" : Requests[0].RequestId;
        return new(stamp, window, reqId, credentials[selected].Handle,
            Requests.Count, Commits.Count, foreignRequests, PendingWorkLocked, PendingDeliveries, registrations,
            OriginalTerminalLocked, ExcludesLateWorkLocked, InventoryComplete, Requests.Count <= 1,
            BorrowedPreservedLocked, copyRetained, credentials[selected].Lifetime, captured?.Lifetime,
            captured?.Row, captured?.Handle, ownedCaptures);
    }

    internal PeriodicRenewalCleanup? Release(PeriodicRenewalStamp fence, string censusHash,
        Func<(int Registrations, bool CopyRetained)> readSource, Action clearSource)
    {
        lock (gate)
        {
            if (grant is not { } issued || issued.Stamp != fence || root != fence.Root) return null;
            grant = null;
            if (issued.CensusHash != censusHash) return null;
            var (registrations, copyRetained) = readSource();
            var current = CensusLocked(fence, registrations, copyRetained);
            if (!current.Releasable || current.Fingerprint() != censusHash) return null;
            destructiveCleanupEntries++;
            foreach (var key in credentials.Where(p => p.Value.Owned).Select(p => p.Key).ToArray())
            {
                credentials[key].Dispose();
                credentials.Remove(key);
            }
            captured = null;
            clearSource();
            return new(fence.Root, OriginalTerminalLocked, ExcludesLateWorkLocked, InventoryComplete,
                BorrowedPreservedLocked, credentials[selected].Lifetime == current.OriginalLifetime,
                BorrowedPreservedLocked && CapturedResourcesLocked == 0, true, 0, PendingWorkLocked, PendingDeliveries);
        }
    }

    internal void RecordForeignIngress()
    {
        lock (gate) foreignRequests++;
    }

    internal void MutateBorrowedLifetime(PeriodicRenewalLifetime lifetime)
    {
        lock (gate) credentials[selected].Lifetime = lifetime;
    }

    internal Credential? Find(string material)
    {
        lock (gate) return credentials.GetValueOrDefault(material);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
                connections.Add(ServeAsync(await listener.AcceptTcpClientAsync(shutdown.Token)));
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient socket)
    {
        bool original = false;
        byte[] headers = new byte[32768];
        byte[] body = [];
        byte[] response = [];
        using (socket)
        {
            try
            {
                var stream = socket.GetStream();
                int count = 0;
                while (count < headers.Length)
                {
                    if (await stream.ReadAsync(headers.AsMemory(count, 1), shutdown.Token) == 0) return;
                    count++;
                    if (count >= 4 && headers.AsSpan(count - 4, 4).SequenceEqual("\r\n\r\n"u8)) break;
                }
                string[] lines = Encoding.ASCII.GetString(headers, 0, count).Split("\r\n");
                string[] request = lines[0].Split(' ');
                var uri = new Uri(Origin, request[1]);
                bool renewalPost = request[0] == "POST" && uri.AbsolutePath == "/api/v1/auth/token/renew";
                if (renewalPost) Interlocked.Increment(ref renewalPosts);
                string credentialText = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))?
                    .Split(' ').Last() ?? "";
                int length = int.Parse(lines.FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?
                    .Split(':')[1] ?? "0");
                if (length is < 0 or > 65536) throw new InvalidOperationException("fixture-budget");
                body = new byte[length];
                await stream.ReadExactlyAsync(body, shutdown.Token);
                int status;
                object payload;
                if (renewalPost)
                {
                    using var json = JsonDocument.Parse(body);
                    string supplied = json.RootElement.GetProperty("accessToken").GetString()!;
                    Credential? credential;
                    lock (gate)
                    {
                        credential = credentials.GetValueOrDefault(supplied);
                        if (!armed || fenced || supplied != selected || Requests.Count != 0)
                        {
                            foreignRequests++;
                            credential = null;
                        }
                        else
                        {
                            original = true;
                            Requests.Add(new(Guid.NewGuid().ToString("N"), window, root!.Nonce,
                                credential!.Row, credential.Identity, credential.Handle));
                        }
                    }
                    if (!original) { status = 403; payload = new { }; }
                    else
                    {
                        if (root!.Boundary == PeriodicRenewalBoundary.RequestCaptured)
                        {
                            Arrived.TrySetResult();
                            await release.Task.WaitAsync(shutdown.Token);
                        }
                        lock (gate)
                        {
                            bool apply = credential!.CanRead &&
                                (root.Boundary != PeriodicRenewalBoundary.RequestCaptured ||
                                    Mode is "cancel-applied" or "partial") && Mode != "non-applied";
                            if (apply)
                            {
                                var before = credential.Lifetime.ExpiresAt;
                                var after = Clock.GetUtcNow() + renewalStep;
                                if (credential.Lifetime.AbsoluteLifetimeLimit is { } limit && after > limit) after = limit;
                                credential.Lifetime = credential.Lifetime with { ExpiresAt = after };
                                var replacement = Mode == "same-credential" ? credential :
                                    new Credential("replacement-row", credential.Identity,
                                        SecretMaterial.FromText("replacement-" + Guid.NewGuid().ToString("N")),
                                        credential.Lifetime, Mode != "replacement-denied", true);
                                if (!ReferenceEquals(replacement, credential))
                                    credentials.Add(replacement.Material.Reveal(), replacement);
                                captured = replacement;
                                Commits.Add(new(RequestId, credential.Row, before, after, replacement.Row));
                                payload = Mode == "undecodable-renewal" ? new { } : new
                                {
                                    accessToken = replacement.Material.Reveal(),
                                    accessTokenMaxTTL = replacement.Lifetime.ReportedMaximumTtl.TotalSeconds,
                                    expiresIn = (after - Clock.GetUtcNow()).TotalSeconds,
                                    tokenType = "Bearer"
                                };
                                status = 200;
                            }
                            else { status = 403; payload = new { }; }
                        }
                        if (root.Boundary == PeriodicRenewalBoundary.ResponseWithheld)
                        {
                            Arrived.TrySetResult();
                            await release.Task.WaitAsync(shutdown.Token);
                        }
                        lock (gate) if (suppressResponse) return;
                    }
                }
                else if (uri.AbsolutePath.StartsWith("/api/v4/secrets/", StringComparison.Ordinal) && request[0] == "GET")
                {
                    string key = Uri.UnescapeDataString(uri.AbsolutePath.Split('/').Last());
                    lock (gate)
                    {
                        var credential = credentials.GetValueOrDefault(credentialText);
                        bool accepted = key == "allowed" && (credentialText == "observer" ||
                            credential is { CanRead: true } && credential.Lifetime.ExpiresAt > Clock.GetUtcNow());
                        Reads.Add((credential?.Row ?? credentialText, key, accepted));
                        status = accepted ? 200 : 403;
                        payload = accepted ? new
                        {
                            secret = new
                            {
                                id = key,
                                _id = key,
                                workspace = "project",
                                environment = "env",
                                secretPath = "/borrowed",
                                type = "shared",
                                secretKey = key,
                                secretValue = "canary-value",
                                secretComment = "",
                                secretValueHidden = false,
                                version = 1,
                                createdAt = Epoch,
                                updatedAt = Epoch
                            }
                        } : new { };
                    }
                }
                else { status = 404; payload = new { }; }
                response = JsonSerializer.SerializeToUtf8Bytes(payload);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n"),
                    shutdown.Token);
                await stream.WriteAsync(response, shutdown.Token);
            }
            catch (IOException) { }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            finally
            {
                CryptographicOperations.ZeroMemory(headers);
                CryptographicOperations.ZeroMemory(body);
                CryptographicOperations.ZeroMemory(response);
                if (original)
                {
                    lock (gate) Terminals.Add(RequestId);
                    terminal.TrySetResult();
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        release.TrySetResult();
        shutdown.Cancel();
        listener.Stop();
        await accept;
        await Task.WhenAll(connections);
        foreach (var credential in credentials.Values) credential.Dispose();
        Source.Dispose();
        shutdown.Dispose();
    }

    internal sealed class ManualClock(DateTimeOffset now) : TimeProvider
    {
        private long ticks = now.UtcTicks;
        public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref ticks), TimeSpan.Zero);
        internal void AdvanceTo(DateTimeOffset value) => Interlocked.Exchange(ref ticks, value.UtcTicks);
    }
}
