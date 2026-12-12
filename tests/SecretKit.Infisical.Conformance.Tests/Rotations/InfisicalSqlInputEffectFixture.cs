using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Conformance.Tests;

// Independent controlled provider: SDK responses contain metadata, while storage,
// administrative sessions, and issued principals have separate lifetimes.
internal sealed class InfisicalSqlInputEffectFixture : IAsyncDisposable, IInfisicalDynamicBackendObserver
{
    internal static readonly DateTimeOffset Epoch = new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
    internal const string EnvironmentId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    internal const string ProjectId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource shutdown = new();
    private readonly ConcurrentBag<Task> connections = [];
    private readonly Dictionary<string, (string Name, string Path)> folders = [];
    private readonly Dictionary<string, Definition> definitions = [];
    private readonly Dictionary<Guid, Issued> leases = [];
    private readonly Dictionary<string, Issued> principals = [];
    private readonly Task accept;
    private readonly string mode;
    private bool observingCleanup;
    private long sequence;
    internal Uri Origin { get; }
    internal NativeSqlEngine Engine { get; }
    internal DynamicSqlInput Baseline { get; }
    internal DynamicSqlInput Selected { get; }
    internal List<Session> Sessions { get; } = [];
    internal List<Issued> Issuances { get; } = [];
    internal List<Mutation> Mutations { get; } = [];
    private int providerMutationRequests;
    internal int ProviderMutationRequests => Volatile.Read(ref providerMutationRequests);
    internal int FolderDeleteRequests { get; private set; }
    internal int DefinitionDeleteRequests { get; private set; }
    internal int LeaseDeleteRequests { get; private set; }
    internal Guid? CleanupReplacementId { get; private set; }
    internal Guid? CleanupReplacementLeaseId { get; private set; }
    internal Guid? UnownedLeaseId { get; private set; }
    internal bool BorrowedRootIntact { get; private set; } = true;
    internal int ResidualCount { get { lock (folders) return definitions.Count + folders.Count + leases.Count + principals.Count; } }
    internal int RuntimeMutations => Mutations.Count(m => m.Role == "runtime");
    internal string Mode => mode;
    internal bool MutationSettlementEstablished
    {
        get
        {
            lock (folders)
                return mode != "unsettled" &&
                    !(mode == "lost-seed" && Mutations.Any(m => m.Applied)) &&
                    !(mode == "unsettled-update" && Mutations.Any(m => m.Role == "runtime" && m.Applied));
        }
    }
    internal long Sequence { get { lock (folders) return sequence; } }
    internal long Tick() { lock (folders) return ++sequence; }
    internal int DefinitionCount { get { lock (folders) return definitions.Count; } }
    internal int LeaseCount { get { lock (folders) return leases.Count; } }
    internal int PrincipalCount { get { lock (folders) return principals.Count; } }
    internal int FolderCount { get { lock (folders) return folders.Count; } }
    internal void MarkBorrowedDamaged() { lock (folders) BorrowedRootIntact = false; }
    internal InfisicalSqlInputEffectSource Source { get; }

    internal InfisicalSqlInputEffectFixture(NativeSqlEngine engine, string mode = "good")
    {
        Engine = engine;
        this.mode = mode;
        Baseline = new(engine, "baseline.invalid", 5432, Database: "baseline-db", Username: "baseline-admin",
            Password: "baseline-admin-secret", CreationStatement: "create-baseline", RevocationStatement: "revoke-baseline", RenewalStatement: "renew-baseline",
            Ca: "owned-baseline-ca", SslEnabled: false, GatewayId: "baseline-gateway", GatewayPoolId: "baseline-pool");
        Selected = new(engine, "selected.invalid", 6543, Database: "selected-db", Username: "selected-admin",
            Password: "selected-admin-secret", CreationStatement: "create-selected", RevocationStatement: "revoke-selected", RenewalStatement: "renew-selected",
            Ca: "owned-selected-ca", SslEnabled: true, GatewayId: "selected-gateway", GatewayPoolId: "selected-pool",
            PasswordRequirements: new(Length: 24, Lowercase: 1, Uppercase: 1, Digits: 1, Symbols: 1, "!"), BaselinePasswordRequirements: new(Length: 32, Lowercase: 8, Uppercase: 8, Digits: 8, Symbols: 8, "!"));
        listener.Start();
        Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        Source = new(this);
        accept = AcceptAsync();
    }

    internal JsonObject Input(bool witness = true)
    {
        var input = JsonSerializer.SerializeToNode(new InfisicalDynamicClientEffects.DynamicInput(
            new(ProjectId, ProjectSlug: "project-slug", Environment: "env", EnvironmentId, Parent: "/borrowed"),
            Selected, DefaultSeconds: 60, MaximumSeconds: 300, TtlSeconds: 120, "owned-selected", [new(Key: "marker", Value: "selected")],
            AllowedActions: ["select"], DeniedActions: ["write"]), InfisicalSqlInputEffectTests.Options)!.AsObject();
        if (witness) input["sqlInputWitness"] = new JsonObject
        {
            ["deploymentId"] = "controlled-sql",
            ["sourceProfile"] = "controlled-fixture",
            ["rootNonce"] = Guid.NewGuid().ToString("N"),
            ["caseTimeoutSeconds"] = 15,
            ["baseline"] = JsonSerializer.SerializeToNode(Baseline, InfisicalSqlInputEffectTests.Options)
        };
        return input;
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
        using (socket)
        {
            try
            {
                var stream = socket.GetStream();
                var headers = new List<byte>();
                byte[] one = new byte[1];
                while (headers.Count < 32768)
                {
                    if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                    headers.Add(one[0]);
                    if (headers.Count >= 4 && headers.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
                }
                string[] lines = Encoding.ASCII.GetString(headers.ToArray()).Split("\r\n");
                string[] request = lines[0].Split(' ');
                if (request[0] is "POST" or "PUT" or "PATCH" or "DELETE")
                    Interlocked.Increment(ref providerMutationRequests);
                string role = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))?
                    .Split(' ').Last() ?? "";
                int length = int.Parse(lines.FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?
                    .Split(':')[1] ?? "0");
                if (length is < 0 or > 1048576) throw new InvalidOperationException("offline-budget");
                byte[] bytes = new byte[length];
                await stream.ReadExactlyAsync(bytes, shutdown.Token);
                var body = length == 0 ? new JsonObject() : JsonNode.Parse(bytes)!.AsObject();
                (int Status, object Payload) result;
                lock (folders) result = Handle(request[0], new(Origin, request[1]), role, body);
                CryptographicOperations.ZeroMemory(bytes);
                if (mode == "lost-seed" && role == "setup" && request[0] == "POST" &&
                    request[1] == "/api/v1/dynamic-secrets" && result.Status == 200)
                    return;
                byte[] response = JsonSerializer.SerializeToUtf8Bytes(result.Payload);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 {result.Status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n"),
                    shutdown.Token);
                await stream.WriteAsync(response, shutdown.Token);
                CryptographicOperations.ZeroMemory(response);
            }
            catch (IOException) { }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        }
    }

    private (int, object) Handle(string method, Uri uri, string role, JsonObject body)
    {
        string path = uri.AbsolutePath;
        bool mutation = path.StartsWith("/api/v1/dynamic-secrets", StringComparison.Ordinal) && method is "POST" or "PATCH";
        if (role == "denied")
        {
            if (mutation)
            {
                string rejectedName = method == "POST" ? Text(body, "name") :
                    Uri.UnescapeDataString(path.Split('/').Last());
                Mutations.Add(new()
                {
                    Sequence = ++sequence,
                    Role = role,
                    Applied = false,
                    Name = rejectedName,
                    Definition = ""
                });
            }
            return (403, new { });
        }
        if (path == "/api/v1/secret-validation-rules/dynamic-secrets")
            return (200, new { secretValidationRules = Array.Empty<object>() });
        if (path.StartsWith("/api/v2/folders", StringComparison.Ordinal))
        {
            if (method == "DELETE") FolderDeleteRequests++;
            if (method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                folders.Add(id, (Text(body, "name"), Text(body, "path").TrimEnd('/') + "/" + Text(body, "name")));
                return (200, new { folder = Folder(id, pathField: "path") });
            }
            if (path == "/api/v2/folders")
                return (200, new { folders = folders.Keys.Select(id => Folder(id, pathField: "relativePath")).ToArray() });
            string selector = Uri.UnescapeDataString(path.Split('/').Last());
            string? found = folders.Keys.SingleOrDefault(id => id == selector || folders[id].Name == selector);
            if (found is null) return (404, new { });
            object folder = method == "DELETE" ? Folder(found) : Folder(id: found, pathField: "path", includeScope: true);
            if (method == "DELETE")
            {
                folders.Remove(found);
                if (mode == "borrowed-root-damage") BorrowedRootIntact = false;
            }
            return (200, new { folder });
        }
        if (!path.StartsWith("/api/v1/dynamic-secrets", StringComparison.Ordinal)) return (404, new { });
        if (path == "/api/v1/dynamic-secrets")
        {
            if (method == "GET") return (200, new { dynamicSecrets = definitions.Values.Select(Projection).ToArray() });
            string name = Text(body, "name");
            var inputs = body["provider"]!["inputs"]!.DeepClone().AsObject();
            if (!Capture(inputs, "save", Guid.Empty)) return (400, new { });
            var definition = new Definition
            {
                Id = Guid.NewGuid(),
                Name = name,
                FolderId = folders.Single(f => f.Value.Path == Text(body, "path")).Key,
                DefaultTtl = Text(body, "defaultTTL"),
                MaximumTtl = Text(body, "maxTTL"),
                Inputs = inputs,
                Metadata = body["metadata"]?.DeepClone(),
                UsernameTemplate = body["usernameTemplate"]?.DeepClone()
            };
            definition = definition with { CommitSequence = sequence + 1 };
            definitions.Add(name, definition);
            Mutations.Add(new()
            {
                Sequence = ++sequence,
                Role = role,
                Applied = true,
                Name = name,
                Definition = definition.Id.ToString()
            });
            return (200, new { dynamicSecret = Projection(definition) });
        }
        if (path == "/api/v1/dynamic-secrets/leases")
        {
            var definition = definitions[Text(body, "dynamicSecretName")];
            if (!Capture(definition.Inputs, "issue", definition.Id)) return (400, new { });
            Guid id = Guid.NewGuid();
            string password = mode != "password-policy-ignored" &&
                definition.Inputs["passwordRequirements"] is JsonObject requirements ?
                "aA1!" + new string('a', requirements["length"]!.GetValue<int>() - 4) : "issued-" + id.ToString("N");
            var issued = new Issued
            {
                Id = id,
                Definition = definition.Id,
                User = "owned-" + id.ToString("N"),
                Password = password,
                Engine = Engine,
                Host = Text(definition.Inputs, "host"),
                Port = definition.Inputs["port"]!.GetValue<int>(),
                Database = Text(definition.Inputs, "database"),
                Expires = Epoch.AddSeconds(121),
                CreationStatement = Text(definition.Inputs, "creationStatement")
            };
            leases.Add(id, issued);
            principals.Add(issued.User, issued);
            Issuances.Add(issued);
            return (200, new
            {
                dynamicSecret = Projection(definition),
                lease = Lease(issued),
                data = new { DB_USERNAME = issued.User, DB_PASSWORD = issued.Password }
            });
        }
        string[] segments = path.Split('/');
        if (segments[4] == "leases")
        {
            Guid id = Guid.Parse(segments[5]);
            if (method == "DELETE") LeaseDeleteRequests++;
            if (!leases.TryGetValue(id, out var issued)) return (404, new { });
            if (method == "DELETE")
            {
                if (mode == "cleanup-revoke-denied") return (403, new { });
                if (mode == "cleanup-revoke-echo") return (200, new { lease = Lease(issued) });
                var definition = definitions.Values.Single(d => d.Id == issued.Definition);
                Capture(definition.Inputs, "revoke", definition.Id);
                leases.Remove(id);
                if (mode != "cleanup-orphan") principals.Remove(issued.User);
            }
            return (200, new { lease = Lease(issued) });
        }
        string selectedName = Uri.UnescapeDataString(segments[4]);
        if (method == "DELETE") DefinitionDeleteRequests++;
        if (!definitions.TryGetValue(selectedName, out var selected)) return (404, new { });
        if (segments.Length > 5)
        {
            if (observingCleanup && role == "observer" && mode == "cleanup-inventory-mismatch")
                return (200, new { leases = Array.Empty<object>() });
            return (200, new { leases = leases.Values.Where(l => l.Definition == selected.Id).Select(Lease).ToArray() });
        }
        if (method == "GET" && role == "administrative")
        {
            if (!observingCleanup && mode == "cleanup-replacement")
            {
                var existing = leases.Values.First(lease => lease.Definition == selected.Id);
                var replacement = selected with { Id = Guid.NewGuid() };
                var reassigned = existing with { Definition = replacement.Id };
                definitions[selectedName] = selected = replacement;
                leases[existing.Id] = reassigned;
                principals[existing.User] = reassigned;
                CleanupReplacementId = replacement.Id;
                CleanupReplacementLeaseId = reassigned.Id;
            }
            if (!observingCleanup && mode == "cleanup-unowned-lease")
            {
                var existing = leases.Values.First(lease => lease.Definition == selected.Id);
                Guid id = Guid.NewGuid();
                var other = existing with { Id = id, User = "other-" + id.ToString("N"), Password = id.ToString("N") };
                leases.Add(id, other);
                principals.Add(other.User, other);
                UnownedLeaseId = id;
            }
            observingCleanup = true;
        }
        if (method == "GET" && observingCleanup && role == "observer" && mode == "cleanup-definition-mismatch")
            return (200, new { dynamicSecret = Projection(selected with { Id = Guid.NewGuid() }) });
        if (method == "PATCH")
        {
            var data = body["data"]!.AsObject();
            var merged = selected.Inputs.DeepClone().AsObject();
            if (data["inputs"] is JsonObject patch && mode != "ignored-patch")
                foreach (var pair in patch) merged[pair.Key] = pair.Value?.DeepClone();
            if (!Capture(merged, "save", selected.Id)) return (400, new { });
            if (mode != "echo-only")
            {
                selected = selected with
                {
                    CommitSequence = sequence + 1,
                    Inputs = merged,
                    DefaultTtl = data["defaultTTL"]?.GetValue<string>() ?? selected.DefaultTtl,
                    Metadata = data.ContainsKey("metadata") ? data["metadata"]?.DeepClone() : selected.Metadata,
                    UsernameTemplate = data.ContainsKey("usernameTemplate") ?
                        data["usernameTemplate"]?.DeepClone() : selected.UsernameTemplate
                };
                definitions[selectedName] = selected;
            }
            Mutations.Add(new()
            {
                Sequence = ++sequence,
                Role = role,
                Applied = true,
                Name = selected.Name,
                Definition = selected.Id.ToString()
            });
            if (mode == "replay") Mutations.Add(new()
            {
                Sequence = ++sequence,
                Role = role,
                Applied = true,
                Name = selected.Name,
                Definition = selected.Id.ToString()
            });
        }
        if (method == "DELETE") definitions.Remove(selectedName);
        return (200, new { dynamicSecret = Projection(selected) });
    }

    // A session is derived solely from provider committed inputs. Wrong admin and
    // trust controls consult the provisioned targets, not requested observations.
    private bool Capture(JsonObject inputs, string phase, Guid definition)
    {
        string host = Text(inputs, "host");
        DynamicSqlInput? target = host == Baseline.Host ? Baseline : host == Selected.Host ? Selected : null;
        bool accepted = target is not null && Text(inputs, "username") == target.Username &&
            Text(inputs, "password") == target.Password && Text(inputs, "database") == target.Database &&
            inputs["port"]!.GetValue<int>() == target.Port &&
            (Text(inputs, "ca") == "" || TrustAccepted(host, chain: Text(inputs, "ca"))) &&
            RouteAccepted(host, gateway: Text(inputs, "gatewayId"), pool: Text(inputs, "gatewayPoolId"));
        string admin = mode == "admin-path-wrong" ? Baseline.Username : Text(inputs, "username");
        Sessions.Add(new()
        {
            Sequence = ++sequence,
            Phase = phase,
            Definition = definition,
            Host = host,
            Admin = admin,
            Ca = Text(inputs, "ca"),
            Gateway = Text(inputs, "gatewayId"),
            Pool = Text(inputs, "gatewayPoolId"),
            MssqlEncryption = Engine == NativeSqlEngine.SqlServer && inputs["sslEnabled"]?.GetValue<bool>() == true,
            Accepted = accepted,
            Statement = Text(inputs, phase == "issue" ? "creationStatement" :
            phase == "revoke" ? "revocationStatement" : "renewStatement")
        });
        return accepted;
    }

    internal JsonObject Snapshot(Guid definition)
    {
        lock (folders)
        {
            var record = definitions.Values.Single(d => d.Id == definition);
            return new()
            {
                ["committedDefinitionId"] = record.Id,
                ["commitSequence"] = record.CommitSequence,
                ["committedInputs"] = record.Inputs.DeepClone(),
                ["metadata"] = record.Metadata?.DeepClone(),
                ["usernameTemplate"] = record.UsernameTemplate?.DeepClone(),
                ["sessions"] = JsonSerializer.SerializeToNode(Sessions.Where(s => s.Definition == definition)),
                ["settled"] = MutationSettlementEstablished,
                ["commitCount"] = Mutations.Count(m => m.Definition == definition.ToString() && m.Applied),
                ["borrowedRootPreserved"] = BorrowedRootIntact,
                ["principalCount"] = principals.Count
            };
        }
    }

    internal bool OwnsLease(Guid definition, Guid lease)
    {
        lock (folders)
            return definitions.Values.Any(item => item.Id == definition) &&
                leases.TryGetValue(lease, out var item) && item.Definition == definition;
    }

    internal bool AdminAccepted(DynamicSqlInput target, string password) =>
        (target == Baseline || target == Selected) && target.Password == password;

    internal bool TrustAccepted(string host, string chain) =>
        (host == Baseline.Host || host == Selected.Host) &&
        (chain == Baseline.Ca || chain == Selected.Ca);

    internal bool RouteAccepted(string host, string gateway, string pool) =>
        (host == Baseline.Host || host == Selected.Host) &&
        (gateway == "" || gateway == Baseline.GatewayId || gateway == Selected.GatewayId) &&
        (pool == "" || pool == Baseline.GatewayPoolId || pool == Selected.GatewayPoolId);

    internal ValueTask<SecretErrorCategory?> QueryAsync(DynamicBackendCoordinate coordinate, SecretMaterial username,
        SecretMaterial password, string action, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (folders)
        {
            bool authenticated = MatchPrincipalLocked(username, password, coordinate, out _);
            return ValueTask.FromResult<SecretErrorCategory?>(authenticated && action == "select" ? null : SecretErrorCategory.Denied);
        }
    }

    public ValueTask<DynamicBackendFacts> MeasureAsync(DynamicBackendCoordinate coordinate,
        SecretMaterial username, SecretMaterial password, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (folders)
        {
            bool accepted = MatchPrincipalLocked(username, password, coordinate, out var principal);
            return ValueTask.FromResult(new DynamicBackendFacts(coordinate,
                accepted ? BackendAuthentication.Accepted : BackendAuthentication.Rejected,
                AllowedActions: accepted ? ["select"] : [], DeniedActions: accepted ? ["write"] : [], accepted ? principal!.Expires : null));
        }
    }

    private bool MatchPrincipalLocked(SecretMaterial username, SecretMaterial password,
        DynamicBackendCoordinate coordinate, out Issued? matched)
    {
        foreach (var candidate in principals.Values)
        {
            if (candidate.Id != coordinate.LeaseId || candidate.Definition != coordinate.DefinitionId ||
                candidate.Engine != coordinate.Engine || candidate.Host != coordinate.Host ||
                candidate.Port != coordinate.Port || candidate.Database != coordinate.Database)
                continue;
            byte[] expectedUser = Encoding.UTF8.GetBytes(candidate.User);
            byte[] expectedPassword = Encoding.UTF8.GetBytes(candidate.Password);
            try
            {
                bool userMatches = username.UseUtf8(expectedUser, static (actual, expected) =>
                    actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(left: actual, right: expected));
                bool passwordMatches = password.UseUtf8(expectedPassword, static (actual, expected) =>
                    actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(left: actual, right: expected));
                if (userMatches && passwordMatches)
                {
                    matched = candidate;
                    return true;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expectedUser);
                CryptographicOperations.ZeroMemory(expectedPassword);
            }
        }
        matched = null;
        return false;
    }

    private JsonObject Folder(string id, string? pathField = null, bool includeScope = false)
    {
        var folder = new JsonObject
        {
            ["id"] = id,
            ["envId"] = EnvironmentId,
            ["name"] = folders[id].Name,
            ["createdAt"] = Epoch,
            ["updatedAt"] = Epoch
        };
        if (pathField is not null) folder[pathField] = folders[id].Path;
        if (includeScope)
        {
            folder["projectId"] = ProjectId;
            folder["environment"] = new JsonObject { ["envId"] = EnvironmentId, ["envName"] = "env", ["envSlug"] = "env" };
        }
        return folder;
    }
    private static object Projection(Definition definition) => new
    {
        id = definition.Id,
        name = definition.Name,
        folderId = definition.FolderId,
        type = "sql-database",
        defaultTTL = definition.DefaultTtl,
        maxTTL = definition.MaximumTtl,
        version = 1,
        createdAt = Epoch,
        updatedAt = Epoch,
        status = (string?)null
    };
    private static object Lease(Issued issued) => new
    {
        id = issued.Id,
        dynamicSecretId = issued.Definition,
        createdAt = Epoch.AddSeconds(1),
        expireAt = issued.Expires,
        updatedAt = Epoch.AddSeconds(1),
        version = 1,
        externalEntityId = issued.User,
        status = (string?)null
    };
    private static string Text(JsonObject json, string field) => json[field]?.GetValue<string>() ?? "";

    public async ValueTask DisposeAsync()
    {
        await shutdown.CancelAsync();
        try { await accept; }
        finally { listener.Stop(); }
        await Task.WhenAll(connections);
        shutdown.Dispose();
    }

    private sealed record Definition
    {
        public required Guid Id { get; init; }
        public required string Name { get; init; }
        public required string FolderId { get; init; }
        public required string DefaultTtl { get; init; }
        public required string MaximumTtl { get; init; }
        public required JsonObject Inputs { get; init; }
        public required JsonNode? Metadata { get; init; }
        public required JsonNode? UsernameTemplate { get; init; }
        public long CommitSequence { get; init; }
    }
    internal sealed record Issued
    {
        public required Guid Id { get; init; }
        public required Guid Definition { get; init; }
        public required string User { get; init; }
        public required string Password { get; init; }
        public required NativeSqlEngine Engine { get; init; }
        public required string Host { get; init; }
        public required int Port { get; init; }
        public required string Database { get; init; }
        public required DateTimeOffset Expires { get; init; }
        public required string CreationStatement { get; init; }

        public override string ToString() => "[Issued]";
    }
    internal sealed record Session
    {
        public required long Sequence { get; init; }
        public required string Phase { get; init; }
        public required Guid Definition { get; init; }
        public required string Host { get; init; }
        public required string Admin { get; init; }
        public required string Ca { get; init; }
        public required string Gateway { get; init; }
        public required string Pool { get; init; }
        public required bool MssqlEncryption { get; init; }
        public required bool Accepted { get; init; }
        public required string Statement { get; init; }

        public override string ToString() => "[Session]";
    }
    internal sealed record Mutation
    {
        public required long Sequence { get; init; }
        public required string Role { get; init; }
        public required bool Applied { get; init; }
        public required string Name { get; init; }
        public required string Definition { get; init; }
    }
}
