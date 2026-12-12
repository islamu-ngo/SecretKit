using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Conformance.Tests;

// This controlled source reads the fixture's committed store and session journal.
// Arm supplies correlation only. It cannot supply any successful effect fact.
internal sealed class InfisicalSqlInputEffectSource(InfisicalSqlInputEffectFixture fixture) : HttpMessageHandler
{
    private sealed record RecoveryGrant
    {
        public required SqlInputRootAttempt Attempt { get; init; }
        public required string RecoveryId { get; init; }
        public required string RegistrationId { get; init; }
        public required long Sequence { get; init; }
        public required DateTimeOffset ObservedAt { get; init; }
        public required string CensusHash { get; init; }
    }

    private readonly object gate = new();
    private SqlInputRootAttempt? root;
    private SqlInputBinding? binding;
    private SqlInputArm? arm;
    private SqlInputFence? fence;
    private RecoveryGrant? grant;
    private SqlRetainedProfileWitness retainedProfile = new();
    private long? committedSequence;
    private long openSequence;
    private JsonObject? profiles;
    private long cursor;
    private bool ownedRoot;
    private bool closed;
    private bool extraPendingDelivery;
    private int opens;
    private int arms;
    private int observations;
    private int recoveries;
    private int releases;
    private int releaseRequests;
    private int destructiveCleanupEntries;
    private int registrations;
    private bool recoveredOriginalRoot;
    private bool closedOriginalRoot;

    internal ConcurrentBag<byte[]> Buffers { get; } = [];
    internal int Opens { get { lock (gate) return opens; } }
    internal string? OpenedRelease { get { lock (gate) return root?.ProviderVersion; } }
    internal SqlInputRootAttempt? OriginalRoot { get { lock (gate) return root; } }
    internal int Arms { get { lock (gate) return arms; } }
    internal bool RecoveredOriginalRoot { get { lock (gate) return recoveredOriginalRoot; } }
    internal bool ClosedOriginalRoot { get { lock (gate) return closedOriginalRoot; } }
    internal int Observations { get { lock (gate) return observations; } }
    internal Func<Guid, JsonObject> ReadCommitted { get; set; } = fixture.Snapshot;
    internal int Recoveries { get { lock (gate) return recoveries; } }
    internal int Releases { get { lock (gate) return releases; } }
    internal int ReleaseRequests { get { lock (gate) return releaseRequests; } }
    internal int DestructiveCleanupEntries { get { lock (gate) return destructiveCleanupEntries; } }
    internal int Registrations { get { lock (gate) return registrations; } }
    internal bool OwnedRootPresent { get { lock (gate) return ownedRoot; } }
    internal string SecondaryFault { get; set; } = "";
    internal Action? OnRecovered { get; set; }

    internal void RecordPendingDelivery() { lock (gate) extraPendingDelivery = true; }
    internal void RecordBorrowedDamage() => fixture.MarkBorrowedDamaged();

    internal InfisicalSqlInputObserver CreateObserver() => new(
        new(new(new("https://controlled.invalid/private/"), Token: "controlled-source-token", Identity: "sql-source", 30),
            this, length => { byte[] bytes = new byte[length]; Buffers.Add(bytes); return bytes; }),
        "sql-source", SqlInputSource.ControlledFixture);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        byte[] bytes = await request.Content!.ReadAsByteArrayAsync(token);
        Buffers.Add(bytes);
        JsonObject command;
        try { command = JsonNode.Parse(bytes)!.AsObject(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        try
        {
            string route = request.RequestUri!.Segments.Last();
            if (route == "close") return new(HttpStatusCode.Gone);

            object? result;
            Action? callback = null;
            lock (gate)
            {
                result = route switch
                {
                    "open" => OpenLocked(command),
                    "arm" => ArmLocked(command),
                    "complete" => CompleteLocked(command),
                    "observe" => ObserveLocked(command),
                    "recover" => RecoverLocked(command, out callback),
                    "release" => TryReleaseLocked(command),
                    _ => throw new InvalidOperationException("controlled-source-command")
                };
            }
            callback?.Invoke();
            if (result is null) return new(HttpStatusCode.Conflict);
            string nonce = command["nonce"]!.GetValue<string>();
            if (route == "open" && fixture.Mode == "lost-open-incomplete-close")
                throw new HttpRequestException("controlled-open-response-loss");
            byte[] responseBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce,
                observerIdentity = "sql-source",
                observedAt = DateTimeOffset.UtcNow,
                facts = result
            }, InfisicalSqlInputEffectTests.Options);
            Buffers.Add(responseBytes);
            return new(HttpStatusCode.OK) { Content = new ClearingContent(responseBytes) };
        }
        finally { command.Clear(); }
    }

    private SqlInputBinding OpenLocked(JsonObject command)
    {
        retainedProfile = new();
        root = command["attempt"]!.Deserialize<SqlInputRootAttempt>(InfisicalSqlInputEffectTests.Options)!;
        profiles = command["profiles"]!.DeepClone().AsObject();
        arm = null;
        fence = null;
        grant = null;
        closed = false;
        extraPendingDelivery = false;
        bool absent = !ownedRoot && fixture.DefinitionCount == 0 && fixture.LeaseCount == 0 &&
            fixture.PrincipalCount == 0;
        ownedRoot = true;
        opens++;
        registrations = 1;
        long openSeq = Tick();
        openSequence = openSeq;
        bool different = fixture.Baseline.Host != fixture.Selected.Host &&
            fixture.Baseline.Username != fixture.Selected.Username && fixture.Baseline.Database != fixture.Selected.Database &&
            fixture.Baseline.Port != fixture.Selected.Port && fixture.Baseline.Password != fixture.Selected.Password;
        binding = new(root, RegistrationId: Guid.NewGuid().ToString(), SourceIdentity: "sql-source", ClockAuthority: "provider-application-clock", ClockEpoch: "controlled-epoch",
            Time(), openSeq, OwnedRootCreated: ownedRoot, RootInitiallyAbsent: absent,
            BaselineAdminAccepted: fixture.AdminAccepted(fixture.Baseline, fixture.Baseline.Password),
            SelectedAdminAccepted: fixture.AdminAccepted(fixture.Selected, fixture.Selected.Password),
            WrongAdminRejected: !fixture.AdminAccepted(fixture.Baseline, "wrong") && !fixture.AdminAccepted(fixture.Selected, "wrong"),
            DistinctContrasts: different, IndependentStorageQualified: fixture.Mode != "source-missing", AdminSessionCaptureQualified: true, TlsCaptureQualified: true, RoutingCaptureQualified: true);
        return binding;
    }

    private SqlInputArm ArmLocked(JsonObject command)
    {
        arms++;
        registrations = 2;
        var attempt = command["attempt"]!.Deserialize<SqlInputAttempt>(InfisicalSqlInputEffectTests.Options)!;
        arm = new(attempt, Guid.NewGuid().ToString(), Tick(), Time(), CaptureArmed: true);
        return arm;
    }

    private SqlInputFence CompleteLocked(JsonObject command)
    {
        var received = command["arm"]!.Deserialize<SqlInputArm>(InfisicalSqlInputEffectTests.Options)!;
        var receipt = command["receipt"]!.Deserialize<DispatchEvidence>(InfisicalSqlInputEffectTests.Options);
        // Only original native requests recorded after the arm qualify. A host
        // cancellation with no upstream request remains zero, not invented one.
        var actual = fixture.Mutations.Where(m => m.Sequence > received.Cursor &&
            m.Name == received.Attempt.OriginalName).ToArray();
        int committed = actual.Count(m => m.Applied);
        committedSequence = committed == 1 ? actual.Single(m => m.Applied).Sequence : null;
        Guid? definition = actual.LastOrDefault(m => m.Applied) is { } applied ?
            Guid.Parse(applied.Definition) : received.Attempt.DefinitionId;
        bool absent = definition is null || fixture.DefinitionCount == 0 ||
            (fixture.Mode == "contradictory-applied-absent" && actual.Any(m => m.Role == "runtime" && m.Applied));
        bool settled = fixture.MutationSettlementEstablished;
        fence = new(received, receipt, EventId: Guid.NewGuid().ToString(),
            ProviderRequestId: actual.Length == 0 ? null : "native-request-" + actual[0].Sequence, Tick(), Time(),
            MatchedRequests: actual.Length, MatchedCommits: committed, committed > 0, definition, IndependentStorageRead: true, DefinitionAbsent: absent,
            OriginalAttemptSettled: settled, ExcludesLateCommit: settled, NoReplay: actual.Length <= 1);
        arm = null;
        registrations = 1;
        return fence;
    }

    private SqlInputObservation ObserveLocked(JsonObject command)
    {
        Guid definition = command["definitionId"]!.GetValue<Guid>();
        var configuration = command["configuration"]!.Deserialize<SqlInputConfiguration>(InfisicalSqlInputEffectTests.Options);
        string phase = command["phase"]!.GetValue<string>();
        var snapshot = ReadCommitted(definition);
        JsonObject actual = snapshot["committedInputs"]!.AsObject();
        var original = profiles!["baseline"]!.Deserialize<DynamicSqlInput>(InfisicalSqlInputEffectTests.Options)!;
        var selected = profiles["selected"]!.Deserialize<DynamicSqlInput>(InfisicalSqlInputEffectTests.Options)!;
        string variant = profiles["variant"]!.GetValue<string>();
        bool creation = profiles["operation"]!.GetValue<string>() == "CreateDefinitionAsync";
        JsonObject expected = configuration == SqlInputConfiguration.Selected && creation ?
            Map(selected, variant) : Map(original);
        if (configuration == SqlInputConfiguration.Selected && !creation && variant != "inputs.omitted")
            foreach (var pair in Map(selected, variant)) expected[pair.Key] = pair.Value?.DeepClone();
        var sessions = fixture.Sessions.Where(s => s.Definition == definition && s.Phase == "issue").ToArray();
        var latest = sessions.LastOrDefault();
        var fresh = fixture.Issuances.LastOrDefault(i => i.Definition == definition);
        bool storage = variant == "inputs.omitted" && profiles["operation"]!.GetValue<string>() == "UpdateDefinitionAsync"
            ? fence is not null && retainedProfile.Matches(fence, phase, definition, committedSequence, snapshot, baseline: expected)
            : JsonNode.DeepEquals(node1: actual, node2: expected);
        bool admin = latest is not null && latest.Accepted && latest.Admin == Text(actual, "username");
        bool target = latest is not null && latest.Host == Text(actual, "host") &&
            fresh is not null && fresh.Host == latest.Host && fresh.Port == actual["port"]!.GetValue<int>() &&
            fresh.Database == Text(actual, "database");
        bool route = latest is not null && latest.Gateway == Text(actual, "gatewayId") &&
            latest.Pool == Text(actual, "gatewayPoolId") &&
            fixture.RouteAccepted(latest.Host, latest.Gateway, latest.Pool);
        bool tls = latest is not null && latest.Ca == Text(actual, "ca") &&
            latest.MssqlEncryption == (fixture.Engine == NativeSqlEngine.SqlServer &&
                actual["sslEnabled"]?.GetValue<bool>() == true);
        bool statements = latest is not null && fresh is not null &&
            latest.Statement == Text(actual, "creationStatement") && fresh.CreationStatement == latest.Statement;
        var settings = profiles["options"]!.AsObject();
        bool options = true;
        if (configuration == SqlInputConfiguration.Selected && settings["optionsSupplied"]?.GetValue<bool>() == true)
        {
            if (variant is "metadata.value" or "metadata.empty")
                options &= JsonNode.DeepEquals(node1: snapshot["metadata"],
                    node2: variant == "metadata.empty" ? new JsonArray() : settings["metadata"]);
            if (variant == "usernameTemplate.value")
                options &= JsonNode.DeepEquals(node1: snapshot["usernameTemplate"], node2: settings["usernameTemplate"]);
        }
        if (configuration == SqlInputConfiguration.Selected && settings["clearUsernameTemplate"]?.GetValue<bool>() == true)
            options &= snapshot["usernameTemplate"] is null;
        observations++;
        return new(binding!, definition, configuration, phase, EventId: Guid.NewGuid().ToString(), Tick(), Time(),
            IndependentStorageRead: true, PersistedMergeMatches: storage, OptionsMatch: options, AdminPrincipalMatches: admin, AdminTargetMatches: target,
            WrongAdminRejected: !fixture.AdminAccepted(fixture.Baseline, "wrong") && !fixture.AdminAccepted(fixture.Selected, "wrong"),
            ActualAdminSessionCaptured: latest is not null, GatewayRouteMatches: route, EngineQualifiedTlsMatches: tls, OwnedCaChain: fixture.TrustAccepted(host: Text(actual, "host"), chain: Text(actual, "ca")),
            InvalidTrustRejected: !fixture.TrustAccepted(host: Text(actual, "host"), chain: "invalid-trust"),
            FreshPublicLeaseObserved: fresh is not null && latest is not null && latest.Sequence > (fence?.Arm.Cursor ?? 0), RetainedStatementsMatch: statements);
    }

    private SqlInputRecovery? RecoverLocked(JsonObject command, out Action? callback)
    {
        callback = null;
        var original = command["attempt"]!.Deserialize<SqlInputRootAttempt>(InfisicalSqlInputEffectTests.Options)!;
        if (root is null || closed || original != root) return null;
        recoveries++;
        recoveredOriginalRoot = true;
        string recoveryId = Guid.NewGuid().ToString();
        string registrationId = binding?.RegistrationId ?? "recover-" + recoveryId;
        long seq = Tick();
        DateTimeOffset observedAt = Time();
        var recovery = SnapshotLocked(original, recoveryId, registrationId, seq, observedAt);
        grant = recovery.Releasable
            ? new()
            {
                Attempt = original,
                RecoveryId = recoveryId,
                RegistrationId = registrationId,
                Sequence = seq,
                ObservedAt = observedAt,
                CensusHash = SqlInputRelease.Fingerprint(recovery)
            }
            : null;
        callback = OnRecovered;
        return recovery;
    }

    private SqlInputCleanup? TryReleaseLocked(JsonObject command)
    {
        releaseRequests++;
        // Single-use grant consumed unconditionally before live re-measurement or deletion.
        RecoveryGrant? current = grant;
        grant = null;
        var original = command["attempt"]!.Deserialize<SqlInputRootAttempt>(InfisicalSqlInputEffectTests.Options)!;
        string? recoveryId = command["recoveryId"]?.GetValue<string>();
        string? censusHash = command["censusHash"]?.GetValue<string>();
        if (current is null || root is null || closed || original != root || original != current.Attempt ||
            recoveryId != current.RecoveryId || censusHash != current.CensusHash)
            return null;
        // Atomic live CWE-367 re-measurement under lock without mutating sequence.
        var live = SnapshotLocked(original, current.RecoveryId, current.RegistrationId, current.Sequence, current.ObservedAt);
        if (!live.Releasable || SqlInputRelease.Fingerprint(live) != current.CensusHash)
            return null;
        destructiveCleanupEntries++;
        closedOriginalRoot = true;
        ownedRoot = false;
        profiles?.Clear();
        profiles = null;
        arm = null;
        registrations = 0;
        closed = true;
        releases++;
        return new(original, Closed: true, OwnedRootRemoved: !ownedRoot, BorrowedStatePreserved: fixture.BorrowedRootIntact,
            DefinitionsAbsent: fixture.DefinitionCount == 0, LeasesAbsent: fixture.LeaseCount == 0, PrincipalsAbsent: fixture.PrincipalCount == 0,
            PrivateProfilesDestroyed: profiles is null, OriginalAttemptsSettled: fixture.MutationSettlementEstablished, LateCreationFenced: fixture.MutationSettlementEstablished,
            RemainingRegistrations: registrations, PendingDeliveries: 0);
    }

    private SqlInputRecovery SnapshotLocked(SqlInputRootAttempt original, string recoveryId,
        string registrationId, long seq, DateTimeOffset observedAt)
    {
        var trialMutations = fixture.Mutations.Where(m => m.Sequence > openSequence).ToArray();
        int principals = fixture.Mode == "lost-open-incomplete-close"
            ? Math.Max(val1: fixture.PrincipalCount, val2: 1)
            : fixture.PrincipalCount;
        bool settled = fixture.MutationSettlementEstablished;
        return new(original, recoveryId, registrationId, seq, observedAt, OwnedRootPresent: ownedRoot,
            BorrowedStatePreserved: fixture.BorrowedRootIntact, DefinitionsCount: fixture.DefinitionCount, LeasesCount: fixture.LeaseCount, PrincipalsCount: principals,
            FoldersCount: fixture.FolderCount, MatchedRequests: trialMutations.Length, MatchedCommits: trialMutations.Count(m => m.Applied),
            OriginalAttemptsSettled: settled, LateCreationFenced: settled, RemainingRegistrations: registrations,
            PendingDeliveries: SecondaryFault == "recover-pending" || extraPendingDelivery ? 1 : 0);
    }

    private long Tick()
    {
        cursor = fixture.Tick();
        return cursor;
    }
    private DateTimeOffset Time() => InfisicalSqlInputEffectFixture.Epoch.AddTicks(Math.Max(val1: cursor, val2: fixture.Sequence));
    private static string Text(JsonObject json, string key) => json[key]?.GetValue<string>() ?? "";

    private static JsonObject Map(DynamicSqlInput input, string variant = "full")
    {
        var result = new JsonObject
        {
            ["client"] = input.Engine switch
            {
                NativeSqlEngine.Postgres => "postgres",
                NativeSqlEngine.Mysql => "mysql2",
                NativeSqlEngine.Oracle => "oracledb",
                NativeSqlEngine.SqlServer => "mssql",
                NativeSqlEngine.SapAse => "sap-ase",
                NativeSqlEngine.Vertica => "vertica",
                _ => throw new InvalidOperationException("controlled-engine")
            },
            ["host"] = input.Host,
            ["port"] = input.Port,
            ["database"] = input.Database,
            ["username"] = input.Username,
            ["password"] = input.Password,
            ["creationStatement"] = input.CreationStatement,
            ["revocationStatement"] = input.RevocationStatement
        };
        if (variant != "sql.renewStatement.omitted" && input.RenewalStatement is not null)
            result["renewStatement"] = input.RenewalStatement;
        if (variant != "sql.ca.omitted" && input.Ca is not null) result["ca"] = input.Ca;
        if (variant != "sql.sslEnabled.omitted" && input.SslEnabled is not null)
            result["sslEnabled"] = variant == "sql.sslEnabled.false" ? false :
                variant == "sql.sslEnabled.true" ? true : input.SslEnabled;
        if (variant is "full" or "gatewayId.value") result["gatewayId"] = input.GatewayId;
        if (variant is "full" or "gatewayPoolId.value") result["gatewayPoolId"] = input.GatewayPoolId;
        if (variant == "gatewayId.null") result["gatewayId"] = null;
        if (variant == "gatewayPoolId.null") result["gatewayPoolId"] = null;
        if (variant == "passwordRequirements.value")
        {
            var policy = input.PasswordRequirements!;
            result["passwordRequirements"] = new JsonObject
            {
                ["length"] = policy.Length,
                ["allowedSymbols"] = policy.AllowedSymbols,
                ["required"] = new JsonObject
                {
                    ["lowercase"] = policy.Lowercase,
                    ["uppercase"] = policy.Uppercase,
                    ["digits"] = policy.Digits,
                    ["symbols"] = policy.Symbols
                }
            };
        }
        return result;
    }

    private sealed class ClearingContent : ByteArrayContent
    {
        private readonly byte[] bytes;
        internal ClearingContent(byte[] bytes) : base(bytes) => this.bytes = bytes;
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
