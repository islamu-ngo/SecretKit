using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// The HTTP source API is open/arm/complete/observe/recover/release (close is 410 Gone).
// Private profiles are expectations only: committed state and original validation come from the wire.
internal sealed class InfisicalNonSqlInputEffectSource(InfisicalNonSqlInputEffectFixture fixture) : HttpMessageHandler
{
    private sealed record RecoveryGrant
    {
        public required NonSqlInputRootAttempt Attempt { get; init; }
        public required string RecoveryId { get; init; }
        public required string RegistrationId { get; init; }
        public required long Sequence { get; init; }
        public required DateTimeOffset ObservedAt { get; init; }
        public required string CensusHash { get; init; }
    }

    private sealed class MutationWindow(NonSqlInputArm arm)
    {
        internal NonSqlInputArm Arm { get; } = arm;
        internal long? CompletedSequence { get; set; }
    }

    private readonly object gate = new();
    private readonly List<MutationWindow> armedMutationWindows = [];
    private NonSqlInputRootAttempt? root;
    private NonSqlInputBinding? binding;
    private NonSqlInputArm? pending;
    private NonSqlInputFence? fence;
    private RecoveryGrant? grant;
    private JsonObject? packet;
    private JsonObject? baseline;
    private JsonObject? selected;
    private bool registered;
    private bool closed;
    private bool extraPendingDelivery;
    private int opens;
    private string? openedRelease;
    private int requests;
    private int observations;
    private int recoveries;
    private int releases;
    private int releaseRequests;
    private int destructiveCleanupEntries;
    private bool recoveredOriginalRoot;
    private bool closedOriginalRoot;

    internal ConcurrentBag<byte[]> Buffers { get; } = [];
    internal int Opens { get { lock (gate) return opens; } }
    internal string? OpenedRelease { get { lock (gate) return openedRelease; } }
    internal int Requests { get { lock (gate) return requests; } }
    internal int Observations { get { lock (gate) return observations; } }
    internal int Recoveries { get { lock (gate) return recoveries; } }
    internal int Releases { get { lock (gate) return releases; } }
    internal int ReleaseRequests { get { lock (gate) return releaseRequests; } }
    internal bool RecoveredOriginalRoot { get { lock (gate) return recoveredOriginalRoot; } }
    internal bool ClosedOriginalRoot { get { lock (gate) return closedOriginalRoot; } }
    internal int DestructiveCleanupEntries { get { lock (gate) return destructiveCleanupEntries; } }
    internal bool OwnedRootPresent { get { lock (gate) return registered; } }
    internal string SecondaryFault { get; set; } = "";
    internal Action? OnRecovered { get; set; }
    internal int Registrations { get { lock (gate) return (registered ? 1 : 0) + (pending is null ? 0 : 1); } }
    internal bool PrivateCopiesDestroyed { get { lock (gate) return packet is null && baseline is null && selected is null; } }

    internal void RecordPendingDelivery() { lock (gate) extraPendingDelivery = true; }
    internal void RecordBorrowedDamage() => fixture.MarkBorrowedDamaged();

    internal InfisicalNonSqlInputObserver CreateObserver() => new(
        new(new(new("https://controlled.invalid/private/"), Token: "controlled-source-token", Identity: "nonsql-source", 30),
            this, length => { byte[] bytes = new byte[length]; Buffers.Add(bytes); return bytes; }),
        "nonsql-source", NonSqlInputSource.ControlledFixture);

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
            lock (gate) requests++;
            if (route == "close") return new(HttpStatusCode.Gone);

            object? facts;
            Action? callback = null;
            lock (gate)
            {
                facts = route switch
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
            if (facts is null) return new(HttpStatusCode.Conflict);
            string nonce = command["nonce"]!.GetValue<string>();
            if (route == "open" && fixture.Mode == "lost-open-incomplete-close")
                throw new HttpRequestException("controlled-open-response-loss");
            byte[] responseBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                nonce,
                observerIdentity = "nonsql-source",
                observedAt = DateTimeOffset.UtcNow,
                facts
            }, InfisicalNonSqlInputEffectTests.Options);
            Buffers.Add(responseBytes);
            return new(HttpStatusCode.OK) { Content = new ClearingContent(responseBytes) };
        }
        finally { command.Clear(); }
    }

    private NonSqlInputBinding OpenLocked(JsonObject command)
    {
        root = command["attempt"]!.Deserialize<NonSqlInputRootAttempt>(InfisicalNonSqlInputEffectTests.Options)!;
        openedRelease = root.ProviderVersion;
        packet = command["profiles"]!.DeepClone().AsObject();
        baseline = MapPacket(packet["baseline"]!.AsObject());
        selected = MapPacket(packet["selected"]!.AsObject());
        pending = null;
        fence = null;
        grant = null;
        closed = false;
        extraPendingDelivery = false;
        armedMutationWindows.Clear();
        bool absent = !registered && fixture.DefinitionCount == 0;
        registered = true;
        long sequence = fixture.Tick();
        binding = new(root, RegistrationId: Guid.NewGuid().ToString(), SourceIdentity: "nonsql-source",
            ClockAuthority: "provider-application-clock", ClockEpoch: "controlled-epoch", fixture.Now, sequence, OwnedRootCreated: registered, RootInitiallyAbsent: absent,
            DistinctContrasts: !JsonNode.DeepEquals(node1: baseline, node2: selected), IndependentStorageQualified: true, ProviderValidationCaptureQualified: true, UpstreamDispositionCaptureQualified: true, DeploymentAuthorityQualified: true);
        opens++;
        return fixture.Mode switch
        {
            "foreign-source" => binding with { SourceIdentity = "foreign-source" },
            "foreign-profile" => binding with { Attempt = root with { SourceProfile = "foreign-profile" } },
            "foreign-provider" => binding with { Attempt = root with { Provider = InfisicalDynamicProvider.SqlDatabase } },
            "foreign-epoch" => binding with { ClockAuthority = "foreign-clock" },
            "foreign-attempt" => binding with { Attempt = root with { Id = "foreign-attempt" } },
            _ => binding
        };
    }

    private NonSqlInputArm ArmLocked(JsonObject command)
    {
        var attempt = command["attempt"]!.Deserialize<NonSqlInputAttempt>(InfisicalNonSqlInputEffectTests.Options)!;
        long cursor = fixture.Tick();
        pending = new(attempt, Guid.NewGuid().ToString(), cursor, fixture.Now, CaptureArmed: true);
        if (!NonSqlInputEvidenceGuard.IsRead(attempt.Operation))
            armedMutationWindows.Add(new(pending));
        return pending;
    }

    private NonSqlInputFence CompleteLocked(JsonObject command)
    {
        var arm = command["arm"]!.Deserialize<NonSqlInputArm>(InfisicalNonSqlInputEffectTests.Options)!;
        var receipt = command["receipt"]!.Deserialize<DispatchEvidence>(InfisicalNonSqlInputEffectTests.Options);
        bool read = arm.Attempt.Operation is "InspectDefinitionAsync" or "ListDefinitionsAsync";
        var actual = fixture.Requests.Where(r => r.Sequence > arm.Cursor &&
            (r.Name == arm.Attempt.OriginalName || arm.Attempt.Operation == "ListDefinitionsAsync" && r.Name == "")).ToArray();
        int commits = actual.Count(r => r.Applied);
        Guid? id = actual.LastOrDefault(r => r.DefinitionId is not null)?.DefinitionId ?? arm.Attempt.DefinitionId;
        bool absent = fixture.Snapshot(id) is null;
        bool settled = MutationSettlementEstablished();
        long sequence = fixture.Tick();
        if (!read && armedMutationWindows.LastOrDefault(w => w.Arm.Attempt.Id == arm.Attempt.Id) is { } window)
            window.CompletedSequence = sequence;
        fence = new(arm, receipt, EventId: Guid.NewGuid().ToString(),
            ProviderRequestId: actual.Length == 0 ? null : "native-request-" + actual[0].Sequence, sequence, fixture.Now,
            MatchedRequests: actual.Length, MatchedCommits: commits, commits != 0 && !read, id, IndependentStorageRead: true, DefinitionAbsent: absent,
            OriginalAttemptSettled: settled, ExcludesLateCommit: settled,
            NoReplay: actual.Length <= 1, UpstreamActionsTerminal: fixture.PendingActions == 0, fixture.PendingActions);
        pending = null;
        return fixture.Mode == "foreign-epoch-after-open" ?
            fence with
            {
                Arm = arm with
                {
                    Attempt = arm.Attempt with
                    { Binding = arm.Attempt.Binding with { ClockEpoch = "foreign-epoch" } }
                }
            } : fence;
    }

    private NonSqlInputObservation ObserveLocked(JsonObject command)
    {
        Guid? id = command["definitionId"]?.GetValue<Guid>();
        var configuration = command["configuration"]!.Deserialize<NonSqlInputConfiguration>(InfisicalNonSqlInputEffectTests.Options);
        string phase = command["phase"]!.GetValue<string>();
        var saved = fixture.Snapshot(id);
        var original = fixture.Validations.LastOrDefault(v => v.DefinitionId == id) ??
            fixture.Validations.FirstOrDefault();
        // Read/delete reuse the original validation sequence; GET/DELETE never
        // fabricate a new administrative session or a local transformation.
        bool selectedConfiguration = configuration == NonSqlInputConfiguration.Selected;
        var expected = baseline!.DeepClone().AsObject();
        string operation = packet!["options"]!["operation"]!.GetValue<string>();
        string variant = packet["options"]!["variant"]!.GetValue<string>();
        if (selectedConfiguration && operation == "CreateDefinitionAsync") expected = selected!.DeepClone().AsObject();
        else if (selectedConfiguration && operation == "UpdateDefinitionAsync" && variant != "inputs.omitted")
        {
            foreach (var pair in selected!) expected[pair.Key] = pair.Value?.DeepClone();
            if (selected["gatewayId"]?.GetValue<string>() is { Length: > 0 }) expected["gatewayPoolId"] = null;
            else if (selected["gatewayPoolId"]?.GetValue<string>() is { Length: > 0 }) expected["gatewayId"] = null;
            if (fixture.Provider == InfisicalDynamicProvider.Oauth2 && expected["clientAuth"] is JsonObject auth &&
                !auth.ContainsKey("clientSecret"))
                auth["clientSecret"] = baseline["clientAuth"]!["clientSecret"]?.DeepClone();
        }
        ExpectedDefaults(expected, fixture.Provider);
        bool local = root!.ValidationKind == NonSqlValidationKind.LocalValidation;
        JsonObject? committed = saved?.Inputs.DeepClone().AsObject();
        if (fixture.Provider == InfisicalDynamicProvider.Ssh && committed is not null)
        { committed.Remove("caPrivateKey"); committed.Remove("caPublicKey"); }
        bool storage = configuration == NonSqlInputConfiguration.Absent ? saved is null :
            committed is not null && JsonNode.DeepEquals(node1: committed, node2: expected);
        var settings = packet["options"]!.AsObject();
        bool optionsChanged = fence!.Applied && fence.Arm.Attempt.Variant != "seed" &&
            fence.Arm.Attempt.Operation is "CreateDefinitionAsync" or "UpdateDefinitionAsync";
        JsonNode? expectedMetadata = optionsChanged &&
            variant != "options.omitted" && variant != "metadata.omitted" ?
            variant == "metadata.value" ? settings["metadata"] : new JsonArray() : null;
        JsonNode? expectedUsername = optionsChanged && variant == "usernameTemplate.value" ?
            settings["usernameTemplate"] : null;
        bool options = saved is null || JsonNode.DeepEquals(node1: saved.Metadata, node2: expectedMetadata) &&
            JsonNode.DeepEquals(node1: saved.UsernameTemplate, node2: expectedUsername);
        bool validation = original is not null && original.Accepted &&
            (saved is null || saved.ValidationSequence == original.Sequence);
        bool admin = !local && original is not null && original.Principal == Principal(expected) &&
            original.Target == Target(expected);
        bool transport = original is not null && original.Trust == Text(expected, "ca") &&
            original.Route == (fixture.Provider == InfisicalDynamicProvider.IbmApiConnect ? "direct" :
                Text(expected, "gatewayId") + "/" + Text(expected, "gatewayPoolId"));
        var wrong = expected.DeepClone().AsObject();
        PoisonSecret(wrong);
        bool wrongRejected = !local && !fixture.AuthorityAccepted(wrong);
        var keys = fixture.Keys.Where(k => k.DefinitionId == (id ?? original?.DefinitionId)).ToArray();
        bool lineage = fixture.Provider == InfisicalDynamicProvider.Ssh && keys.Length != 0 &&
            keys.Zip(keys.Skip(1)).All(pair => (pair.First.Algorithm == pair.Second.Algorithm) ==
                (pair.First.Lineage == pair.Second.Lineage)) &&
            (saved is null || InfisicalNonSqlInputEffectFixture.Text(saved.Inputs, "caPrivateKey") ==
                "controlled-private-" + keys[^1].Lineage);
        long sequence = fixture.Tick();
        observations++;
        if (fixture.Mode == "cleanup-replacement" && observations == 2 && saved is not null)
            fixture.ReplaceDefinitionForCleanup(saved);
        return new(binding!, id, configuration, phase, EventId: Guid.NewGuid().ToString(), sequence, fixture.Now,
            IndependentStorageRead: true, PersistedMergeMatches: storage, OptionsMatch: options, root.ValidationKind,
            AdministrativeAction: local ? null : original?.Action, AdministrativePrincipal: local ? null : original?.Principal, AdministrativeTarget: local ? null : original?.Target,
            ActualAdministrativeActionCaptured: !local && admin, WrongAuthorityRejected: wrongRejected,
            LocalTransformationMatches: local && storage && fixture.Mode != "ignored-local", LocalKeyLineageMatches: local && lineage,
            ProviderSpecificTransportMatches: !local && admin && transport,
            DeploymentAuthorityMatches: !local && admin && original?.DeploymentIdentity == "controlled-deployment-identity",
            OriginalValidationMatched: validation, BorrowedStatePreserved: fixture.BorrowedRootIntact);
    }

    private NonSqlInputRecovery? RecoverLocked(JsonObject command, out Action? callback)
    {
        callback = null;
        var attempt = command["attempt"]!.Deserialize<NonSqlInputRootAttempt>(InfisicalNonSqlInputEffectTests.Options)!;
        if (root is null || closed || attempt != root) return null;
        recoveries++;
        recoveredOriginalRoot = true;
        // Explicit event-driven controlled clock delivery, never forced disposal.
        // Unexpiring orphans stay active and block release admission.
        fixture.DeliverNaturalExpiry();
        string recoveryId = Guid.NewGuid().ToString();
        string registrationId = binding?.RegistrationId ?? "recover-" + recoveryId;
        long seq = fixture.Tick();
        DateTimeOffset observedAt = fixture.Now;
        var recovery = SnapshotLocked(attempt, recoveryId, registrationId, seq, observedAt);
        grant = recovery.Releasable
            ? new()
            {
                Attempt = attempt,
                RecoveryId = recoveryId,
                RegistrationId = registrationId,
                Sequence = seq,
                ObservedAt = observedAt,
                CensusHash = NonSqlInputRelease.Fingerprint(recovery)
            }
            : null;
        callback = OnRecovered;
        return recovery;
    }

    private NonSqlInputCleanup? TryReleaseLocked(JsonObject command)
    {
        releaseRequests++;
        // Single-use grant consumed unconditionally before live re-measurement or deletion.
        RecoveryGrant? current = grant;
        grant = null;
        var attempt = command["attempt"]!.Deserialize<NonSqlInputRootAttempt>(InfisicalNonSqlInputEffectTests.Options)!;
        string? recoveryId = command["recoveryId"]?.GetValue<string>();
        string? censusHash = command["censusHash"]?.GetValue<string>();
        if (current is null || root is null || closed || attempt != root || attempt != current.Attempt ||
            recoveryId != current.RecoveryId || censusHash != current.CensusHash)
            return null;
        // Atomic live CWE-367 re-measurement under lock without mutating sequence or clock.
        var live = SnapshotLocked(attempt, current.RecoveryId, current.RegistrationId, current.Sequence, current.ObservedAt);
        if (!live.Releasable || NonSqlInputRelease.Fingerprint(live) != current.CensusHash)
            return null;
        destructiveCleanupEntries++;
        closedOriginalRoot = true;
        registered = false;
        pending = null;
        packet?.Clear(); packet = null;
        baseline?.Clear(); baseline = null;
        selected?.Clear(); selected = null;
        foreach (var validation in fixture.Validations) validation.Inputs.Clear();
        closed = true;
        releases++;
        return new(attempt, Closed: true, OwnedRootRemoved: !registered, BorrowedStatePreserved: fixture.BorrowedRootIntact, DefinitionsAbsent: fixture.DefinitionCount == 0,
            PrivateProfilesDestroyed: packet is null && baseline is null && selected is null, OriginalAttemptsSettled: true, LateCreationFenced: true,
            OwnedUpstreamResourcesAbsent: fixture.ActiveResources == 0, OwnedUpstreamMaterialDisposed: fixture.ActiveMaterials == 0,
            PendingUpstreamActions: fixture.PendingActions, RemainingRegistrations: 0, PendingDeliveries: 0);
    }

    private NonSqlInputRecovery SnapshotLocked(NonSqlInputRootAttempt attempt, string recoveryId,
        string registrationId, long seq, DateTimeOffset observedAt)
    {
        int matchedRequests = 0;
        int matchedCommits = 0;
        foreach (var window in armedMutationWindows)
        {
            var actual = fixture.Requests.Where(r =>
                r.Sequence > window.Arm.Cursor &&
                (window.CompletedSequence is null || r.Sequence < window.CompletedSequence.Value) &&
                r.Name == window.Arm.Attempt.OriginalName).ToArray();
            matchedRequests += actual.Length;
            matchedCommits += actual.Count(r => r.Applied);
        }
        bool settled = fixture.PendingActions == 0 && MutationSettlementEstablished();
        int materials = fixture.Mode == "lost-open-incomplete-close"
            ? Math.Max(val1: fixture.ActiveMaterials, val2: 1)
            : fixture.ActiveMaterials;
        int currentRegistrations = (registered ? 1 : 0) + (pending is null ? 0 : 1);
        int pendingDeliveries = SecondaryFault == "recover-pending" || extraPendingDelivery || !settled ? 1 : 0;
        return new(attempt, recoveryId, registrationId, seq, observedAt, OwnedRootPresent: registered,
            BorrowedStatePreserved: fixture.BorrowedRootIntact, DefinitionsCount: fixture.DefinitionCount, FoldersCount: fixture.FolderCount,
            OwnedUpstreamResourcesCount: fixture.ActiveResources, OwnedUpstreamMaterialsCount: materials, PendingUpstreamActions: fixture.PendingActions,
            MatchedMutationRequests: matchedRequests, MatchedMutationCommits: matchedCommits, OriginalAttemptsSettled: settled, LateCreationFenced: settled, RemainingRegistrations: currentRegistrations, pendingDeliveries);
    }

    private bool MutationSettlementEstablished() => fixture.Mode switch
    {
        "late-commit" => false,
        "unsettled-seed" => !fixture.Requests.Any(r => r.Method == "POST" && r.Applied),
        "unsettled-update" => !fixture.Requests.Any(r => r.Method == "PATCH" && r.Applied),
        _ => true
    };

    private JsonObject MapPacket(JsonObject data) => Map(fixture.Provider,
        data["profile"]?.Deserialize<InfisicalDynamicProfileInput>(InfisicalNonSqlInputEffectTests.Options),
        data["alternative"]?.Deserialize<InfisicalDynamicAlternativeProfileInput>(InfisicalNonSqlInputEffectTests.Options),
        data["alternativeVariant"]?.GetValue<string>());

    // Independent mapping from closed private inputs. It never invokes profile
    // WriteInputs, captures a submitted body, or uses metadata as storage proof.
    internal static JsonObject Map(InfisicalDynamicProvider provider, InfisicalDynamicProfileInput? profile,
        InfisicalDynamicAlternativeProfileInput? alternative, string? alternativeVariant)
    {
        JsonObject root = JsonSerializer.SerializeToNode((object?)profile ?? alternative!,
            InfisicalNonSqlInputEffectTests.Options)!.AsObject();
        var data = root.Single(pair => pair.Value is not null).Value!.DeepClone().AsObject();
        RemoveNulls(data);
        Rename(from: "creation", to: "creationStatement"); Rename(from: "revocation", to: "revocationStatement");
        Rename(from: "renewal", to: "renewStatement"); Rename(from: "masterCreation", to: "masterCreationStatement");
        if (data.Remove("gateway", out var gatewayNode) && gatewayNode is JsonObject gateway)
        {
            foreach (string field in new[] { "gatewayId", "gatewayPoolId" })
            {
                if (gateway.ContainsKey(field)) data[field] = gateway[field]?.DeepClone();
                if (gateway["clear" + char.ToUpperInvariant(field[0]) + field[1..]]?.GetValue<bool>() == true)
                    data[field] = null;
            }
        }
        if (data.Remove("passwordRequirements", out var passwordNode) && passwordNode is JsonObject policy)
        {
            data["passwordRequirements"] = new JsonObject
            {
                ["length"] = policy["length"]?.DeepClone(),
                ["required"] = new JsonObject
                {
                    ["lowercase"] = policy["lowercase"]?.DeepClone(),
                    ["uppercase"] = policy["uppercase"]?.DeepClone(),
                    ["digits"] = policy["digits"]?.DeepClone(),
                    ["symbols"] = policy["symbols"]?.DeepClone()
                }
            };
            if (policy.ContainsKey("allowedSymbols"))
                data["passwordRequirements"]!["allowedSymbols"] = policy["allowedSymbols"]?.DeepClone();
        }
        if (data.Remove("options", out var options) && options is JsonObject optionFields)
            foreach (var pair in optionFields) data[pair.Key] = pair.Value?.DeepClone();
        switch (provider)
        {
            case InfisicalDynamicProvider.Snowflake: Rename(from: "organizationId", to: "orgId"); break;
            case InfisicalDynamicProvider.AwsIam:
                string method = Text(data, "authentication");
                data["method"] = method == "AssumeRole" ? "assume-role" : method == "Irsa" ? "irsa" : "access-key";
                data["credentialType"] = Text(data, "credentialKind") == "Temporary" ? "temporary-credentials" : "iam-user";
                data.Remove("authentication"); data.Remove("credentialKind");
                break;
            case InfisicalDynamicProvider.AwsMemorydb:
                Nest("auth", "type", "iam", "accessKeyId", "secretAccessKey"); break;
            case InfisicalDynamicProvider.Github: Rename(from: "applicationId", to: "appId"); break;
            case InfisicalDynamicProvider.MongoDb:
                if (data["clearPort"]?.GetValue<bool>() == true) data["port"] = null;
                if (data["clearCa"]?.GetValue<bool>() == true) data["ca"] = null;
                data.Remove("clearPort"); data.Remove("clearCa"); break;
            case InfisicalDynamicProvider.ElasticSearch:
                Nest("auth", "type", alternative is null ? "user" : "api-key",
                    alternative is null ? "username" : "apiKeyId", alternative is null ? "password" : "apiKey");
                break;
            case InfisicalDynamicProvider.RabbitMq:
                data["virtualHost"] = new JsonObject
                {
                    ["name"] = data["virtualHost"]?.DeepClone(),
                    ["permissions"] = new JsonObject
                    {
                        ["configure"] = data["configurePermission"]?.DeepClone(),
                        ["write"] = data["writePermission"]?.DeepClone(),
                        ["read"] = data["readPermission"]?.DeepClone()
                    }
                };
                data.Remove("configurePermission"); data.Remove("writePermission"); data.Remove("readPermission");
                break;
            case InfisicalDynamicProvider.Kubernetes:
                Rename(from: "nameSpace", to: "namespace");
                data["credentialType"] = alternative is null ? "dynamic" : "static";
                if (alternative is null) data["roleType"] = data["clusterRole"]!.GetValue<bool>() ? "cluster-role" : "role";
                data.Remove("clusterRole");
                if (data.Remove("authentication", out var authentication))
                    data["authMethod"] = authentication!.GetValue<string>() == "Api" ? "api" : "gateway";
                data["sslRejectUnauthorized"] = true;
                break;
            case InfisicalDynamicProvider.Ldap:
                Rename(from: "bindDn", to: "binddn"); Rename(from: "bindPassword", to: "bindpass");
                data["credentialType"] = alternative is null ? "dynamic" : "static"; break;
            case InfisicalDynamicProvider.Totp:
                data["configType"] = alternative is null ? "url" : "manual";
                if (alternative is null) Rename(from: "provisioningUrl", to: "url");
                else data["algorithm"] = Text(data, "algorithm").ToLowerInvariant();
                break;
            case InfisicalDynamicProvider.Ssh:
                foreach (string field in new[] { "keyAlgorithm", "caKeyAlgorithm" })
                    if (data[field] is { } algorithm) data[field] = algorithm.GetValue<string>() switch
                    {
                        "Rsa2048" => "RSA_2048",
                        "Rsa4096" => "RSA_4096",
                        "EcPrime256v1" => "EC_prime256v1",
                        "EcSecp384r1" => "EC_secp384r1",
                        "Ed25519" => "ED25519",
                        _ => throw new InvalidOperationException("controlled-key-algorithm")
                    };
                break;
            case InfisicalDynamicProvider.IbmApiConnect:
                Rename(from: "applicationId", to: "appId"); Rename(from: "organizationId", to: "orgId");
                Rename(from: "consumerOrganizationId", to: "consumerOrgId"); break;
            case InfisicalDynamicProvider.Oauth2:
                Nest("clientAuth", "method", Text(data, "method") == "Basic" ? "client_secret_basic" : "client_secret_post", "clientSecret");
                data.Remove("method"); data["grantType"] = "client-credentials";
                Rename(from: "extraParameters", to: "extraParams"); break;
            case InfisicalDynamicProvider.Tailscale:
                bool oauth = alternativeVariant?.EndsWith(".oauth", StringComparison.Ordinal) == true;
                Nest("auth", "method", oauth ? "oauth" : "api_key", oauth ? "clientId" : "apiKey", oauth ? "clientSecret" : "");
                data["authType"] = alternativeVariant?.Split('.')[1] ?? "auth_keys"; break;
            case InfisicalDynamicProvider.Couchbase:
                Nest("auth", null, null, "apiKey"); Rename(from: "organizationId", to: "orgId");
                if (data.Remove("buckets", out var buckets) && buckets is JsonObject choices)
                    data["buckets"] = (choices["text"] ?? choices["buckets"])?.DeepClone();
                break;
        }
        return data;
        void Rename(string from, string to)
        {
            if (data.Remove(from, out var value)) data[to] = value;
        }
        void Nest(string field, string? discriminator, string? value, params string[] children)
        {
            var nested = new JsonObject();
            if (discriminator is not null) nested[discriminator] = value;
            foreach (string child in children)
                if (child.Length != 0 && data.Remove(child, out var property)) nested[child] = property;
            data[field] = nested;
        }
    }

    private static void RemoveNulls(JsonNode node)
    {
        if (node is JsonObject obj)
            foreach (var pair in obj.ToArray())
                if (pair.Value is null) obj.Remove(pair.Key); else RemoveNulls(pair.Value);
        else if (node is JsonArray array)
            foreach (var value in array) if (value is not null) RemoveNulls(value);
    }

    private static void ExpectedDefaults(JsonObject expected, InfisicalDynamicProvider provider)
    {
        if (expected["gatewayId"]?.GetValue<string>() is { Length: > 0 }) expected["gatewayPoolId"] = null;
        else if (expected["gatewayPoolId"]?.GetValue<string>() is { Length: > 0 }) expected["gatewayId"] = null;
        if (provider == InfisicalDynamicProvider.AzureSqlDatabase && !expected.ContainsKey("masterDatabase")) expected["masterDatabase"] = "master";
        if (provider == InfisicalDynamicProvider.Milvus)
        {
            if (!expected.ContainsKey("database")) expected["database"] = "default";
            if (!expected.ContainsKey("privileges")) expected["privileges"] = new JsonArray();
        }
        if (provider == InfisicalDynamicProvider.GcpIam && !expected.ContainsKey("tokenScopes"))
            expected["tokenScopes"] = new JsonArray("https://www.googleapis.com/auth/cloud-platform");
        if (provider == InfisicalDynamicProvider.RabbitMq && !expected.ContainsKey("tags")) expected["tags"] = new JsonArray();
        if (provider == InfisicalDynamicProvider.Couchbase && !expected.ContainsKey("buckets")) expected["buckets"] = "*";
        if (provider == InfisicalDynamicProvider.Tailscale)
        {
            if (!expected.ContainsKey("tailnet")) expected["tailnet"] = "-";
            if (!expected.ContainsKey("tags")) expected["tags"] = new JsonArray();
            if (Text(expected, "authType") == "auth_keys")
            {
                if (!expected.ContainsKey("reusable")) expected["reusable"] = false;
                if (!expected.ContainsKey("preauthorized")) expected["preauthorized"] = false;
            }
        }
        if (provider == InfisicalDynamicProvider.Ssh)
        {
            if (!expected.ContainsKey("keyAlgorithm")) expected["keyAlgorithm"] = "RSA_2048";
            if (!expected.ContainsKey("caKeyAlgorithm")) expected["caKeyAlgorithm"] = "RSA_2048";
        }
        if (provider == InfisicalDynamicProvider.Totp)
        {
            if (Text(expected, "configType") == "url")
            {
                var query = new Uri(Text(expected, "url")).Query[1..].Split('&').Select(x => x.Split('=', 2));
                foreach (var pair in query)
                {
                    if (pair[0] == "secret") expected["secret"] = Uri.UnescapeDataString(pair[1]).Replace(oldValue: " ", newValue: "", StringComparison.Ordinal).ToUpperInvariant();
                    if (pair[0] == "algorithm") expected["algorithm"] = pair[1].ToLowerInvariant();
                    if (pair[0] is "digits" or "period") expected[pair[0]] = int.Parse(pair[1]);
                }
            }
            else expected["secret"] = Text(expected, "secret").Replace(oldValue: " ", newValue: "", StringComparison.Ordinal).ToUpperInvariant();
            if (!expected.ContainsKey("algorithm")) expected["algorithm"] = "sha1";
            if (!expected.ContainsKey("digits")) expected["digits"] = 6;
            if (!expected.ContainsKey("period")) expected["period"] = 30;
        }
    }

    internal static string Principal(JsonObject inputs)
    {
        string direct = First(inputs, "username", "binddn", "serviceAccountEmail", "applicationId", "appId",
            "adminPublicKey", "clientId", "accessKey", "accessKeyId", "roleArn");
        return direct != "controlled-deployment-authority" ? direct :
            inputs["auth"] is JsonObject auth ? First(auth, "username", "apiKeyId", "clientId", "accessKeyId") : direct;
    }
    internal static string Target(JsonObject inputs) => inputs.ContainsKey("authType") ?
        inputs["tailnet"]?.GetValue<string>() ?? "-" :
        First(inputs, "host", "url", "instanceUrl", "tokenUrl", "region", "tenantId",
            "installationId", "serviceAccountEmail", "groupId", "orgId", "namespace");
    internal static string Secret(JsonObject inputs)
    {
        string direct = First(inputs, "password", "bindpass", "clientSecret", "secretAccessKey",
            "privateKey", "adminPrivateKey", "apiKey", "clusterToken");
        return direct != "controlled-deployment-authority" ? direct :
            (inputs["clientAuth"] ?? inputs["auth"]) is JsonObject auth ?
                First(auth, "password", "apiKey", "secretAccessKey", "clientSecret") : direct;
    }
    private static string First(JsonObject inputs, params string[] names)
    {
        foreach (string name in names)
            if (inputs[name] is { } value) return value is JsonValue scalar && scalar.TryGetValue<string>(out var text) ?
                text : value.ToJsonString();
        return "controlled-deployment-authority";
    }
    private static void PoisonSecret(JsonObject inputs)
    {
        if (inputs.ContainsKey("serviceAccountEmail"))
        { inputs["serviceAccountEmail"] = "wrong@foreign.test"; return; }
        foreach (string name in new[] { "password", "bindpass", "clientSecret", "secretAccessKey", "privateKey",
            "adminPrivateKey", "apiKey", "clusterToken", "clientAuth", "auth" })
            if (inputs.ContainsKey(name)) { inputs[name] = "wrong-authority"; return; }
        if (inputs.ContainsKey("username"))
        { inputs["username"] = "wrong-authority"; return; }
        inputs["roleArn"] = "wrong-authority";
    }
    private static string Text(JsonObject inputs, string key) => InfisicalNonSqlInputEffectFixture.Text(inputs, key);
    internal static string Action(InfisicalDynamicProvider provider, JsonObject inputs) => provider switch
    {
        InfisicalDynamicProvider.Clickhouse => "clickhouse.select-1",
        InfisicalDynamicProvider.Cassandra => "cassandra.system-schema-keyspaces",
        InfisicalDynamicProvider.SapAse => "sap-ase.master-and-selected-version",
        InfisicalDynamicProvider.SapHana => "sap-hana.select-1-dummy",
        InfisicalDynamicProvider.Redis => "redis.auth-ping",
        InfisicalDynamicProvider.Vertica => "vertica.select-version",
        InfisicalDynamicProvider.AzureSqlDatabase => "azure-sql.selected-database-select-1",
        InfisicalDynamicProvider.Snowflake => "snowflake.connect-is-valid",
        InfisicalDynamicProvider.AwsIam => Text(inputs, "credentialType") == "iam-user" ?
            "iam.get-user" : "sts.session-token-or-assume-role",
        InfisicalDynamicProvider.AwsElasticache => "elasticache.describe-replication-groups",
        InfisicalDynamicProvider.AwsMemorydb => "memorydb.describe-clusters",
        InfisicalDynamicProvider.AzureEntraId => "entra.client-token-exchange",
        InfisicalDynamicProvider.GcpIam => "gcp.impersonation-token",
        InfisicalDynamicProvider.Github => "github.installation-token",
        InfisicalDynamicProvider.Milvus => "milvus.describe-user",
        InfisicalDynamicProvider.MongoDb => "mongodb.database-ping",
        InfisicalDynamicProvider.ElasticSearch => inputs["auth"]?["type"]?.GetValue<string>() == "api-key" ?
            "elasticsearch.info-api-key" : "elasticsearch.info-user",
        InfisicalDynamicProvider.RabbitMq => "rabbitmq.whoami",
        InfisicalDynamicProvider.Kubernetes => Text(inputs, "credentialType") == "static" ?
            "kubernetes.static-account-get" : "kubernetes.test-account-binding-token-delete",
        InfisicalDynamicProvider.Ldap => "ldap.admin-bind",
        InfisicalDynamicProvider.Totp => "totp.local-normalize",
        InfisicalDynamicProvider.Ssh => "ssh.local-ca",
        InfisicalDynamicProvider.IbmApiConnect => "ibm.api-token",
        InfisicalDynamicProvider.Oauth2 => "oauth.token-ttl-revoke",
        InfisicalDynamicProvider.Tailscale => inputs["auth"]?["method"]?.GetValue<string>() == "oauth" ?
            "tailscale.oauth-exchange" : "tailscale.api-list",
        InfisicalDynamicProvider.Couchbase => "couchbase.organization-get",
        InfisicalDynamicProvider.MongoDbAtlas => "atlas.digest-database-users-list",
        _ => throw new ArgumentException("controlled-provider")
    };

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
