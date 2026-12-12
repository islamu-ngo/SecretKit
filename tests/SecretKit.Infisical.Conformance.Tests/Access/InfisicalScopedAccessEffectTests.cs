using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalScopedAccessEffectTests
{
    private const string Org = "00000000-0000-0000-0000-000000000001";
    private const string Runtime = "00000000-0000-0000-0000-000000000004";
    private const string User = "00000000-0000-0000-0000-000000000007";
    private const string OtherUser = "00000000-0000-0000-0000-000000000008";
    private const string Date = "2026-10-12T00:00:00.000Z";

    [Test]
    [Arguments("ListGroups", "collection.bounded", "duplicate")]
    [Arguments("AvailableGroups", "selector.exact", "duplicate")]
    [Arguments("AvailableIdentities", "identityName.value", "duplicate")]
    [Arguments("ListGroupIdentities", "filter.Assigned", "duplicate")]
    [Arguments("ListGroupUsers", "filter.Members", "duplicate")]
    [Arguments("ListGroupMembers", "members.All", "duplicate")]
    [Arguments("ListGroupProjects", "selection.Assigned", "duplicate")]
    [Arguments("ListGroups", "collection.bounded", "drop-last")]
    [Arguments("AvailableGroups", "selector.exact", "drop-last")]
    [Arguments("ListGroupProjects", "selection.OrganizationAll", "assigned-only")]
    [Arguments("ListGroupIdentities", "filter.Unassigned", "empty")]
    [Arguments("ListGroupUsers", "filter.NonMembers", "empty")]
    [Arguments("ListGroupIdentities", "search.value", "ignore-search")]
    [Arguments("ListGroupUsers", "search.value", "ignore-search")]
    [Arguments("ListGroupUsers", "username.value", "ignore-search")]
    [Arguments("ListGroupMembers", "search.value", "ignore-search")]
    [Arguments("ListGroupMembers", "memberTypes.value", "first-type")]
    [Arguments("ListGroupMembers", "order.Descending", "ascending")]
    [Arguments("ListGroupProjects", "search.value", "ignore-search")]
    [Arguments("ListGroupProjects", "order.Descending", "ascending")]
    [Arguments("AvailableIdentities", "identityName.value", "ignore-search")]
    [Arguments("ListGroupMembers", "members.All", "duplicate-principal")]
    [Arguments("ListGroupMembers", "members.All", "incomplete")]
    [Arguments("ListGroupIdentities", "filter.omitted", "incomplete")]
    [Arguments("ListGroupUsers", "filter.omitted", "incomplete")]
    [Arguments("ListGroupProjects", "selection.OrganizationAll", "incomplete")]
    [Arguments("ListGroupProjects", "selection.OrganizationAll", "drop-last")]
    public async Task SelectedInventoriesCannotCertifyPoisonedRows(string operation, string variant, string mode)
    {
        await using var backend = new Backend(mode);
        var result = await RunAsync(backend, operation, variant);
        await Assert.That(result.Passed).IsFalse().Because(operation + "|" + variant);
        await Assert.That(result.ReasonCode is "contract-mismatch" or "effect-mismatch").IsTrue()
            .Because(result.ReasonCode);
        await Assert.That(backend.OwnedCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("GetGroup", "selector.exact", "replace-group")]
    [Arguments("UpdateGroup", "name.value", "replace-group")]
    [Arguments("CreateGroup", "slug.value", "replace-group")]
    [Arguments("UpdateGroup", "role.value", "replace-role")]
    public async Task CleanupCannotDeleteReusedCoordinates(string operation, string variant, string mode)
    {
        await using var backend = new Backend(mode);
        var result = await RunAsync(backend, operation, variant);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(backend.ReplacementDeleted).IsFalse();
        await Assert.That(backend.ReplacementPresent).IsTrue();
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("denied-authority")]
    [Arguments("cancellation-boundary")]
    [Arguments("lost-response-no-replay")]
    public async Task CreateAndRenameRetainBoundaryCleanup(string caseName)
    {
        foreach (var (operation, variant) in new[] { ("CreateGroup", "slug.value"), ("UpdateGroup", "name.value") })
        {
            await using var backend = new Backend("good");
            var result = await RunAsync(backend, operation, variant, caseName);
            bool uncertainCreate = operation == "CreateGroup" && caseName == "lost-response-no-replay";
            await Assert.That(result.Passed).IsEqualTo(!uncertainCreate).Because(operation + "|" + result.ReasonCode);
            await Assert.That(result.CleanupIncomplete).IsEqualTo(uncertainCreate);
            await Assert.That(backend.OwnedCount).IsEqualTo(uncertainCreate ? 1 : 0);
        }
    }

    [Test]
    public async Task EveryScopedInventoryVariantRetainsItsCases()
    {
        foreach (var (operation, binding) in InfisicalPermissionFamilies.Bindings.Where(p =>
            p.Key.StartsWith("i.management.ScopedAccessOperations.", StringComparison.Ordinal) &&
            (p.Key.Contains(".ListGroup", StringComparison.Ordinal) || p.Key.Contains(".Available", StringComparison.Ordinal))))
            foreach (string variant in binding.Variants)
                foreach (string caseName in new[] { "selected-contract", "independent-effect", "denied-authority", "cancellation-boundary" })
                {
                    await using var backend = new Backend("good");
                    var result = await RunAsync(backend, operation: operation.Split('.').Last(), variant, caseName);
                    await Assert.That(result.Passed).IsTrue().Because(operation + "|" + variant + "|" + caseName + "|" + result.ReasonCode);
                    await Assert.That(backend.OwnedCount).IsEqualTo(0);
                }
    }

    [Test]
    [Arguments("ListGroupUsers", "filter.NonMembers", "scopedAccessUnassignedUserId")]
    [Arguments("ListGroupMembers", "memberTypes.value", "scopedAccessUserId")]
    public async Task MissingExplicitUserWitnessIsMissingInput(string operation, string variant, string missing)
    {
        await using var backend = new Backend("good");
        var result = await RunAsync(backend, operation, variant, missing: missing);
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(backend.OwnedCount).IsEqualTo(0);
    }

    [Test]
    public async Task InactiveNativeUserWitnessIsUnavailable()
    {
        await using var backend = new Backend("inactive-user");
        var result = await RunAsync(backend, operation: "ListGroupMembers", variant: "memberTypes.value");
        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.OwnedCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("UpdateGroup", "independent-effect", "good", 1, 1, 0, 0, "observed", true, true)]
    [Arguments("CreateGroup", "independent-effect", "good", 1, 1, 0, 0, "observed", true, true)]
    [Arguments("UpdateGroup", "independent-effect", "setup-lost-role", 0, 0, 1, 0, "missing-prerequisite", false, false)]
    [Arguments("UpdateGroup", "independent-effect", "setup-lost-role-empty", 0, 0, 0, 0, "missing-prerequisite", false, false)]
    [Arguments("UpdateGroup", "independent-effect", "role-exact-drift", 0, 0, 1, 0, "missing-prerequisite", false, false)]
    [Arguments("UpdateGroup", "independent-effect", "role-policy-drift", 0, 1, 0, 0, "missing-prerequisite", false, true)]
    [Arguments("UpdateGroup", "independent-effect", "replace-role", 1, 0, 1, 0, "cleanup-incomplete", true, false)]
    [Arguments("UpdateGroup", "independent-effect", "group-delete-fails", 1, 0, 1, 1, "cleanup-incomplete", true, false)]
    [Arguments("UpdateGroup", "independent-effect", "group-delete-lost", 1, 0, 1, 0, "cleanup-incomplete", true, false)]
    [Arguments("UpdateGroup", "lost-response-no-replay", "group-delete-fails", 1, 0, 1, 1, "cleanup-incomplete", true, false)]
    [Arguments("CreateGroup", "lost-response-no-replay", "hidden-create", 1, 0, 1, 0, "observer-unavailable", false, false)]
    [Arguments("UpdateGroup", "denied-authority", "group-delete-fails", 1, 1, 0, 1, "cleanup-incomplete", true, false)]
    [Arguments("UpdateGroup", "cancellation-boundary", "group-delete-fails", 0, 1, 0, 1, "cleanup-incomplete", true, false)]
    public async Task OriginalScopedReadRoleRequiresOwnedSeedAndGroupAbsence(string operation, string boundary,
        string mode, int writes, int deletes, int roles, int groups, string reason, bool observed, bool cleanupCredit)
    {
        await using var backend = new Backend(mode);
        var result = await RunAsync(backend, operation, variant: "role.value", caseName: boundary, cleanupCredit: cleanupCredit);
        await Assert.That(backend.RoleCreateAttempts).IsEqualTo(1);
        await Assert.That(backend.RoleBearingGroupAttempts).IsEqualTo(writes);
        await Assert.That(backend.RoleDeleteAttempts).IsEqualTo(deletes);
        await Assert.That(backend.RemainingRoles).IsEqualTo(roles);
        await Assert.That(backend.RemainingGroups).IsEqualTo(groups);
        await Assert.That(backend.RolePolicyDisagreements).IsEqualTo(mode == "role-policy-drift" ? 1 : 0);
        if (mode is "group-delete-lost" or "role-policy-drift")
            await Assert.That(backend.GroupDeleteAttempts).IsEqualTo(mode == "group-delete-lost" ? 1 : 0);
        await Assert.That(backend.ReplacementDeleted).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!cleanupCredit);
    }

    [Test]
    [Arguments("CreateGroup", "slug.omitted", "independent-effect", "good", 1, 1, 2, 1, 0, "observed", false)]
    [Arguments("CreateGroup", "slug.omitted", "lost-response-no-replay", "good", 1, 1, 0, 0, 1, "observer-unavailable", true)]
    [Arguments("CreateGroup", "slug.omitted", "lost-response-no-replay", "hidden-create", 1, 1, 0, 0, 0, "observer-unavailable", true)]
    [Arguments("CreateGroup", "slug.value", "independent-effect", "group-list-disagrees", 1, 0, 0, 0, 1, "effect-mismatch", true)]
    [Arguments("GetGroup", "selector.exact", "independent-effect", "group-exact-disagrees", 1, 0, 0, 0, 1, "missing-prerequisite", true)]
    [Arguments("UpdateGroup", "name.value", "independent-effect", "setup-lost-group", 1, 0, 0, 0, 1, "missing-prerequisite", true)]
    [Arguments("UpdateGroup", "slug.omitted", "independent-effect", "good", 1, 0, 2, 1, 0, "observed", false)]
    [Arguments("ListGroups", "collection.bounded", "independent-effect", "contrast-lost-group", 2, 0, 2, 1, 1, "missing-prerequisite", true)]
    [Arguments("AvailableGroups", "selector.exact", "independent-effect", "contrast-exact-disagrees", 2, 0, 2, 1, 1, "missing-prerequisite", true)]
    [Arguments("DeleteGroup", "input.organizationId-groupId", "independent-effect", "good", 1, 0, 2, 1, 0, "observed", false)]
    [Arguments("DeleteGroup", "input.organizationId-groupId", "independent-effect", "delete-exact-visible", 1, 0, 2, 1, 0, "effect-mismatch", true)]
    [Arguments("DeleteGroup", "input.organizationId-groupId", "independent-effect", "delete-coordinate-visible", 1, 0, 2, 1, 1, "effect-mismatch", true)]
    public async Task OriginalScopedGroupsRequireCorroboratedOwnership(string operation, string variant, string boundary,
        string mode, int creates, int omitted, int memberships, int deletes, int remaining, string reason, bool incomplete)
    {
        await using var backend = new Backend(mode);
        var result = await RunAsync(backend, operation, variant, caseName: boundary);
        await Assert.That(backend.GroupCreates).IsEqualTo(creates);
        await Assert.That(backend.OmittedGroupSlugs).IsEqualTo(omitted);
        await Assert.That(backend.GroupMembershipWriteAttempts).IsEqualTo(memberships);
        await Assert.That(backend.GroupDeleteAttempts).IsEqualTo(deletes);
        await Assert.That(backend.RemainingGroups).IsEqualTo(remaining);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(incomplete);
    }

    [Test]
    public async Task OmittedGroupSlugStillFencesCleanupByObservedSlug()
    {
        await using var backend = new Backend("reuse-generated-slug");
        var result = await RunAsync(backend, operation: "CreateGroup", variant: "slug.omitted");
        await Assert.That(backend.OmittedGroupSlugs).IsEqualTo(1);
        await Assert.That(backend.GroupMembershipWriteAttempts).IsEqualTo(2);
        await Assert.That(backend.GroupDeleteAttempts).IsEqualTo(1);
        await Assert.That(backend.ReplacementPresent).IsTrue();
        await Assert.That(backend.ReplacementDeleted).IsFalse();
        await Assert.That(result.EffectObserved).IsTrue();
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
    }

    [Test]
    [Arguments("AddGroupIdentity", "input.organizationId-groupId-identityId", 2, 1)]
    [Arguments("DeleteGroup", "input.organizationId-groupId", 2, 2)]
    public async Task DeniedGroupMutationsStillCountAtIngress(string operation, string variant, int memberships, int deletes)
    {
        await using var backend = new Backend("good");
        var result = await RunAsync(backend, operation, variant, caseName: "denied-authority");
        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(backend.GroupMembershipWriteAttempts).IsEqualTo(memberships);
        await Assert.That(backend.GroupDeleteAttempts).IsEqualTo(deletes);
        await Assert.That(backend.OwnedCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(2, "good")]
    [Arguments(2, "uncertain")]
    [Arguments(2, "conflicting")]
    [Arguments(3, "good")]
    [Arguments(3, "uncertain")]
    [Arguments(3, "conflicting")]
    public async Task OriginalScopedGroupProjectsRequireCorroboratedOwnership(int ordinal, string fault)
    {
        await using var backend = new Backend("good", ordinal, fault);
        var result = await RunAsync(backend, operation: ordinal == 2 ? "GetGroup" : "ListGroupProjects",
            variant: ordinal == 2 ? "selector.exact" : "selection.OrganizationAll");
        bool healthy = fault == "good";
        await Assert.That(backend.ProjectCreates).IsEqualTo(ordinal);
        await Assert.That(backend.DisputedProjectWrites).IsEqualTo(0);
        await Assert.That(backend.OwnedCount).IsEqualTo(healthy ? 0 : 1);
        await Assert.That(backend.ProjectDeletes).IsEqualTo(healthy ? ordinal : ordinal - 1);
        await Assert.That(result.ReasonCode).IsEqualTo(healthy ? "observed" : "missing-prerequisite");
        await Assert.That(result.EffectObserved).IsEqualTo(healthy);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!healthy);
    }

    [Test]
    [Arguments("ListGroupIdentities", "good", 1, new[] { 1 }, new int[0], "observed", true, true)]
    [Arguments("AvailableIdentities", "good", 2, new[] { 2, 1 }, new int[0], "observed", true, true)]
    [Arguments("ListGroupIdentities", "identity-uncertain-empty", 1, new int[0], new int[0], "missing-prerequisite", false, false)]
    [Arguments("AvailableIdentities", "identity-uncertain-second", 2, new[] { 1 }, new[] { 2 }, "missing-prerequisite", false, false)]
    [Arguments("AvailableIdentities", "identity-member-second", 2, new[] { 2, 1 }, new int[0], "observer-unavailable", false, true)]
    [Arguments("ListGroupIdentities", "identity-hidden", 1, new int[0], new[] { 1 }, "cleanup-incomplete", true, false)]
    [Arguments("ListGroupIdentities", "identity-duplicate", 1, new int[0], new[] { 1 }, "cleanup-incomplete", true, false)]
    [Arguments("ListGroupIdentities", "identity-duplicate-after-delete", 1, new[] { 1 }, new int[0], "cleanup-incomplete", true, false)]
    public async Task OriginalScopedContrastIdentitiesRequireAcknowledgedOwnership(string operation, string mode,
        int creates, int[] deletes, int[] remaining, string reason, bool observed, bool cleanupCredit)
    {
        await using var backend = new Backend(mode);
        var result = await RunAsync(backend, operation,
            variant: operation == "ListGroupIdentities" ? "filter.Unassigned" : "identityName.value",
            cleanupCredit: cleanupCredit);
        await Assert.That(backend.IdentityCreates).IsEqualTo(creates);
        await Assert.That(backend.NoAccessSetupCreates).IsEqualTo(creates);
        await Assert.That(backend.IdentityPatchAttempts).IsEqualTo(0);
        await Assert.That(backend.IdentityDeleteOrdinals.ToArray()).IsEquivalentTo(deletes);
        await Assert.That(backend.RemainingIdentityOrdinals).IsEquivalentTo(remaining);
        await Assert.That(backend.SecondSeedRoleDisagreements).IsEqualTo(mode == "identity-member-second" ? 1 : 0);
        await Assert.That(backend.SelectedIdentityReads).IsEqualTo(observed ? 1 : 0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!cleanupCredit);
    }

    private static async Task<NativeCaseResult> RunAsync(Backend backend, string operation, string variant,
        string caseName = "independent-effect", string? missing = null, bool? cleanupCredit = null)
    {
        var input = new Dictionary<string, string>
        {
            ["organizationId"] = Org,
            ["setupIdentityId"] = "00000000-0000-0000-0000-000000000006",
            ["administrativeIdentityId"] = "00000000-0000-0000-0000-000000000002",
            ["observerIdentityId"] = "00000000-0000-0000-0000-000000000003",
            ["runtimeIdentityId"] = Runtime,
            ["deniedIdentityId"] = "00000000-0000-0000-0000-000000000005",
            ["runtimeUserId"] = Runtime,
            ["runtimeUsername"] = "runtime-user",
            ["scopedAccessUserId"] = User,
            ["scopedAccessUsername"] = "zulu-user",
            ["scopedAccessUnassignedUserId"] = OtherUser,
            ["scopedAccessUnassignedUsername"] = "other-user"
        };
        if (missing is not null) input.Remove(missing);
        using var environment = NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = backend.Origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            administrative = "administrative",
            observer = "observer",
            runtime = "runtime",
            denied = "denied",
            families = new Dictionary<string, object>
            {
                ["C08-IM-ScopedAccess"] = new { scopes = new Dictionary<string, object> { ["local"] = input } }
            }
        }));
        string key = "i.management.ScopedAccessOperations." + operation;
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = key,
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            InfisicalPermissionFamilies.Bindings[key].Member);
        var registry = new NativeCaseRegistry();
        InfisicalPermissionFamilies.Register(registry, environment, [definition]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var result = (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
        if (cleanupCredit is { } expected)
            await Assert.That(environment.PrerequisiteResults([
                new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(expected);
        return result;
    }

    // Native-shaped HTTP state, including independently held organization eligibility.
    // Selected response corruption never changes the observer's state or authority.
    private sealed class Backend : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource shutdown = new();
        private readonly ConcurrentBag<Task> connections = [];
        private readonly Dictionary<string, JsonObject> groups = [];
        private readonly Dictionary<string, JsonObject> projects = [];
        private readonly Dictionary<string, JsonObject> roles = [];
        private readonly Dictionary<string, JsonObject> identities = [];
        private readonly Dictionary<string, int> identityOrdinals = [];
        internal int IdentityCreates { get; private set; }
        internal int NoAccessSetupCreates { get; private set; }
        internal int IdentityPatchAttempts { get; private set; }
        internal List<int> IdentityDeleteOrdinals { get; } = [];
        internal int[] RemainingIdentityOrdinals => identities.Keys.Where(identityOrdinals.ContainsKey)
            .Select(id => identityOrdinals[id]).ToArray();
        internal int SelectedIdentityReads { get; private set; }
        internal int SecondSeedRoleDisagreements { get; private set; }
        private readonly Dictionary<string, string> users = new() { [Runtime] = "runtime-user", [User] = "zulu-user", [OtherUser] = "other-user" };
        private readonly HashSet<(string Group, string Principal, bool User)> groupMembers = [];
        private readonly HashSet<(string Project, string Group)> projectGroups = [];
        private readonly Dictionary<(string Project, string Key), string> secrets = [];
        private readonly string mode;
        private readonly Task accept;
        private bool selected;
        private string? observedSelectedGroupId;
        private bool replaced;
        private JsonObject? deletedGroup;
        private string? latestGroupId;
        private const string Replacement = "00000000-0000-0000-0000-000000000099";
        internal Uri Origin { get; }
        internal bool ReplacementDeleted { get; private set; }
        internal bool ReplacementPresent => groups.ContainsKey(Replacement) || roles.ContainsKey(Replacement);
        internal int OwnedCount => groups.Count + projects.Count + roles.Count + identities.Count - 1;
        internal int RemainingGroups => groups.Count;
        internal int GroupCreates { get; private set; }
        internal int OmittedGroupSlugs { get; private set; }
        internal int GroupMembershipWriteAttempts { get; private set; }
        internal int GroupDeleteAttempts { get; private set; }
        internal int RoleCreateAttempts { get; private set; }
        internal int RoleDeleteAttempts { get; private set; }
        internal int RoleBearingGroupAttempts { get; private set; }
        internal int RolePolicyDisagreements { get; private set; }
        internal int RemainingRoles => roles.Count;
        internal int ProjectCreates { get; private set; }
        internal int ProjectDeletes { get; private set; }
        internal int DisputedProjectWrites { get; private set; }
        private readonly int projectOrdinal;
        private readonly string projectFault;
        private string? disputedProject;

        internal Backend(string mode, int projectOrdinal = 0, string projectFault = "good")
        {
            this.mode = mode;
            this.projectOrdinal = projectOrdinal;
            this.projectFault = projectFault;
            identities[Runtime] = Identity(id: Runtime, name: "alpha-runtime");
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accept = AcceptAsync();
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
                    NetworkStream stream = socket.GetStream();
                    var header = new List<byte>();
                    byte[] one = new byte[1];
                    while (header.Count < 32768)
                    {
                        if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                        header.Add(one[0]);
                        if (header.Count >= 4 && header[^4] == 13 && header[^3] == 10 && header[^2] == 13 && header[^1] == 10) break;
                    }
                    string[] lines = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n");
                    string[] request = lines[0].Split(' ');
                    string credential = lines.Single(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)).Split(' ').Last();
                    int length = int.Parse(lines.FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?.Split(':')[1] ?? "0");
                    if (length is < 0 or > 65536) throw new InvalidOperationException("fixture-budget");
                    byte[] bytes = new byte[length];
                    await stream.ReadExactlyAsync(bytes, shutdown.Token);
                    JsonObject body = length == 0 ? new() : JsonNode.Parse(bytes)!.AsObject();
                    (int Status, JsonNode Body) response;
                    lock (groups) response = Respond(request[0], new Uri(Origin, request[1]), credential, body);
                    byte[] content = Encoding.UTF8.GetBytes(response.Body.ToJsonString());
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {response.Status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n"), shutdown.Token);
                    await stream.WriteAsync(content, shutdown.Token);
                }
                catch (IOException) { }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            }
        }

        private (int, JsonNode) Respond(string method, Uri uri, string credential, JsonObject body)
        {
            string[] p = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.UnescapeDataString).ToArray();
            var q = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries).Select(s => s.Split('=', 2))
                .ToLookup(keySelector: s => s[0], elementSelector: s => Uri.UnescapeDataString(s[1]));
            if (disputedProject is not null && method != "GET" && p is [_, _, "projects", var target, ..] &&
                (target == disputedProject || target == Replacement)) DisputedProjectWrites++;
            if ((method is "POST" or "DELETE" && p is ["api", "v1", "groups", _, "users" or "machine-identities", _]) ||
                (method is "POST" or "PATCH" or "DELETE" && p is ["api", "v1", "projects", _, "memberships", "groups", _]))
                GroupMembershipWriteAttempts++;
            if (method == "DELETE" && p is ["api", "v1", "groups", _]) GroupDeleteAttempts++;
            if (method == "POST" && p is ["api", "v1", "organization", "roles"]) RoleCreateAttempts++;
            if (method == "DELETE" && p is ["api", "v1", "organization", "roles", _]) RoleDeleteAttempts++;
            if (((method == "POST" && p is ["api", "v1", "groups"]) ||
                 (method == "PATCH" && p is ["api", "v1", "groups", _])) &&
                body["role"] is JsonValue requestedRole && requestedRole.GetValue<string>() != "no-access")
                RoleBearingGroupAttempts++;
            if (method == "POST" && p is ["api", "v1", "identities"])
            {
                IdentityCreates++;
                if (credential == "setup" && body["role"]?.GetValue<string>() == "no-access") NoAccessSetupCreates++;
            }
            if (p is ["api", "v1", "identities", var identityTarget])
            {
                if (method == "PATCH") IdentityPatchAttempts++;
                if (method == "DELETE") IdentityDeleteOrdinals.Add(identityOrdinals.GetValueOrDefault(identityTarget));
            }
            if (credential == "administrative" && method == "GET" &&
                (p is ["api", "v1", "organization", "available-identities"] ||
                 p is ["api", "v1", "groups", _, "machine-identities"])) SelectedIdentityReads++;
            if (credential == "denied") return (403, new JsonObject());
            if (credential == "administrative") selected = true;
            bool poison = credential == "administrative";
            if (p[2] == "organizations")
                return (200, new JsonObject
                {
                    ["users"] = new JsonArray(users.Select(u => (JsonNode)new JsonObject
                    {
                        ["id"] = Guid.NewGuid().ToString(),
                        ["orgId"] = Org,
                        ["userId"] = u.Key,
                        ["role"] = "member",
                        ["status"] = "accepted",
                        ["isActive"] = mode != "inactive-user",
                        ["user"] = new JsonObject { ["id"] = u.Key, ["username"] = u.Value }
                    }).ToArray())
                });
            if (p[2] == "identities")
            {
                if (p.Length == 3 && method == "GET")
                {
                    IEnumerable<JsonObject> rows = identities.Values;
                    if (mode == "identity-hidden") rows = rows.Where(i => Text(i, "id") == Runtime);
                    if (mode == "identity-duplicate" ||
                        (mode == "identity-duplicate-after-delete" && IdentityDeleteOrdinals.Count > 0))
                        rows = rows.Append(identities[Runtime]);
                    return Page("identities", rows.Select(i => IdentityMembership(i, details: false)));
                }
                string id = p.Length == 3 ? Guid.NewGuid().ToString() : p[3];
                if (method == "POST")
                {
                    identityOrdinals.Add(id, IdentityCreates);
                    if (mode == "identity-uncertain-empty") return (503, new JsonObject());
                    identities[id] = Identity(id, name: Text(body, "name"));
                    if (mode == "identity-uncertain-second" && IdentityCreates == 2) return (503, new JsonObject());
                }
                if (!identities.TryGetValue(id, out var identity)) return (404, new JsonObject());
                if (method == "GET" && credential == "observer" && mode == "identity-member-second" &&
                    identityOrdinals.GetValueOrDefault(id) == 2 && SelectedIdentityReads == 0 &&
                    SecondSeedRoleDisagreements == 0)
                {
                    JsonObject exact = IdentityMembership(identity, details: true);
                    exact["role"] = "member";
                    SecondSeedRoleDisagreements++;
                    return (200, Wrap("identity", exact));
                }
                if (method == "DELETE") identities.Remove(id);
                return (200, Wrap("identity", method == "GET" ? IdentityMembership(identity, details: true) :
                    method == "POST" ? Without(identity, "activeLockoutAuthMethods") : Fields(identity, "id", "orgId", "name", "createdAt", "updatedAt")));
            }
            if (p[2] == "organization" && p[3].StartsWith("available-", StringComparison.Ordinal))
            {
                bool group = p[3] == "available-groups";
                IEnumerable<JsonObject> rows = group ? groups.Values : identities.Values;
                if (q["identityName"].FirstOrDefault() is { } search && !(poison && mode == "ignore-search"))
                    rows = rows.Where(i => Text(i, "name").Contains(search, StringComparison.OrdinalIgnoreCase));
                return (200, new JsonObject { [group ? "groups" : "identities"] = Array(Corrupt(rows.Select(i => Fields(i, "id", "name", "slug")), poison)) });
            }
            if (p[2] == "organization" && p[3] == "roles")
            {
                if (method == "GET" && p.Length == 4)
                    return (200, new JsonObject { ["roles"] = Array(roles.Values.Select(r => Without(r, "permissions"))) });
                if (selected && !replaced && mode == "replace-role" && method == "GET")
                {
                    replaced = true;
                    var old = roles.Single();
                    roles.Remove(old.Key);
                    old.Value["id"] = Replacement;
                    roles[Replacement] = old.Value;
                }
                string? id = p.Length == 4 ? null : p[4] == "slug" ?
                    roles.Keys.SingleOrDefault(i => Text(roles[i], "slug") == p[5]) : p[4];
                if (method == "POST")
                {
                    if (mode == "setup-lost-role-empty") return (503, new JsonObject());
                    id = Guid.NewGuid().ToString();
                    roles[id] = Stamp(new JsonObject
                    {
                        ["id"] = id,
                        ["orgId"] = Org,
                        ["name"] = body["name"]!.DeepClone(),
                        ["slug"] = body["slug"]!.DeepClone(),
                        ["permissions"] = body["permissions"]!.DeepClone()
                    });
                }
                if (id is null || !roles.TryGetValue(id, out var role)) return (404, new JsonObject());
                if (method == "POST" && mode == "setup-lost-role") return (500, new JsonObject());
                if (method == "GET" && p.Length == 5 && mode == "role-exact-drift")
                {
                    JsonObject wrong = role.DeepClone().AsObject();
                    wrong["name"] = "other-fixture-role";
                    return (200, Wrap("role", wrong));
                }
                if (method == "GET" && credential == "observer" && p.Length == 5 && mode == "role-policy-drift" &&
                    RolePolicyDisagreements == 0)
                {
                    JsonObject wrong = role.DeepClone().AsObject();
                    wrong["permissions"] = new JsonArray(new JsonObject { ["subject"] = "groups", ["action"] = "create" });
                    RolePolicyDisagreements++;
                    return (200, Wrap("role", wrong));
                }
                if (method == "DELETE") { roles.Remove(id); ReplacementDeleted |= id == Replacement; }
                return (200, Wrap("role", role));
            }
            if (p[2] == "groups") return Group(method, p, q, credential, body, poison);
            if (p[2] == "secrets")
            {
                string project = method == "GET" ? q["projectId"].Single() : Text(body, "projectId");
                if (credential == "runtime" && !projectGroups.Any(g => g.Project == project &&
                    groupMembers.Any(m => m.Group == g.Group && m.Principal == Runtime))) return (403, new JsonObject());
                string key = p[3];
                if (method == "POST") secrets[(project, key)] = Text(body, "secretValue");
                if (!secrets.TryGetValue((project, key), out string? value)) return (404, new JsonObject());
                return (200, Wrap("secret", new JsonObject
                {
                    ["id"] = key,
                    ["_id"] = key,
                    ["secretKey"] = key,
                    ["secretValue"] = value,
                    ["secretComment"] = "",
                    ["workspace"] = project,
                    ["environment"] = "witness",
                    ["secretPath"] = "/",
                    ["type"] = "shared",
                    ["createdAt"] = Date,
                    ["updatedAt"] = Date,
                    ["version"] = 1,
                    ["secretValueHidden"] = false
                }));
            }
            if (p[2] != "projects") return (404, new JsonObject());
            if (p.Length == 3)
            {
                if (method == "GET")
                    return (200, new JsonObject
                    {
                        ["projects"] = new JsonArray(projects.Values.Select(project => project.DeepClone()).ToArray()),
                        ["totalCount"] = projects.Count
                    });
                if (method != "POST") return (405, new JsonObject());
                string id = Guid.NewGuid().ToString();
                projects[id] = Stamp(new JsonObject
                {
                    ["id"] = id,
                    ["_id"] = id,
                    ["orgId"] = Org,
                    ["name"] = body["projectName"]!.DeepClone(),
                    ["slug"] = body["slug"]!.DeepClone(),
                    ["type"] = "secret-manager",
                    ["hasDeleteProtection"] = false,
                    ["environments"] = new JsonArray(),
                    ["deletedEnvironments"] = new JsonArray()
                });
                if (++ProjectCreates == projectOrdinal && projectFault != "good")
                {
                    disputedProject = id;
                    if (projectFault == "uncertain") return (503, new JsonObject());
                    var conflicting = projects[id].DeepClone().AsObject();
                    conflicting["id"] = Replacement;
                    conflicting["_id"] = Replacement;
                    return (200, Wrap("project", conflicting));
                }
                return (200, Wrap("project", projects[id]));
            }
            string? projectId = p[3] == "slug" ? projects.Keys.SingleOrDefault(i => Text(projects[i], "slug") == p[4]) : p[3];
            if (projectId is null || !projects.TryGetValue(projectId, out var owner)) return (404, new JsonObject());
            if (p[3] == "slug") return (200, owner.DeepClone());
            if (p.Length == 4)
            {
                if (method == "DELETE" && projects.Remove(projectId)) ProjectDeletes++;
                return (200, Wrap("project", method == "DELETE" ? Without(owner, "_id", "environments", "deletedEnvironments") : owner));
            }
            if (p[4] == "environments") return (200, new JsonObject
            {
                ["projectId"] = projectId,
                ["environment"] = Stamp(new JsonObject
                {
                    ["id"] = Guid.NewGuid().ToString(),
                    ["projectId"] = projectId,
                    ["name"] = body["name"]!.DeepClone(),
                    ["slug"] = body["slug"]!.DeepClone(),
                    ["position"] = 1
                })
            });
            string principal = p[^1];
            if (p[5] == "groups")
            {
                projectGroups.Add((projectId, principal));
                var assigned = (JsonArray)body["roles"]!.DeepClone();
                foreach (var r in assigned) { r!["id"] = Guid.NewGuid().ToString(); r["isTemporary"] = false; }
                return (200, Wrap("groupMembership", Stamp(new JsonObject
                {
                    ["id"] = Guid.NewGuid().ToString(),
                    ["groupId"] = principal,
                    ["projectId"] = projectId,
                    ["roles"] = assigned,
                    ["group"] = Fields(groups[principal], "id", "name", "slug", "orgId")
                })));
            }
            return (200, Wrap("identityMembership", Stamp(new JsonObject
            {
                ["id"] = Guid.NewGuid().ToString(),
                ["identityId"] = principal,
                ["projectId"] = projectId
            })));
        }

        private (int, JsonNode) Group(string method, string[] p, ILookup<string, string> q, string credential, JsonObject body, bool poison)
        {
            if (credential == "runtime" && !groupMembers.Any(m => m.Principal == Runtime &&
                groups.TryGetValue(m.Group, out var g) && g["customRoleSlug"] is not null)) return (403, new JsonObject());
            if (p.Length == 3)
            {
                if (method == "GET")
                {
                    // Swap only at cleanup discovery, after the exact observer read.
                    if (observedSelectedGroupId is { } observedId && credential == "observer" &&
                        !replaced && mode == "replace-group" && groups.Remove(observedId, out var original))
                    {
                        replaced = true;
                        original["id"] = Replacement;
                        groups[Replacement] = original;
                    }
                    return (200, Array(Corrupt(groups.Values.Select(g =>
                    {
                        JsonObject row = Without(g, "customRoleSlug");
                        if (mode == "group-list-disagrees") row["slug"] = "different-group-slug";
                        return row;
                    }), poison)));
                }
                string id = Guid.NewGuid().ToString();
                GroupCreates++;
                latestGroupId = id;
                bool omittedSlug = !body.ContainsKey("slug");
                if (omittedSlug) OmittedGroupSlugs++;
                string role = body["role"]?.GetValue<string>() ?? "no-access";
                groups[id] = Stamp(new JsonObject
                {
                    ["id"] = id,
                    ["orgId"] = Org,
                    ["name"] = body["name"]!.DeepClone(),
                    ["slug"] = omittedSlug ? JsonValue.Create("fixture-generated-slug") : body["slug"]?.DeepClone(),
                    ["role"] = role,
                    ["customRoleSlug"] = role == "no-access" ? null : role
                });
                if (credential == "setup" && mode == "setup-lost-group") return (500, new JsonObject());
                if (GroupCreates == 2 && mode == "contrast-lost-group") return (500, new JsonObject());
                if (mode == "hidden-create")
                {
                    JsonObject ack = Without(groups[id], "role", "customRoleSlug");
                    groups.Remove(id);
                    return (200, ack);
                }
                return (200, Without(groups[id], "role", "customRoleSlug"));
            }
            string group = p[3];
            if (p.Length == 4 && method == "GET" && credential == "observer" && mode == "delete-exact-visible" &&
                deletedGroup is not null && group == latestGroupId)
                return (200, deletedGroup.DeepClone());
            if (!groups.TryGetValue(group, out var value)) return (404, new JsonObject());
            if (p.Length == 4)
            {
                if (method == "GET" && selected && credential == "observer")
                    observedSelectedGroupId = group;
                if (method == "GET" && credential == "observer" && (mode == "group-exact-disagrees" ||
                    mode == "contrast-exact-disagrees" && GroupCreates == 2 && group == latestGroupId))
                {
                    JsonObject wrong = value.DeepClone().AsObject();
                    wrong["slug"] = "different-group-slug";
                    return (200, wrong);
                }
                if (method == "PATCH")
                {
                    foreach (var (key, item) in body) value[key] = item?.DeepClone();
                    if (body["role"] is not null) value["customRoleSlug"] = body["role"]!.DeepClone();
                }
                if (method == "DELETE")
                {
                    if (mode == "group-delete-fails") return (503, new JsonObject());
                    groups.Remove(group);
                    groupMembers.RemoveWhere(m => m.Group == group);
                    if (mode == "group-delete-lost") return (503, new JsonObject());
                    ReplacementDeleted |= group == Replacement;
                    if (mode == "delete-exact-visible") deletedGroup = value.DeepClone().AsObject();
                    if (mode is "delete-coordinate-visible" or "reuse-generated-slug")
                    {
                        JsonObject alias = value.DeepClone().AsObject();
                        alias["id"] = Replacement;
                        if (mode == "reuse-generated-slug") alias["name"] = "unrelated-fixture-name";
                        groups.Add(Replacement, alias);
                    }
                }
                return (200, method == "GET" ? value.DeepClone() : Without(value, "role", "customRoleSlug"));
            }
            if (p.Length == 6)
            {
                bool user = p[4] == "users";
                string principal = user ? users.Single(u => u.Value == p[5]).Key : p[5];
                if (method == "POST") groupMembers.Add((group, principal, user));
                else groupMembers.Remove((group, principal, user));
                return (200, user ? new JsonObject { ["id"] = principal, ["username"] = p[5] } :
                    new JsonObject { ["id"] = Guid.NewGuid().ToString() });
            }
            var rows = new List<JsonObject>();
            string field = p[4] == "machine-identities" ? "machineIdentities" : p[4];
            string? filter = q["filter"].FirstOrDefault();
            if (field == "projects")
            {
                foreach (var (id, project) in projects)
                {
                    bool assigned = projectGroups.Contains((id, group));
                    if ((filter == "assignedProjects" || poison && mode == "assigned-only") && !assigned ||
                        filter == "unassignedProjects" && assigned) continue;
                    var row = Fields(project, "id", "name", "slug", "type");
                    row["joinedGroupAt"] = assigned ? Date : null;
                    rows.Add(row);
                }
            }
            else if (field == "members")
            {
                string[] types = q["memberTypeFilter"].ToArray();
                if (poison && mode == "first-type") types = types.Take(1).ToArray();
                foreach (var m in groupMembers.Where(m => m.Group == group))
                {
                    if (types.Length != 0 && !types.Contains(m.User ? "users" : "machineIdentities")) continue;
                    rows.Add(new JsonObject
                    {
                        ["id"] = m.Principal,
                        ["joinedGroupAt"] = Date,
                        ["type"] = m.User ? "user" : "machineIdentity",
                        [m.User ? "user" : "machineIdentity"] =
                            new JsonObject
                            {
                                ["id"] = m.Principal,
                                [m.User ? "username" : "name"] =
                                m.User ? users[m.Principal] : Text(identities[m.Principal], "name")
                            }
                    });
                }
            }
            else
            {
                bool user = field == "users";
                foreach (var (id, name) in user ? users : identities.ToDictionary(keySelector: i => i.Key, elementSelector: i => Text(i.Value, "name")))
                {
                    bool member = groupMembers.Contains((group, id, user));
                    if (filter is "nonMembers" or "nonAssignedMachineIdentities" && member ||
                        filter is "existingMembers" or "assignedMachineIdentities" && !member) continue;
                    rows.Add(new JsonObject
                    {
                        ["id"] = id,
                        [user ? "username" : "name"] = name,
                        ["isPartOfGroup"] = member,
                        ["joinedGroupAt"] = member ? Date : null
                    });
                }
            }
            string Name(JsonObject r) => field == "members" ?
                r["user"]?["username"]?.GetValue<string>() ?? r["machineIdentity"]!["name"]!.GetValue<string>() :
                r["username"]?.GetValue<string>() ?? Text(r, "name");
            if (!(poison && mode == "ignore-search"))
            {
                if (q["search"].FirstOrDefault() is { } search) rows.RemoveAll(r => !Name(r).Contains(search, StringComparison.OrdinalIgnoreCase));
                if (q["username"].FirstOrDefault() is { } username) rows.RemoveAll(r => Name(r) != username);
            }
            rows = rows.OrderBy(Name, StringComparer.Ordinal).ToList();
            if (q["orderDirection"].FirstOrDefault() == "desc" && !(poison && mode == "ascending")) rows.Reverse();
            if (poison && mode == "duplicate-principal" && rows.Count != 0)
            {
                var duplicate = (JsonObject)rows[0].DeepClone();
                duplicate["id"] = Guid.NewGuid().ToString();
                rows.Add(duplicate);
            }
            var page = Page(field, Corrupt(rows, poison));
            if (poison && mode == "incomplete") page.Item2["totalCount"] = rows.Count + 1;
            return page;
        }

        private IEnumerable<JsonObject> Corrupt(IEnumerable<JsonObject> source, bool poison)
        {
            var rows = source.ToList();
            if (!poison) return rows;
            if (mode == "duplicate" && rows.Count != 0) rows.Add(rows[0]);
            if (mode == "empty") rows.Clear();
            if (mode == "drop-last" && rows.Count > 1) rows.RemoveAt(rows.Count - 1);
            return rows;
        }

        private static JsonObject Identity(string id, string name) => Stamp(new JsonObject
        {
            ["id"] = id,
            ["orgId"] = Org,
            ["name"] = name,
            ["authMethods"] = new JsonArray(),
            ["activeLockoutAuthMethods"] = new JsonArray(),
            ["metadata"] = new JsonArray()
        });
        private static JsonObject IdentityMembership(JsonObject identity, bool details)
        {
            var result = Stamp(new JsonObject
            {
                ["id"] = Text(identity, "id"),
                ["identityId"] = identity["id"]!.DeepClone(),
                ["orgId"] = Org,
                ["role"] = "no-access",
                ["identity"] = details ? Fields(identity, "id", "name", "orgId", "authMethods", "activeLockoutAuthMethods") :
                    Fields(identity, "id", "name", "authMethods")
            });
            if (details) result["metadata"] = new JsonArray();
            return result;
        }
        private static (int, JsonNode) Page(string field, IEnumerable<JsonObject> source)
        {
            JsonArray rows = Array(source);
            return (200, new JsonObject { [field] = rows, ["totalCount"] = rows.Count });
        }
        private static JsonArray Array(IEnumerable<JsonObject> rows) => new(rows.Select(r => r.DeepClone()).ToArray());
        private static JsonObject Stamp(JsonObject value) { value["createdAt"] = Date; value["updatedAt"] = Date; return value; }
        private static JsonObject Fields(JsonObject value, params string[] fields) => new(value.Where(p => fields.Contains(p.Key))
            .Select(p => new KeyValuePair<string, JsonNode?>(p.Key, p.Value?.DeepClone())));
        private static JsonObject Without(JsonObject value, params string[] fields)
        {
            var result = (JsonObject)value.DeepClone();
            foreach (string field in fields) result.Remove(field);
            return result;
        }
        private static JsonObject Wrap(string field, JsonNode value) => new() { [field] = value.DeepClone() };
        private static string Text(JsonObject value, string field) => value[field]!.GetValue<string>();
        public async ValueTask DisposeAsync()
        {
            shutdown.Cancel();
            try { await accept; }
            finally { listener.Stop(); }
            await Task.WhenAll(connections);
            shutdown.Dispose();
        }
    }
}
