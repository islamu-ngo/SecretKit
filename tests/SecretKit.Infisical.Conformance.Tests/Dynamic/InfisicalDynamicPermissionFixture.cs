using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Infisical.Dynamic;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Independent controlled HTTP provider: actual SDK wire bodies select persisted
// policy. No effect implementation is called to authorize, commit, or issue.
// Setup inspection and measured action are independently authenticated here.
internal sealed class InfisicalDynamicPermissionFixture : IAsyncDisposable
{
    internal const string Organization = "10000000-0000-0000-0000-000000000001";
    internal static DynamicPermissionAuthorities Authorities { get; } =
        new(Setup: "20000000-0000-0000-0000-000000000001", Runtime: "20000000-0000-0000-0000-000000000002",
            Denied: "20000000-0000-0000-0000-000000000003", Administrative: "20000000-0000-0000-0000-000000000004",
            Observer: "20000000-0000-0000-0000-000000000005");
    private readonly object gate = new();
    private readonly PermissionFixtureHttpServer server;
    private readonly Dictionary<DynamicPermissionJournal, DynamicPermissionWriter> writers = [];
    private readonly InfisicalDynamicPermissionSqlBackend backend;
    private readonly Dictionary<string, string> hostTokens = new()
    {
        [Authorities.Setup] = "setup",
        [Authorities.Runtime] = "runtime",
        [Authorities.Denied] = "denied",
        [Authorities.Administrative] = "administrative",
        [Authorities.Observer] = "observer"
    };
    private readonly DynamicPermissionBorrowed[] borrowed;
    private readonly List<DynamicPermissionResource> enrolled = [];
    private readonly Dictionary<string, DynamicPermissionResource> resources = [];
    private readonly Dictionary<Guid, StoredDefinition> definitions = [];
    private readonly List<DynamicPermissionSigned<DynamicPermissionIngress>> ingress = [];
    private readonly List<DynamicPermissionSigned<DynamicPermissionCommit>> commits = [];
    private readonly List<DynamicPermissionSigned<DynamicPermissionDecision>> decisions = [];
    private readonly List<DynamicPermissionSigned<DynamicPermissionChange>> changes = [];
    private readonly List<DynamicPermissionSigned<DynamicPermissionLease>> leases = [];
    private readonly HashSet<Guid> bootstrapped = [], measured = [];
    private sealed record StoredDefinition(DynamicPermissionRow Row, DynamicPermissionSqlProfile Sql, int Ttl, int Version);
    private sealed record Policy
    {
        public required string Subject { get; init; }
        public required string[] Actions { get; init; }
        public required string Environment { get; init; }
        public required string Path { get; init; }
        public required string Principal { get; init; }
    }
    private DynamicPermissionRoot? root;
    private DynamicPermissionIssued? issued;
    private Policy? policy, template, copy;
    private string revision = "policy-1", window = "";
    private string policyRevision = "policy-1", templateRevision = "policy-1", copyRevision = "";
    private int stage;
    private bool closed, closing, armed, sealedDispatch, assigned, copied;
    internal string Fault { get; }
    internal Uri Origin => server.Origin;
    internal DynamicPermissionProfile Profile { get; }
    internal InfisicalDynamicPermissionFixtureSource Source { get; }
    internal ConcurrentBag<byte[]> Copies { get; } = [];
    internal int Originals { get; private set; }
    internal int Opens { get; private set; }
    internal int Closes { get; private set; }
    internal int Remaining
    {
        get
        {
            lock (gate) return resources.Count + definitions.Count + backend.Remaining +
                (policy is null ? 0 : 1) + (template is null ? 0 : 1) + (copy is null ? 0 : 1);
        }
    }
    internal int Registrations => root is not null && !closed ? 1 : 0;
    internal bool BorrowedPreserved => borrowed.SequenceEqual(Borrowed());
    internal InfisicalDynamicPermissionFixture(string fault = "")
    {
        Fault = fault; borrowed = Borrowed(); backend = new(fault);
        foreach (var journal in Enum.GetValues<DynamicPermissionJournal>().Where(j => j != DynamicPermissionJournal.Backend))
            writers.Add(journal, new(journal, journal + "-writer"));
        Profile = new(Deployment: "controlled-dynamic", Epoch: "controlled-epoch", Revision: "controlled-v1",
            writers.Values.Select(w => w.Pin).Append(backend.Pin).ToArray());
        Source = new(this);
        server = new((method, uri, bearer, json, bytes) =>
        {
            lock (gate) return Handle(method, uri, bearer, json, bytes);
        }, Copies.Add);
    }
    internal DynamicPermissionInput Input(DynamicPermissionAction action) =>
        new(new(new("https://dynamic-source.invalid/"), Token: "coordinator-token", Identity: "dynamic-coordinator", 30),
            "dynamic-capability", Profile, action, 30);
    internal NativeEnvironment Environment(DynamicPermissionAction action = DynamicPermissionAction.Read)
    {
        var scope = new
        {
            scopes = new
            {
                local = new
                {
                    organizationId = Organization,
                    setupIdentityId = Authorities.Setup,
                    runtimeIdentityId = Authorities.Runtime,
                    deniedIdentityId = Authorities.Denied,
                    administrativeIdentityId = Authorities.Administrative,
                    observerIdentityId = Authorities.Observer,
                    dynamicPermission = Input(action)
                }
            }
        };
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = Origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families = new Dictionary<string, object>
            {
                ["C08-IM-IdentityPrivilegeChanges"] = scope,
                ["C08-IM-RoleChanges"] = scope,
                ["C08-IM-ProjectTemplates"] = scope,
                ["C08-IM-ManagementClient"] = scope
            }
        }, DynamicPermissionContract.Options));
    }
    internal DynamicPermissionRoot Root(string operation, DynamicPermissionAction action, string boundary) =>
        new(Id: Guid.NewGuid().ToString("N"), Nonce: Guid.NewGuid().ToString("N"), Origin: Origin.AbsoluteUri, Organization,
            operation, Variant: DynamicPermissionContract.Variant(operation, action), boundary, Scope: "local", Source: "dynamic-coordinator",
            DynamicPermissionSourceKind.ControlledFixture, action, Authorities, Profile);
    private DynamicPermissionSigned<T> Sign<T>(DynamicPermissionJournal journal, string selectedWindow, T value) =>
        writers[journal].Sign(root!, selectedWindow, value);
    private DynamicPermissionBorrowed[] Borrowed() => hostTokens.Select(p =>
        new DynamicPermissionBorrowed(Kind: "host-token", Id: p.Key, Revision: DynamicPermissionContract.Hash(p.Value))).ToArray();
    private void Enroll(string kind, string id)
    {
        DynamicPermissionContract.Require(root is not null && !closed);
        var entry = new DynamicPermissionResource(kind, id, Root: root!.Id, root.Nonce);
        DynamicPermissionContract.Require(!enrolled.Any(e => e.Kind == kind && e.Id == id) &&
            !borrowed.Any(e => e.Kind == kind && e.Id == id));
        enrolled.Add(entry);
    }
    private void Create(string kind, string id)
    {
        DynamicPermissionContract.Require(!closed);
        var entry = enrolled.Single(e => e.Kind == kind && e.Id == id);
        resources.Add(kind + "/" + id, entry);
    }
    private void Reserve(DynamicPermissionRoot selected)
    {
        DynamicPermissionContract.Require(root is null && selected.Origin == Origin.AbsoluteUri &&
            selected.Organization == Organization && selected.Authorities == Authorities &&
            DynamicPermissionContract.Hash(selected.Profile) == DynamicPermissionContract.Hash(Profile));
        root = selected; // collision failures still retain original-root recovery
        if (Fault == "collision") throw new NativeCaseFailureException("observer-unavailable");
        string project = Guid.NewGuid().ToString(), control = Guid.NewGuid().ToString(), copyProject = Guid.NewGuid().ToString();
        string slug = "dynamic" + selected.Id, copySlug = "copy" + selected.Id;
        var rows = new List<DynamicPermissionRow>();
        foreach (string phase in new[] { "before", "after", "copy" })
            foreach (var action in Enum.GetValues<DynamicPermissionAction>())
                foreach (var principal in new[] { Authorities.Runtime, Authorities.Denied, Authorities.Observer })
                    foreach (string boundary in principal == Authorities.Runtime ? new[] { "selected", "project", "environment", "path" } : ["selected"])
                    {
                        bool outside = boundary == "project", copiedProject = phase == "copy";
                        rows.Add(new(Name: "d" + rows.Count, Project: outside ? control : copiedProject ? copyProject : project,
                            Slug: outside ? "outside" + selected.Id : copiedProject ? copySlug : slug,
                            Environment: boundary == "environment" ? "outside" : "witness", Path: boundary == "path" ? "/outside" : "/",
                            Folder: Guid.NewGuid(), Definition: Guid.NewGuid(), Window: phase, principal, Control: boundary, action));
                    }
        issued = new(project, slug, ControlProject: control, copyProject, copySlug, PolicyId: Guid.NewGuid().ToString(), PolicySlug: "role" + selected.Id,
            Membership: Guid.NewGuid().ToString(), TemplateId: Guid.NewGuid().ToString(), BaselineRevision: revision, backend.ProtectedHash, rows.ToArray(),
            new(NativeSqlEngine.Postgres, "controlled.invalid", 5432, Username: "root",
                Password: Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), Database: "controlled", Creation: "CREATE {{username}}", Revocation: "DROP {{username}}"));
        foreach (string id in new[] { project, control, copyProject }) Enroll(kind: "project", id);
        foreach (var row in rows) { Enroll(kind: "definition", id: row.Definition.ToString()); Enroll(kind: "folder", id: row.Folder.ToString()); }
        Enroll(kind: "policy", id: issued.PolicyId); Enroll(kind: "template", id: issued.TemplateId);
        Enroll(kind: "membership", id: issued.Membership); Enroll(kind: "sql-root", selected.Id); Enroll(kind: "issuer-work", selected.Id);
        // Complete plan, including future copying and issuer work, precedes Open.
        if (!selected.Operation.Split('.').Last().StartsWith("Create", StringComparison.Ordinal))
        {
            string baseline = (((int)selected.Action + 1) % 5) switch
            {
                0 => "read-root-credential",
                1 => "create-root-credential",
                2 => "edit-root-credential",
                3 => "delete-root-credential",
                _ => "lease"
            };
            policy = new()
            {
                Subject = "dynamic-secrets",
                Actions = [baseline],
                Environment = "witness",
                Path = "/",
                Principal = Authorities.Runtime
            };
            if (selected.Operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal)) template = policy;
        }
        assigned = !selected.Operation.EndsWith(".CreateProjectRole", StringComparison.Ordinal);
    }
    internal DynamicPermissionPacket Step(DynamicPermissionRoot selected, DynamicPermissionStep step, string? capability)
    {
        lock (gate)
        {
            if (step == DynamicPermissionStep.Reserve)
            {
                DynamicPermissionContract.Require(capability == "dynamic-capability");
                Reserve(selected);
            }
            DynamicPermissionContract.Require(root is not null && DynamicPermissionContract.Hash(root) == DynamicPermissionContract.Hash(selected) &&
                !closed && (step == DynamicPermissionStep.Close || stage == (int)step));
            if (step != DynamicPermissionStep.Close) stage++;
            switch (step)
            {
                case DynamicPermissionStep.Open:
                    Opens++;
                    foreach (var entry in enrolled.Where(e => e.Kind != "definition" && e.Kind != "folder" &&
                        (e.Kind != "policy" || policy is not null) && (e.Kind != "template" || template is not null) &&
                        e.Id != issued!.CopyProject))
                    {
                        Create(entry.Kind, entry.Id);
                        if (Fault == "partial-open") throw new NativeCaseFailureException("observer-unavailable");
                    }
                    backend.Bootstrap();
                    foreach (var row in issued!.Rows.Where(r => r.Window != "copy" || r.Control == "project"))
                        Bootstrap(row);
                    if (Fault == "lost-open") throw new NativeCaseFailureException("observer-unavailable");
                    break;
                case DynamicPermissionStep.Before: window = "before"; ClearActions(); break;
                case DynamicPermissionStep.After: window = "after"; ClearActions(); break;
                case DynamicPermissionStep.Arm: window = ""; armed = true; break;
                case DynamicPermissionStep.Settle: sealedDispatch = true; break;
                case DynamicPermissionStep.ObserveBefore:
                case DynamicPermissionStep.ObserveAfter: window = ""; break;
                case DynamicPermissionStep.Close:
                    Closes++; closed = closing = sealedDispatch = true; armed = false; window = "";
                    backend.Clear();
                    foreach (var entry in resources.Values.ToArray())
                        if (Fault != "cleanup" || entry.Kind != "definition") resources.Remove(entry.Kind + "/" + entry.Id);
                    if (Fault != "cleanup") definitions.Clear();
                    if (Fault == "borrowed-change") hostTokens[Authorities.Runtime] = "changed";
                    if (Fault != "policy-cleanup") policy = template = copy = null;
                    break;
            }
            bool observe = step is DynamicPermissionStep.ObserveBefore or DynamicPermissionStep.ObserveAfter;
            string selectedWindow = step == DynamicPermissionStep.Settle ? "original" : "after";
            var owner = new DynamicPermissionOwner(step, CollisionChecked: true, PreEnrolled: true, Exclusive: true,
                Terminal: step is DynamicPermissionStep.Settle or DynamicPermissionStep.Close, Pending: 0, Registrations: closed ? 0 : 1,
                step == DynamicPermissionStep.Open ? issued : null, Enrolled: enrolled.ToArray(), Remaining: resources.Values.ToArray(), Borrowed());
            var packet = new DynamicPermissionPacket(Sign(DynamicPermissionJournal.Ownership, step.ToString(), owner),
                observe ? ingress.Where(i => i.Payload.Header.Window == (step == DynamicPermissionStep.ObserveBefore ? "before" : "after")).ToArray() :
                    step == DynamicPermissionStep.Settle ? ingress.Where(i => i.Payload.Header.Window == "original").ToArray() : [],
                step is DynamicPermissionStep.Settle or DynamicPermissionStep.ObserveAfter ?
                    commits.Where(c => c.Payload.Header.Window == selectedWindow).ToArray() : [],
                observe ? decisions.ToArray() : [], observe ? changes.ToArray() : [], observe ? leases.ToArray() : [],
                Sign(DynamicPermissionJournal.Policy, step.ToString(), PolicyInventory()),
                Sign(DynamicPermissionJournal.Resources, step.ToString(), definitions.Values.Select(State).OrderBy(s => s.Definition).ToArray()),
                backend.Snapshot(root!, step.ToString()), []);
            return packet with
            {
                Seals = new[] { DynamicPermissionJournal.Ingress, DynamicPermissionJournal.Policy,
                    DynamicPermissionJournal.Resources, DynamicPermissionJournal.Issuance }.Select(j =>
                {
                    var content = DynamicPermissionContract.Contents(packet, j);
                    return Sign(j, step.ToString(), new DynamicPermissionSeal(content.Hash, content.Headers.Length, Terminal: true, 0));
                }).ToArray()
            };
        }
    }
    private void Bootstrap(DynamicPermissionRow row)
    {
        Create(kind: "folder", id: row.Folder.ToString());
        if (row.Action == DynamicPermissionAction.Create) return;
        Create(kind: "definition", id: row.Definition.ToString());
        definitions.Add(row.Definition, new(row, issued!.Sql, Ttl: 300, Version: 1));
    }
    private void ClearActions() { decisions.Clear(); changes.Clear(); leases.Clear(); bootstrapped.Clear(); measured.Clear(); }
    internal DynamicPermissionSigned<DynamicPermissionSql> Measure(DynamicPermissionRoot selected, Guid lease,
        string username, string password, DynamicPermissionSqlAction action)
    {
        lock (gate)
        {
            DynamicPermissionContract.Require(!closed && window is "before" or "after" &&
                DynamicPermissionContract.Hash(selected) == DynamicPermissionContract.Hash(root));
            return backend.Measure(selected, window, lease, username, password, action);
        }
    }
    internal async Task SealAndDrainAsync()
    {
        lock (gate) { closing = true; sealedDispatch = true; armed = false; }
        await DrainAsync();
    }
    private (int, object) Handle(string method, Uri uri, string bearer, JsonElement body, byte[] bytes)
    {
        if (root is null || issued is null || closed || closing) return (403, new { });
        string principal = hostTokens.SingleOrDefault(p => p.Value == bearer).Key ?? "unknown";
        if (uri.AbsolutePath.StartsWith("/api/v1/dynamic-secrets", StringComparison.Ordinal))
            return Dynamic(method, uri, principal, bearer, body, bytes);
        if (method == "POST" && uri.AbsolutePath == "/api/v1/projects") return CopyProject(principal, bearer, body, bytes);
        if (method == "PATCH" && uri.AbsolutePath == "/api/v1/projects/" + issued.Project + "/memberships/identities/" + Authorities.Runtime)
        {
            if (principal != Authorities.Setup || !sealedDispatch || policy is null || assigned ||
                body.GetProperty("roles").GetArrayLength() != 1 ||
                body.GetProperty("roles")[0].GetProperty("role").GetString() != issued.PolicySlug) return (403, new { });
            assigned = Fault != "assignment-echo";
            string request = Guid.NewGuid().ToString("N");
            byte[] intent = JsonSerializer.SerializeToUtf8Bytes(new object?[] { null, body });
            try
            {
                Ingress(request, principal, bearer, method, path: uri.AbsolutePath, bytes,
                DynamicPermissionContract.RawHash(intent), null, bootstrap: false, allowed: true, "after");
            }
            finally { CryptographicOperations.ZeroMemory(intent); }
            commits.Add(Sign(DynamicPermissionJournal.Policy, "after", new DynamicPermissionCommit(request, Resource: issued.Membership,
                PreviousRevision: "unassigned", Revision: "assigned", PolicyHash: assigned ? PolicyHash(policy) : "empty", Principal: Authorities.Runtime, issued.Project, SourceRevision: revision)));
            return (200, new
            {
                identityMembership = new
                {
                    id = issued.Membership,
                    identityId = Authorities.Runtime,
                    projectId = issued.Project,
                    createdAt = "2026-01-01T00:00:00Z",
                    updatedAt = "2026-01-01T00:00:01Z"
                }
            });
        }
        bool create = root.Operation.Split('.').Last().StartsWith("Create", StringComparison.Ordinal);
        bool isTemplate = root.Operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal);
        bool role = root.Operation.Contains(".RoleChangeOperations.", StringComparison.Ordinal);
        string originalPath = isTemplate ? "/api/v1/project-templates" + (create ? "" : "/" + issued.TemplateId) :
            role ? "/api/v1/projects/" + issued.Project + "/roles" + (create ? "" : "/" + issued.PolicyId) :
            "/api/v2/identity-project-additional-privilege" + (create ? "" : "/" + issued.PolicyId);
        if (uri.AbsolutePath != originalPath || method != (create ? "POST" : "PATCH")) return (404, new { });
        if (!armed || sealedDispatch || Originals != 0) return (409, new { });
        Originals++;
        string requestId = Guid.NewGuid().ToString("N"), intentHash = DynamicPermissionContract.RawHash(bytes);
        if (!role && !isTemplate)
        {
            byte[] intent = JsonSerializer.SerializeToUtf8Bytes(new object?[]
                { issued.Slug, issued.Membership, create ? null : issued.PolicyId, body });
            try { intentHash = DynamicPermissionContract.RawHash(intent); }
            finally { CryptographicOperations.ZeroMemory(intent); }
        }
        bool authorized = principal == Authorities.Administrative;
        Ingress(request: requestId, principal, bearer, method, path: uri.AbsolutePath, bytes, intentHash, null, bootstrap: false, allowed: authorized, "original");
        if (!authorized) return (403, new { });
        var permissions = isTemplate ? body.GetProperty("roles")[0].GetProperty("permissions") : body.GetProperty("permissions");
        string selectedPrincipal = isTemplate ? body.GetProperty("identities")[0].GetProperty("identityId").GetString()! :
            body.TryGetProperty("identityId", out var identity) ? identity.GetString()! : Authorities.Runtime;
        var stored = ParsePolicy(permissions, selectedPrincipal);
        if (Fault is not ("ignored-policy" or "lost-nonapplied"))
        {
            if (Fault == "partial") stored = stored with { Actions = [] };
            string kind = isTemplate ? "template" : "policy", id = isTemplate ? issued.TemplateId : issued.PolicyId;
            if (!resources.ContainsKey(kind + "/" + id)) Create(kind, id);
            if (isTemplate) { template = stored; templateRevision = "policy-2"; }
            else { policy = stored; policyRevision = "policy-2"; }
            string previous = revision; revision = "policy-2";
            commits.Add(Sign(DynamicPermissionJournal.Policy, "original", new DynamicPermissionCommit(Request: requestId,
                Resource: isTemplate ? issued.TemplateId : issued.PolicyId, PreviousRevision: previous, revision, PolicyHash: PolicyHash(stored),
                Principal: selectedPrincipal, issued.Project, null)));
        }
        // Echo only acknowledges metadata; decisions read persisted policy above.
        var row = new JsonObject
        {
            ["id"] = isTemplate ? issued.TemplateId : issued.PolicyId,
            ["slug"] = issued.PolicySlug,
            ["createdAt"] = "2026-01-01T00:00:00Z",
            ["updatedAt"] = "2026-01-01T00:00:01Z",
            ["permissions"] = JsonNode.Parse(permissions.GetRawText())
        };
        if (isTemplate)
        {
            row.Remove("slug"); row.Remove("permissions"); row["name"] = issued.PolicySlug;
            row["orgId"] = Organization; row["type"] = "secret-manager"; row["users"] = new JsonArray();
            row["groups"] = new JsonArray(); row["projectManagedIdentities"] = new JsonArray();
            foreach (string name in new[] { "roles", "environments", "identities" })
                row[name] = JsonNode.Parse(body.GetProperty(name).GetRawText());
            foreach (var identityRow in row["identities"]!.AsArray()) identityRow!["identityName"] = "runtime";
        }
        else if (role) { row["name"] = issued.PolicySlug; row["projectId"] = issued.Project; }
        else row["isTemporary"] = false;
        return (200, new JsonObject { [isTemplate ? "projectTemplate" : role ? "role" : "privilege"] = row });
    }
    private (int, object) CopyProject(string principal, string bearer, JsonElement body, byte[] bytes)
    {
        if (principal != Authorities.Setup || !sealedDispatch || copied || template is null ||
            body.GetProperty("template").GetString() != issued!.PolicySlug ||
            body.GetProperty("slug").GetString() != issued.CopySlug) return (403, new { });
        copied = true; copy = Fault == "template-echo" ? null : template with { Actions = template.Actions.ToArray() };
        copyRevision = templateRevision;
        Create(kind: "project", id: issued.CopyProject);
        foreach (var row in issued.Rows.Where(r => r.Window == "copy" && r.Control != "project")) Bootstrap(row);
        string request = Guid.NewGuid().ToString("N");
        Ingress(request, principal, bearer, method: "POST", path: "/api/v1/projects", bytes, DynamicPermissionContract.RawHash(bytes),
            null, bootstrap: false, allowed: true, "after");
        commits.Add(Sign(DynamicPermissionJournal.Policy, "after", new DynamicPermissionCommit(request, Resource: issued.CopyProject,
            PreviousRevision: "absent", Revision: "copied", PolicyHash: copy is null ? "empty" : PolicyHash(copy), template.Principal, Project: issued.CopyProject, SourceRevision: revision)));
        return (200, new
        {
            project = new
            {
                id = issued.CopyProject,
                _id = issued.CopyProject,
                orgId = Organization,
                name = issued.CopySlug,
                slug = issued.CopySlug,
                type = "secret-manager",
                createdAt = "2026-01-01T00:00:00Z",
                updatedAt = "2026-01-01T00:00:00Z",
                environments = Array.Empty<object>(),
                deletedEnvironments = Array.Empty<object>()
            }
        });
    }
    private void Ingress(string request, string principal, string bearer, string method, string path, byte[] body,
        string intent, Guid? definition, bool bootstrap, bool allowed, string selectedWindow) =>
        ingress.Add(Sign(DynamicPermissionJournal.Ingress, selectedWindow, new DynamicPermissionIngress(request,
            principal, TokenHash: DynamicPermissionContract.Hash(bearer), method, path, BodyHash: DynamicPermissionContract.RawHash(body),
            IntentHash: intent, definition, bootstrap, Authorized: allowed)));
    private (int, object) Dynamic(string method, Uri uri, string principal, string bearer, JsonElement body, byte[] bytes)
    {
        if (window is not ("before" or "after") || principal == "unknown") return (403, new { });
        string name, slug, environment, path;
        if (method == "GET")
        {
            var query = uri.Query.TrimStart('?').Split('&').Select(s => s.Split('=', 2))
                .ToDictionary(keySelector: s => s[0], elementSelector: s => Uri.UnescapeDataString(s[1]));
            name = Uri.UnescapeDataString(uri.Segments.Last()); slug = query["projectSlug"];
            environment = query["environmentSlug"]; path = query["path"];
        }
        else
        {
            slug = body.GetProperty("projectSlug").GetString()!; environment = body.GetProperty("environmentSlug").GetString()!;
            path = body.GetProperty("path").GetString()!;
            name = uri.AbsolutePath.EndsWith("/leases", StringComparison.Ordinal) ? body.GetProperty("dynamicSecretName").GetString()! :
                method == "POST" ? body.GetProperty("name").GetString()! : Uri.UnescapeDataString(uri.Segments.Last());
        }
        var row = issued!.Rows.SingleOrDefault(r => r.Name == name && r.Slug == slug && r.Environment == environment && r.Path == path);
        if (row is null || !resources.ContainsKey("folder/" + row.Folder) || !resources.ContainsKey("project/" + row.Project))
            return (404, new { });
        bool bootstrap = principal == Authorities.Setup;
        string request = Guid.NewGuid().ToString("N");
        if (bootstrap)
        {
            bool accepted = method == "GET" && !measured.Contains(row.Definition) &&
                bootstrapped.Add(row.Definition) && definitions.ContainsKey(row.Definition);
            Ingress(request, principal, bearer, method, path: uri.AbsolutePath, bytes, "", row.Definition, bootstrap: true, allowed: accepted, window);
            return accepted ? (200, new { dynamicSecret = Definition(definitions[row.Definition]) }) : (403, new { });
        }
        DynamicPermissionAction action = method switch
        {
            "GET" => DynamicPermissionAction.Read,
            "PATCH" => DynamicPermissionAction.Edit,
            "DELETE" => DynamicPermissionAction.Delete,
            "POST" when uri.AbsolutePath.EndsWith("/leases", StringComparison.Ordinal) => DynamicPermissionAction.Lease,
            _ => DynamicPermissionAction.Create
        };
        if (!measured.Add(row.Definition) || row.Action != action) return (409, new { });
        var effective = row.Project == issued.CopyProject ? copy : policy;
        string wire = action switch
        {
            DynamicPermissionAction.Read => "read-root-credential",
            DynamicPermissionAction.Create => "create-root-credential",
            DynamicPermissionAction.Edit => "edit-root-credential",
            DynamicPermissionAction.Delete => "delete-root-credential",
            _ => "lease"
        };
        bool allowed = principal == Authorities.Observer || effective is not null && principal == effective.Principal &&
            assigned && (row.Project == issued.Project || row.Project == issued.CopyProject) &&
            effective.Subject == "dynamic-secrets" && effective.Environment == row.Environment && effective.Path == row.Path &&
            effective.Actions.Contains(wire);
        if (Fault == "action-leak" && revision == "policy-2" && principal == Authorities.Runtime) allowed = true;
        if (Fault == "scope-leak" && revision == "policy-2" && principal == Authorities.Runtime &&
            effective is not null && effective.Actions.Contains(wire)) allowed = true;
        string journalPrincipal = Fault == "wrong-principal" && allowed && principal == Authorities.Runtime ? Authorities.Observer : principal;
        Ingress(request, principal: journalPrincipal, bearer, method, path: uri.AbsolutePath, bytes, "", row.Definition, bootstrap: false, allowed, window);
        var decision = Sign(DynamicPermissionJournal.Policy, window, new DynamicPermissionDecision(request, Principal: journalPrincipal,
            TokenHash: DynamicPermissionContract.Hash(bearer), row.Project, row.Definition, revision, action, allowed));
        decisions.Add(decision);
        var previous = State(row.Definition);
        object result = new { };
        if (allowed)
        {
            switch (action)
            {
                case DynamicPermissionAction.Read: result = new { dynamicSecret = Definition(definitions[row.Definition]) }; break;
                case DynamicPermissionAction.Create:
                    var provider = body.GetProperty("provider"); var inputs = provider.GetProperty("inputs");
                    DynamicPermissionContract.Require(provider.GetProperty("type").GetString() == "sql-database" &&
                        inputs.GetProperty("client").GetString() == "postgres" && body.GetProperty("defaultTTL").GetString() == "300s");
                    var sql = new DynamicPermissionSqlProfile(NativeSqlEngine.Postgres, inputs.GetProperty("host").GetString()!,
                        inputs.GetProperty("port").GetInt32(), inputs.GetProperty("username").GetString()!, inputs.GetProperty("password").GetString()!,
                        inputs.GetProperty("database").GetString()!, inputs.GetProperty("creationStatement").GetString()!,
                        inputs.GetProperty("revocationStatement").GetString()!);
                    Create(kind: "definition", id: row.Definition.ToString());
                    definitions.Add(row.Definition, new(row, sql, Ttl: 300, Version: 1));
                    result = new { dynamicSecret = Definition(definitions[row.Definition]) }; break;
                case DynamicPermissionAction.Edit:
                    DynamicPermissionContract.Require(body.GetProperty("data").GetProperty("defaultTTL").GetString() == "240s");
                    var old = definitions[row.Definition];
                    definitions[row.Definition] = old with { Ttl = 240, Version = old.Version + 1 };
                    result = new { dynamicSecret = Definition(definitions[row.Definition]) }; break;
                case DynamicPermissionAction.Delete:
                    result = new { dynamicSecret = Definition(definitions[row.Definition]) };
                    definitions.Remove(row.Definition); resources.Remove("definition/" + row.Definition); break;
                case DynamicPermissionAction.Lease:
                    Guid lease = Guid.NewGuid();
                    string username = "u" + Guid.NewGuid().ToString("N"), password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                    string material = DynamicPermissionContract.MaterialHash(username, password);
                    // Issuer work was pre-enrolled at Reserve. Each concrete result is
                    // enrolled under the same transaction lock BEFORE material creation.
                    Enroll(kind: "lease", id: lease.ToString()); Enroll(kind: "credential", id: material);
                    Create(kind: "lease", id: lease.ToString()); Create(kind: "credential", id: material);
                    backend.Issue(lease, hash: material, principal, row.Project);
                    leases.Add(Sign(DynamicPermissionJournal.Issuance, window, new DynamicPermissionLease(request,
                        Decision: decision.Payload.Header.Event, principal, row.Project, row.Definition, revision, lease, material)));
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    result = new
                    {
                        dynamicSecret = Definition(definitions[row.Definition]),
                        lease = new
                        {
                            id = lease,
                            dynamicSecretId = row.Definition,
                            version = 1,
                            createdAt = now,
                            updatedAt = now,
                            expireAt = now.AddMinutes(5),
                            externalEntityId = username
                        },
                        data = new { DB_USERNAME = username, DB_PASSWORD = Fault == "lease-bytes" ? password + "-substituted" : password }
                    };
                    break;
            }
        }
        changes.Add(Sign(DynamicPermissionJournal.Resources, window, new DynamicPermissionChange(request, Before: previous, After: State(row.Definition))));
        return (allowed ? 200 : 403, result);
    }
    private static Policy ParsePolicy(JsonElement permissions, string principal)
    {
        DynamicPermissionContract.Require(permissions.GetArrayLength() == 1);
        var p = permissions[0]; var action = p.GetProperty("action"); var conditions = p.GetProperty("conditions");
        return new()
        {
            Subject = p.GetProperty("subject").GetString()!,
            Actions = action.ValueKind == JsonValueKind.Array ? action.EnumerateArray().Select(a => a.GetString()!).ToArray() : [action.GetString()!],
            Environment = conditions.GetProperty("environment").GetString()!,
            Path = conditions.GetProperty("secretPath").GetString()!,
            Principal = principal
        };
    }
    private static string PolicyHash(Policy p) => p.Actions.Length == 1 ?
        DynamicPermissionContract.Hash(new[] { p.Subject, p.Actions[0], p.Environment, p.Path }) : "partial";
    private DynamicPermissionPolicyState[] PolicyInventory()
    {
        var result = new List<DynamicPermissionPolicyState>();
        if (policy is not null && resources.ContainsKey("project/" + issued!.Project))
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        if (template is not null && (resources.ContainsKey("template/" + issued!.TemplateId) || closed && Fault == "policy-cleanup"))
            result.Add(new(Resource: issued!.TemplateId, template.Principal, issued.Project, Revision: templateRevision, PolicyHash: PolicyHash(template)));
        if (copy is not null) result.Add(new(Resource: issued!.CopyProject, copy.Principal, Project: issued.CopyProject, Revision: copyRevision, PolicyHash: PolicyHash(copy)));
        if (closed && Fault == "policy-cleanup" && policy is not null)
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        return result.OrderBy(p => p.Resource).ToArray();
    }
    private DynamicPermissionState State(Guid id) => definitions.TryGetValue(id, out var value) ? State(value) : new(id, Exists: false, 0, "");
    private static DynamicPermissionState State(StoredDefinition value) => new(value.Row.Definition, Exists: true, value.Version,
        DynamicPermissionContract.Hash(new { Sql = value.Sql, Ttl = value.Ttl }));
    private static object Definition(StoredDefinition value) => new
    {
        id = value.Row.Definition,
        name = value.Row.Name,
        folderId = value.Row.Folder,
        type = "sql-database",
        defaultTTL = value.Ttl + "s",
        maxTTL = "600s",
        version = value.Version,
        createdAt = "2026-01-01T00:00:00Z",
        updatedAt = "2026-01-01T00:00:00Z"
    };
    internal Task DrainAsync() => server.DrainAsync();
    public async ValueTask DisposeAsync()
    {
        try { await server.DisposeAsync(); }
        finally
        {
            Source.Dispose(); backend.Dispose(); foreach (var writer in writers.Values) writer.Dispose();
        }
    }
}
