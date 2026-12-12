using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Independent controlled HTTP provider: actual SDK wire bodies select persisted
// policy. Authorization/storage never call the effect oracle. Setup-known owned
// coordinates do not confer read. All five host identities authenticate at ingress.
internal sealed class InfisicalFolderPermissionFixture : IAsyncDisposable
{
    internal const string Organization = "10000000-0000-0000-0000-000000000001";
    internal static FolderPermissionAuthorities Authorities { get; } =
        new(Setup: "20000000-0000-0000-0000-000000000001", Runtime: "20000000-0000-0000-0000-000000000002",
            Denied: "20000000-0000-0000-0000-000000000003", Administrative: "20000000-0000-0000-0000-000000000004",
            Observer: "20000000-0000-0000-0000-000000000005");
    private readonly object gate = new();
    private readonly PermissionFixtureHttpServer server;
    private readonly Dictionary<FolderPermissionJournal, FolderPermissionWriter> writers = [];
    private readonly Dictionary<string, string> hostTokens = new()
    {
        [Authorities.Setup] = "setup",
        [Authorities.Runtime] = "runtime",
        [Authorities.Denied] = "denied",
        [Authorities.Administrative] = "administrative",
        [Authorities.Observer] = "observer"
    };
    private readonly FolderPermissionBorrowed[] borrowed;
    private readonly List<FolderPermissionResource> enrolled = [];
    private readonly Dictionary<string, FolderPermissionResource> resources = [];
    private readonly Dictionary<Guid, StoredDefinition> definitions = [];
    private readonly List<FolderPermissionSigned<FolderPermissionIngress>> ingress = [];
    private readonly List<FolderPermissionSigned<FolderPermissionCommit>> commits = [];
    private readonly List<FolderPermissionSigned<FolderPermissionDecision>> decisions = [];
    private readonly List<FolderPermissionSigned<FolderPermissionChange>> changes = [];
    private readonly HashSet<Guid> measured = [];
    private sealed record StoredDefinition(FolderPermissionRow Row, FolderPermissionValue Value, int Version);
    private sealed record Policy
    {
        public required string Subject { get; init; }
        public required string[] Actions { get; init; }
        public required string Environment { get; init; }
        public required string Path { get; init; }
        public required string Principal { get; init; }
    }
    private FolderPermissionRoot? root;
    private FolderPermissionIssued? issued;
    private Policy? policy, template, copy;
    private string revision = "policy-1", window = "";
    private string policyRevision = "policy-1", templateRevision = "policy-1", copyRevision = "";
    private int stage;
    private bool closed, closing, armed, sealedDispatch, assigned, copied;
    internal string Fault { get; }
    internal Uri Origin => server.Origin;
    internal FolderPermissionProfile Profile { get; }
    internal InfisicalFolderPermissionFixtureSource Source { get; }
    internal ConcurrentBag<byte[]> Copies { get; } = [];
    internal int Originals { get; private set; }
    internal int Opens { get; private set; }
    internal int Closes { get; private set; }
    internal int Remaining
    {
        get
        {
            lock (gate) return resources.Count + definitions.Count +
                (policy is null ? 0 : 1) + (template is null ? 0 : 1) + (copy is null ? 0 : 1);
        }
    }
    internal int Registrations => root is not null && !closed ? 1 : 0;
    internal bool BorrowedPreserved => borrowed.SequenceEqual(Borrowed());
    internal InfisicalFolderPermissionFixture(string fault = "")
    {
        Fault = fault; borrowed = Borrowed();
        foreach (var journal in Enum.GetValues<FolderPermissionJournal>())
            writers.Add(journal, new(journal, journal + "-writer"));
        Profile = new(Deployment: "controlled-folder", Epoch: "controlled-epoch", Revision: "controlled-v1",
            writers.Values.Select(w => w.Pin).ToArray());
        Source = new(this);
        server = new((method, uri, bearer, json, bytes) =>
        {
            lock (gate) return Handle(method, uri, bearer, json, bytes);
        }, Copies.Add);
    }
    internal FolderPermissionInput Input(FolderPermissionAction action) =>
        new(new(new("https://folder-source.invalid/"), Token: "coordinator-token", Identity: "folder-coordinator", 30),
            "folder-capability", Profile, action, 30);
    internal NativeEnvironment Environment(FolderPermissionAction action = FolderPermissionAction.Read)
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
                    folderPermission = Input(action)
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
        }, FolderPermissionContract.Options));
    }
    internal FolderPermissionRoot Root(string operation, FolderPermissionAction action, string boundary) =>
        new(Id: Guid.NewGuid().ToString("N"), Nonce: Guid.NewGuid().ToString("N"), Origin: Origin.AbsoluteUri, Organization,
            operation, Variant: FolderPermissionContract.Variant(operation, action), boundary, Scope: "local", Source: "folder-coordinator",
            FolderPermissionSourceKind.ControlledFixture, action, Authorities, Profile);
    private FolderPermissionSigned<T> Sign<T>(FolderPermissionJournal journal, string selectedWindow, T value) =>
        writers[journal].Sign(root!, selectedWindow, value);
    private FolderPermissionBorrowed[] Borrowed() => hostTokens.Select(p =>
        new FolderPermissionBorrowed(Kind: "host-token", Id: p.Key, Revision: FolderPermissionContract.Hash(p.Value))).ToArray();
    private void Enroll(string kind, string id)
    {
        FolderPermissionContract.Require(root is not null && !closed);
        var entry = new FolderPermissionResource(kind, id, Root: root!.Id, root.Nonce);
        FolderPermissionContract.Require(!enrolled.Any(e => e.Kind == kind && e.Id == id) &&
            !borrowed.Any(e => e.Kind == kind && e.Id == id));
        enrolled.Add(entry);
    }
    private void Create(string kind, string id)
    {
        FolderPermissionContract.Require(!closed);
        var entry = enrolled.Single(e => e.Kind == kind && e.Id == id);
        resources.Add(kind + "/" + id, entry);
    }
    private void Reserve(FolderPermissionRoot selected)
    {
        FolderPermissionContract.Require(root is null && selected.Origin == Origin.AbsoluteUri &&
            selected.Organization == Organization && selected.Authorities == Authorities &&
            FolderPermissionContract.Hash(selected.Profile) == FolderPermissionContract.Hash(Profile));
        root = selected; // collision failures still retain original-root recovery
        if (Fault == "collision") throw new NativeCaseFailureException("observer-unavailable");
        string project = Guid.NewGuid().ToString(), control = Guid.NewGuid().ToString(), copyProject = Guid.NewGuid().ToString();
        string slug = "folder" + selected.Id, copySlug = "copy" + selected.Id;
        var rows = new List<FolderPermissionRow>();
        var environments = new Dictionary<string, Guid>();
        foreach (string phase in new[] { "before", "after", "copy" })
            foreach (var probe in new[] { (FolderPermissionAction.Read, false), (FolderPermissionAction.Create, false),
                (FolderPermissionAction.Edit, false), (FolderPermissionAction.Delete, false), (FolderPermissionAction.Read, true) })
                foreach (var principal in new[] { Authorities.Runtime, Authorities.Setup, Authorities.Denied, Authorities.Administrative, Authorities.Observer })
                    foreach (string boundary in principal == Authorities.Runtime ? new[] { "selected", "project", "environment", "path" } : ["selected"])
                    {
                        bool outside = boundary == "project", copiedProject = phase == "copy";
                        string selectedProject = outside ? control : copiedProject ? copyProject : project;
                        string selectedEnvironment = boundary == "environment" ? "outside" : "witness";
                        string key = selectedProject + "/" + selectedEnvironment;
                        if (!environments.TryGetValue(key, out var envId)) environments.Add(key, envId = Guid.NewGuid());
                        rows.Add(new(Name: "f" + rows.Count, Project: selectedProject,
                            Slug: outside ? "outside" + selected.Id : copiedProject ? copySlug : slug,
                            Environment: boundary == "environment" ? "outside" : "witness", Path: boundary == "path" ? "/outside" : "/",
                            EnvironmentId: envId, Id: Guid.NewGuid(), Window: phase, principal, Control: boundary, probe.Item1, probe.Item2));
                    }
        if (Fault.StartsWith("list-principal-", StringComparison.Ordinal))
        {
            string selectedWindow = Fault["list-principal-".Length..];
            int index = rows.FindIndex(r => r.Window == selectedWindow && r.List &&
                r.Principal == Authorities.Runtime && r.Control == "project");
            rows[index] = rows[index] with { Principal = Authorities.Denied };
        }
        issued = new(project, slug, ControlProject: control, copyProject, copySlug, PolicyId: Guid.NewGuid().ToString(), PolicySlug: "role" + selected.Id,
            Membership: Guid.NewGuid().ToString(), TemplateId: Guid.NewGuid().ToString(), BaselineRevision: revision, rows.ToArray());
        foreach (string id in new[] { project, control, copyProject }) Enroll(kind: "project", id);
        foreach (var row in rows) Enroll(kind: "folder", id: row.Id.ToString());
        foreach (var envId in environments.Values) Enroll(kind: "environment", id: envId.ToString());
        Enroll(kind: "policy", id: issued.PolicyId); Enroll(kind: "template", id: issued.TemplateId);
        Enroll(kind: "membership", id: issued.Membership); Enroll(kind: "dispatch-work", selected.Id); Enroll(kind: "issuer-work", selected.Id);
        // Complete plan, including future copying and issuer work, precedes Open.
        if (!selected.Operation.Split('.').Last().StartsWith("Create", StringComparison.Ordinal))
        {
            string baseline = (((int)selected.Action + 1) % 4) switch
            {
                0 => "read",
                1 => "create",
                2 => "edit",
                3 => "delete",
                _ => "delete"
            };
            policy = new()
            {
                Subject = "secret-folders",
                Actions = [baseline],
                Environment = "witness",
                Path = "/",
                Principal = Authorities.Runtime
            };
            if (selected.Operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal)) template = policy;
        }
        assigned = !selected.Operation.EndsWith(".CreateProjectRole", StringComparison.Ordinal);
    }
    internal FolderPermissionPacket Step(FolderPermissionRoot selected, FolderPermissionStep step, string? capability)
    {
        lock (gate)
        {
            if (step == FolderPermissionStep.Reserve)
            {
                FolderPermissionContract.Require(capability == "folder-capability");
                Reserve(selected);
            }
            FolderPermissionContract.Require(root is not null && FolderPermissionContract.Hash(root) == FolderPermissionContract.Hash(selected) &&
                !closed && (step == FolderPermissionStep.Close || stage == (int)step));
            if (step != FolderPermissionStep.Close) stage++;
            switch (step)
            {
                case FolderPermissionStep.Open:
                    Opens++;
                    foreach (var entry in enrolled.Where(e => e.Kind != "folder" &&
                        (e.Kind != "policy" || policy is not null) && (e.Kind != "template" || template is not null) &&
                        e.Id != issued!.CopyProject))
                    {
                        Create(entry.Kind, entry.Id);
                        if (Fault == "partial-open") throw new NativeCaseFailureException("observer-unavailable");
                    }
                    foreach (var row in issued!.Rows.Where(r => r.Window != "copy" || r.Control == "project"))
                        Bootstrap(row);
                    if (Fault == "lost-open") throw new NativeCaseFailureException("observer-unavailable");
                    break;
                case FolderPermissionStep.Before: window = "before"; ClearActions(); break;
                case FolderPermissionStep.After: window = "after"; ClearActions(); break;
                case FolderPermissionStep.Arm: window = ""; armed = true; break;
                case FolderPermissionStep.Settle: sealedDispatch = true; break;
                case FolderPermissionStep.ObserveBefore:
                case FolderPermissionStep.ObserveAfter: window = ""; break;
                case FolderPermissionStep.Close:
                    Closes++; closed = closing = sealedDispatch = true; armed = false; window = "";
                    foreach (var entry in resources.Values.ToArray())
                        if (Fault != "cleanup" || entry.Kind != "folder") resources.Remove(entry.Kind + "/" + entry.Id);
                    if (Fault != "cleanup") definitions.Clear();
                    if (Fault == "borrowed-change") hostTokens[Authorities.Runtime] = "changed";
                    if (Fault != "policy-cleanup") policy = template = copy = null;
                    break;
            }
            bool observe = step is FolderPermissionStep.ObserveBefore or FolderPermissionStep.ObserveAfter;
            string selectedWindow = step == FolderPermissionStep.Settle ? "original" : "after";
            var owner = new FolderPermissionOwner(step, CollisionChecked: true, PreEnrolled: true, Exclusive: true,
                Terminal: step is FolderPermissionStep.Settle or FolderPermissionStep.Close, Pending: 0, Registrations: closed ? 0 : 1,
                step == FolderPermissionStep.Open ? issued : null, Enrolled: enrolled.ToArray(), Remaining: resources.Values.ToArray(), Borrowed());
            var packet = new FolderPermissionPacket(Sign(FolderPermissionJournal.Ownership, step.ToString(), owner),
                observe ? ingress.Where(i => i.Payload.Header.Window == (step == FolderPermissionStep.ObserveBefore ? "before" : "after")).ToArray() :
                    step == FolderPermissionStep.Settle ? ingress.Where(i => i.Payload.Header.Window == "original").ToArray() : [],
                step is FolderPermissionStep.Settle or FolderPermissionStep.ObserveAfter ?
                    commits.Where(c => c.Payload.Header.Window == selectedWindow).ToArray() : [],
                observe ? decisions.ToArray() : [], observe ? changes.ToArray() : [],
                Sign(FolderPermissionJournal.Policy, step.ToString(), PolicyInventory()),
                Sign(FolderPermissionJournal.Resources, step.ToString(), definitions.Values.Select(State).OrderBy(s => s.Folder).ToArray()),
                []);
            return packet with
            {
                Seals = new[] { FolderPermissionJournal.Ingress, FolderPermissionJournal.Policy,
                    FolderPermissionJournal.Resources, FolderPermissionJournal.Issuance }.Select(j =>
                {
                    var content = FolderPermissionContract.Contents(packet, j);
                    return Sign(j, step.ToString(), new FolderPermissionSeal(content.Hash, content.Headers.Length, Terminal: true, 0));
                }).ToArray()
            };
        }
    }
    private void Bootstrap(FolderPermissionRow row)
    {
        if (row.Action == FolderPermissionAction.Create) return;
        Create(kind: "folder", id: row.Id.ToString());
        definitions.Add(row.Id, new(row, new(row.Id, row.EnvironmentId, row.Name, Description: "baseline",
            Path: row.Path.TrimEnd('/') + "/" + row.Name), 1));
    }
    private void ClearActions() { decisions.Clear(); changes.Clear(); measured.Clear(); }
    internal async Task SealAndDrainAsync()
    {
        lock (gate) { closing = true; sealedDispatch = true; armed = false; }
        await DrainAsync();
    }
    private (int, object) Handle(string method, Uri uri, string bearer, JsonElement body, byte[] bytes)
    {
        if (root is null || issued is null || closed || closing) return (403, new { });
        string principal = hostTokens.SingleOrDefault(p => p.Value == bearer).Key ?? "unknown";
        if (uri.AbsolutePath.StartsWith("/api/v2/folders", StringComparison.Ordinal))
            return Folders(method, uri, principal, bearer, body, bytes);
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
                FolderPermissionContract.RawHash(intent), null, bootstrap: false, allowed: true, "after");
            }
            finally { CryptographicOperations.ZeroMemory(intent); }
            commits.Add(Sign(FolderPermissionJournal.Policy, "after", new FolderPermissionCommit(request, Resource: issued.Membership,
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
        string requestId = Guid.NewGuid().ToString("N"), intentHash = FolderPermissionContract.RawHash(bytes);
        if (!role && !isTemplate)
        {
            byte[] intent = JsonSerializer.SerializeToUtf8Bytes(new object?[]
                { issued.Slug, issued.Membership, create ? null : issued.PolicyId, body });
            try { intentHash = FolderPermissionContract.RawHash(intent); }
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
            commits.Add(Sign(FolderPermissionJournal.Policy, "original", new FolderPermissionCommit(Request: requestId,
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
        Ingress(request, principal, bearer, method: "POST", path: "/api/v1/projects", bytes, FolderPermissionContract.RawHash(bytes),
            null, bootstrap: false, allowed: true, "after");
        commits.Add(Sign(FolderPermissionJournal.Policy, "after", new FolderPermissionCommit(request, Resource: issued.CopyProject,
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
        string intent, Guid? folder, bool bootstrap, bool allowed, string selectedWindow) =>
        ingress.Add(Sign(FolderPermissionJournal.Ingress, selectedWindow, new FolderPermissionIngress(request,
            principal, TokenHash: FolderPermissionContract.Hash(bearer), method, path, BodyHash: FolderPermissionContract.RawHash(body),
            IntentHash: intent, folder, bootstrap, Authorized: allowed)));
    private (int, object) Folders(string method, Uri uri, string principal, string bearer, JsonElement body, byte[] bytes)
    {
        if (window is not ("before" or "after") || principal == "unknown") return (403, new { });
        bool list = method == "GET" && uri.AbsolutePath == "/api/v2/folders";
        FolderPermissionRow? row;
        if (list)
        {
            var query = uri.Query.TrimStart('?').Split('&').Select(s => s.Split('=', 2))
                .ToDictionary(keySelector: s => s[0], elementSelector: s => Uri.UnescapeDataString(s[1]));
            row = issued!.Rows.SingleOrDefault(r => r.List && r.Principal == principal &&
                r.Project == query["projectId"] && r.Environment == query["environment"] && r.Path == query["path"] &&
                r.Window == (window == "after" && copied ? "copy" : window));
        }
        else if (method == "POST")
            row = issued!.Rows.SingleOrDefault(r => r.Name == body.GetProperty("name").GetString() &&
                r.Project == body.GetProperty("projectId").GetString() && r.Environment == body.GetProperty("environment").GetString() &&
                r.Path == body.GetProperty("path").GetString());
        else
            row = issued!.Rows.SingleOrDefault(r => r.Id.ToString() == Uri.UnescapeDataString(uri.Segments.Last()));
        if (row is null || !resources.ContainsKey("environment/" + row.EnvironmentId) ||
            !resources.ContainsKey("project/" + row.Project)) return (404, new { });
        if (method is "PATCH" or "DELETE" && (body.GetProperty("projectId").GetString() != row.Project ||
            body.GetProperty("environment").GetString() != row.Environment || body.GetProperty("path").GetString() != row.Path))
            return (403, new { });
        var action = method switch
        {
            "GET" => FolderPermissionAction.Read,
            "PATCH" => FolderPermissionAction.Edit,
            "DELETE" => FolderPermissionAction.Delete,
            _ => FolderPermissionAction.Create
        };
        if (!measured.Add(row.Id) || row.Action != action || row.List != list) return (409, new { });
        var effective = row.Project == issued!.CopyProject ? copy : policy;
        string wire = method switch { "GET" => "read", "POST" => "create", "PATCH" => "edit", _ => "delete" };
        bool allowed = principal == Authorities.Setup || principal == Authorities.Observer || effective is not null && principal == effective.Principal &&
            assigned && (row.Project == issued.Project || row.Project == issued.CopyProject) &&
            effective.Subject == "secret-folders" && effective.Environment == row.Environment && effective.Path == row.Path &&
            effective.Actions.Contains(wire);
        if (Fault == "action-leak" && revision == "policy-2" && principal == Authorities.Runtime) allowed = true;
        if (Fault == "scope-leak" && revision == "policy-2" && principal == Authorities.Runtime &&
            effective is not null && effective.Actions.Contains(wire)) allowed = true;
        string actor = Fault == "wrong-principal" && allowed && principal == Authorities.Runtime ? Authorities.Observer : principal;
        string request = Guid.NewGuid().ToString("N");
        Ingress(request, principal: actor, bearer, method, path: uri.AbsolutePath, bytes, "", row.Id, bootstrap: false, allowed, window);
        decisions.Add(Sign(FolderPermissionJournal.Policy, window, new FolderPermissionDecision(request, Principal: actor,
            TokenHash: FolderPermissionContract.Hash(bearer), row.Project, row.Id, revision, action, allowed)));
        var previous = State(row.Id);
        object result = new { };
        if (allowed)
        {
            switch (action)
            {
                case FolderPermissionAction.Read:
                    if (list)
                    {
                        object[] items = definitions.Values.Where(v => v.Row.Project == row.Project &&
                            v.Row.Environment == row.Environment && v.Row.Path == row.Path).Select(v => Folder(v, row)).ToArray();
                        if (Fault == "incomplete-list") items = items.Skip(1).ToArray();
                        if (Fault == "duplicate-list") items = items.Concat(items.Take(1)).ToArray();
                        result = new { folders = items };
                    }
                    else result = new { folder = Folder(definitions[row.Id], row) };
                    break;
                case FolderPermissionAction.Create:
                    Create(kind: "folder", id: row.Id.ToString());
                    definitions.Add(row.Id, new(row, new(row.Id, row.EnvironmentId,
                        body.GetProperty("name").GetString()!, Description: body.GetProperty("description").GetString(),
                        Path: row.Path.TrimEnd('/') + "/" + body.GetProperty("name").GetString()), 1));
                    result = new { folder = Folder(definitions[row.Id], row) }; break;
                case FolderPermissionAction.Edit:
                    var old = definitions[row.Id];
                    definitions[row.Id] = old with
                    {
                        Value = old.Value with
                        { Name = body.GetProperty("name").GetString()!, Description = body.GetProperty("description").GetString() },
                        Version = old.Version + 1
                    };
                    result = new { folder = Folder(definitions[row.Id], row) }; break;
                case FolderPermissionAction.Delete:
                    result = new { folder = Folder(definitions[row.Id], row) };
                    definitions.Remove(row.Id); resources.Remove("folder/" + row.Id); break;
            }
            if (Fault == "wrong-folder" && !list)
                result = new { folder = Folder(definitions.Values.First(v => v.Row.Id != row.Id), row) };
        }
        changes.Add(Sign(FolderPermissionJournal.Resources, window, new FolderPermissionChange(request, Before: previous, After: State(row.Id))));
        return (allowed ? 200 : 403, result);
    }
    private static Policy ParsePolicy(JsonElement permissions, string principal)
    {
        FolderPermissionContract.Require(permissions.GetArrayLength() == 1);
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
        FolderPermissionContract.Hash(new[] { p.Subject, p.Actions[0], p.Environment, p.Path }) : "partial";
    private FolderPermissionPolicyState[] PolicyInventory()
    {
        var result = new List<FolderPermissionPolicyState>();
        if (policy is not null && resources.ContainsKey("project/" + issued!.Project))
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        if (template is not null && (resources.ContainsKey("template/" + issued!.TemplateId) || closed && Fault == "policy-cleanup"))
            result.Add(new(Resource: issued!.TemplateId, template.Principal, issued.Project, Revision: templateRevision, PolicyHash: PolicyHash(template)));
        if (copy is not null) result.Add(new(Resource: issued!.CopyProject, copy.Principal, Project: issued.CopyProject, Revision: copyRevision, PolicyHash: PolicyHash(copy)));
        if (closed && Fault == "policy-cleanup" && policy is not null)
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        return result.OrderBy(p => p.Resource).ToArray();
    }
    private FolderPermissionState State(Guid id) => definitions.TryGetValue(id, out var value) ? State(value) : new(id, Exists: false, 0, null);
    private static FolderPermissionState State(StoredDefinition value) => new(value.Row.Id, Exists: true, value.Version, value.Value);
    private static JsonObject Folder(StoredDefinition value, FolderPermissionRow request)
    {
        var folder = new JsonObject
        {
            ["id"] = value.Value.Id,
            ["envId"] = value.Value.EnvironmentId,
            ["name"] = value.Value.Name,
            ["description"] = value.Value.Description,
            ["version"] = value.Version,
            ["createdAt"] = "2026-01-01T00:00:00Z",
            ["updatedAt"] = "2026-01-01T00:00:00Z"
        };
        if (request.List) folder["relativePath"] = value.Value.Path;
        else if (request.Action != FolderPermissionAction.Delete)
        {
            folder["path"] = value.Value.Path;
            if (request.Action == FolderPermissionAction.Read)
            {
                folder["projectId"] = value.Row.Project;
                folder["environment"] = new JsonObject
                {
                    ["envId"] = value.Value.EnvironmentId,
                    ["envName"] = value.Row.Environment == "witness" ? "Witness" : "Outside",
                    ["envSlug"] = value.Row.Environment
                };
            }
        }
        return folder;
    }
    internal Task DrainAsync() => server.DrainAsync();
    public async ValueTask DisposeAsync()
    {
        try { await server.DisposeAsync(); }
        finally
        {
            Source.Dispose(); foreach (var writer in writers.Values) writer.Dispose();
        }
    }
}
