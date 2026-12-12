using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Independent controlled HTTP provider: actual SDK wire bodies select persisted
// policy. Authorization/storage never call the effect oracle. Setup-known owned
// coordinates do not confer read. All five host identities authenticate at ingress.
internal sealed class InfisicalImportPermissionFixture : IAsyncDisposable
{
    internal const string Organization = "10000000-0000-0000-0000-000000000001";
    internal static ImportPermissionAuthorities Authorities { get; } =
        new(Setup: "20000000-0000-0000-0000-000000000001", Runtime: "20000000-0000-0000-0000-000000000002",
            Denied: "20000000-0000-0000-0000-000000000003", Administrative: "20000000-0000-0000-0000-000000000004",
            Observer: "20000000-0000-0000-0000-000000000005");
    private readonly object gate = new();
    private readonly PermissionFixtureHttpServer server;
    private readonly Dictionary<ImportPermissionJournal, ImportPermissionWriter> writers = [];
    private readonly Dictionary<string, string> hostTokens = new()
    {
        [Authorities.Setup] = "setup",
        [Authorities.Runtime] = "runtime",
        [Authorities.Denied] = "denied",
        [Authorities.Administrative] = "administrative",
        [Authorities.Observer] = "observer"
    };
    private readonly ImportPermissionBorrowed[] borrowed;
    private readonly Dictionary<Guid, ImportPermissionValue> borrowedImports = [];
    private readonly Dictionary<Guid, byte[]> borrowedSources = [];
    private readonly Dictionary<Guid, ImportPermissionReceiver> borrowedReceivers = [];
    private readonly List<ImportPermissionResource> enrolled = [];
    private readonly Dictionary<string, ImportPermissionResource> resources = [];
    private readonly Dictionary<Guid, StoredDefinition> definitions = [];
    private readonly Dictionary<string, byte[]> sourceMaterial = [];
    private readonly List<ImportPermissionSourceState> sources = [];
    private readonly List<ImportPermissionReceiver> receivers = [];
    private readonly List<ImportPermissionSigned<ImportPermissionIngress>> ingress = [];
    private readonly List<ImportPermissionSigned<ImportPermissionCommit>> commits = [];
    private readonly List<ImportPermissionSigned<ImportPermissionDecision>> decisions = [];
    private readonly List<ImportPermissionSigned<ImportPermissionChange>> changes = [];
    private readonly HashSet<Guid> measured = [];
    private sealed record StoredDefinition(ImportPermissionRow Row, ImportPermissionValue Value, int Version);
    private sealed record Policy
    {
        public required string Subject { get; init; }
        public required string[] Actions { get; init; }
        public required string Environment { get; init; }
        public required string Path { get; init; }
        public required string Principal { get; init; }
    }
    private ImportPermissionRoot? root;
    private ImportPermissionIssued? issued;
    private Policy? policy, template, copy;
    private string revision = "policy-1", window = "";
    private string policyRevision = "policy-1", templateRevision = "policy-1", copyRevision = "";
    private int stage;
    private bool closed, closing, armed, sealedDispatch, assigned, copied;
    internal string Fault { get; }
    internal Uri Origin => server.Origin;
    internal ImportPermissionProfile Profile { get; }
    internal InfisicalImportPermissionFixtureSource Source { get; }
    internal ConcurrentBag<byte[]> Copies { get; } = [];
    internal int Originals { get; private set; }
    internal int Opens { get; private set; }
    internal int Closes { get; private set; }
    internal int Remaining
    {
        get
        {
            lock (gate) return resources.Count + definitions.Count + sourceMaterial.Count + receivers.Count +
                (policy is null ? 0 : 1) + (template is null ? 0 : 1) + (copy is null ? 0 : 1);
        }
    }
    internal int Registrations => root is not null && !closed ? 1 : 0;
    internal bool BorrowedPreserved => borrowed.SequenceEqual(Borrowed());
    internal InfisicalImportPermissionFixture(string fault = "")
    {
        Fault = fault;
        var borrowedId = Guid.NewGuid(); var borrowedFolder = Guid.NewGuid(); var borrowedSource = Guid.NewGuid();
        borrowedImports.Add(borrowedId, new(Id: borrowedId, FolderId: borrowedFolder, SourceEnvironment: "borrowed", SourcePath: "/borrowed", SourceProject: Organization,
            99, Replication: false, ReplicationSuccess: false, "idle", null));
        borrowedReceivers.Add(borrowedFolder, new(borrowedFolder, Project: Organization, Environment: "borrowed", Path: "/borrowed"));
        borrowedSources.Add(borrowedSource, Encoding.UTF8.GetBytes("host-owned-borrowed-source"));
        borrowed = Borrowed();
        foreach (var journal in Enum.GetValues<ImportPermissionJournal>())
            writers.Add(journal, new(journal, journal + "-writer"));
        Profile = new(Deployment: "controlled-import", Epoch: "controlled-epoch", Revision: "controlled-v1",
            writers.Values.Select(w => w.Pin).ToArray());
        Source = new(this);
        server = new((method, uri, bearer, json, bytes) =>
        {
            lock (gate) return Handle(method, uri, bearer, json, bytes);
        }, Copies.Add);
    }
    internal ImportPermissionInput Input(ImportPermissionAction action) =>
        new(new(new("https://import-source.invalid/"), Token: "coordinator-token", Identity: "import-coordinator", 30),
            "import-capability", Profile, action, 30);
    internal NativeEnvironment Environment(ImportPermissionAction action = ImportPermissionAction.Read)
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
                    importPermission = Input(action)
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
        }, ImportPermissionContract.Options));
    }
    internal ImportPermissionRoot Root(string operation, ImportPermissionAction action, string boundary) =>
        new(Id: Guid.NewGuid().ToString("N"), Nonce: Guid.NewGuid().ToString("N"), Origin: Origin.AbsoluteUri, Organization,
            operation, Variant: ImportPermissionContract.Variant(operation, action), boundary, Scope: "local", Source: "import-coordinator",
            ImportPermissionSourceKind.ControlledFixture, action, Authorities, Profile);
    private ImportPermissionSigned<T> Sign<T>(ImportPermissionJournal journal, string selectedWindow, T value) =>
        writers[journal].Sign(root!, selectedWindow, value);
    private ImportPermissionBorrowed[] Borrowed() => hostTokens.Select(p =>
        new ImportPermissionBorrowed(Kind: "host-token", Id: p.Key, Revision: ImportPermissionContract.Hash(p.Value)))
        .Concat(borrowedImports.Select(p => new ImportPermissionBorrowed(Kind: "import", Id: p.Key.ToString(), Revision: ImportPermissionContract.Hash(p.Value))))
        .Concat(borrowedSources.Select(p => new ImportPermissionBorrowed(Kind: "source", Id: p.Key.ToString(), Revision: ImportPermissionContract.RawHash(p.Value))))
        .Concat(borrowedReceivers.Select(p => new ImportPermissionBorrowed(Kind: "receiver", Id: p.Key.ToString(), Revision: ImportPermissionContract.Hash(p.Value))))
        .ToArray();
    private void Enroll(string kind, string id)
    {
        ImportPermissionContract.Require(root is not null && !closed);
        var entry = new ImportPermissionResource(kind, id, Root: root!.Id, root.Nonce);
        ImportPermissionContract.Require(!enrolled.Any(e => e.Kind == kind && e.Id == id) &&
            !borrowed.Any(e => e.Kind == kind && e.Id == id));
        enrolled.Add(entry);
    }
    private void Create(string kind, string id)
    {
        ImportPermissionContract.Require(!closed);
        var entry = enrolled.Single(e => e.Kind == kind && e.Id == id);
        resources.Add(kind + "/" + id, entry);
    }
    private void Reserve(ImportPermissionRoot selected)
    {
        ImportPermissionContract.Require(root is null && selected.Origin == Origin.AbsoluteUri &&
            selected.Organization == Organization && selected.Authorities == Authorities &&
            ImportPermissionContract.Hash(selected.Profile) == ImportPermissionContract.Hash(Profile));
        root = selected; // collision failures still retain original-root recovery
        if (Fault == "collision") throw new NativeCaseFailureException("observer-unavailable");
        string project = Guid.NewGuid().ToString(), control = Guid.NewGuid().ToString(), copyProject = Guid.NewGuid().ToString();
        string slug = "folder" + selected.Id, copySlug = "copy" + selected.Id;
        var rows = new List<ImportPermissionRow>();
        var environments = new Dictionary<string, Guid>();
        var folders = new Dictionary<string, Guid>();
        foreach (string phase in new[] { "before", "after", "copy" })
            foreach (var probe in new[] { (ImportPermissionAction.Read, false), (ImportPermissionAction.Create, false),
                (ImportPermissionAction.Edit, false), (ImportPermissionAction.Delete, false), (ImportPermissionAction.Read, true) })
                foreach (var principal in new[] { Authorities.Runtime, Authorities.Setup, Authorities.Denied, Authorities.Administrative, Authorities.Observer })
                    foreach (string boundary in principal == Authorities.Runtime ? new[] { "selected", "project", "environment", "path" } : ["selected"])
                    {
                        bool outside = boundary == "project", copiedProject = phase == "copy";
                        string selectedProject = outside ? control : copiedProject ? copyProject : project;
                        string selectedEnvironment = boundary == "environment" ? "outside" : "witness";
                        string key = selectedProject + "/" + selectedEnvironment;
                        if (!environments.TryGetValue(key, out var envId)) environments.Add(key, envId = Guid.NewGuid());
                        string receiverKey = key + (boundary == "path" ? "/outside" : "/");
                        if (!folders.TryGetValue(receiverKey, out var folderId)) folders.Add(receiverKey, folderId = Guid.NewGuid());
                        rows.Add(new(Name: "i" + rows.Count, Project: selectedProject,
                            Slug: outside ? "outside" + selected.Id : copiedProject ? copySlug : slug,
                            Environment: boundary == "environment" ? "outside" : "witness", Path: boundary == "path" ? "/outside" : "/",
                            EnvironmentId: envId, Id: Guid.NewGuid(), Window: phase, principal, Control: boundary, probe.Item1, probe.Item2, folderId,
                            SourceFolderId: Guid.NewGuid(), ChangedSourceFolderId: Guid.NewGuid()));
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
        foreach (var row in rows)
        {
            Enroll(kind: "import", id: row.Id.ToString());
            Enroll(kind: "source", id: row.Id + ":a"); Enroll(kind: "source", id: row.Id + ":b");
            Enroll(kind: "source-folder", id: row.SourceFolderId.ToString()); Enroll(kind: "source-folder", id: row.ChangedSourceFolderId.ToString());
        }
        foreach (var folder in folders.Values) Enroll(kind: "receiver", id: folder.ToString());
        foreach (string principal in Authorities.All) Enroll(kind: "credential-use", id: principal);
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
                Subject = "secret-imports",
                Actions = [baseline],
                Environment = "witness",
                Path = "/",
                Principal = Authorities.Runtime
            };
            if (selected.Operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal)) template = policy;
        }
        assigned = !selected.Operation.EndsWith(".CreateProjectRole", StringComparison.Ordinal);
    }
    internal ImportPermissionPacket Step(ImportPermissionRoot selected, ImportPermissionStep step, string? capability)
    {
        lock (gate)
        {
            if (step == ImportPermissionStep.Reserve)
            {
                ImportPermissionContract.Require(capability == "import-capability");
                Reserve(selected);
            }
            ImportPermissionContract.Require(root is not null && ImportPermissionContract.Hash(root) == ImportPermissionContract.Hash(selected) &&
                !closed && (step == ImportPermissionStep.Close || stage == (int)step));
            if (step != ImportPermissionStep.Close) stage++;
            switch (step)
            {
                case ImportPermissionStep.Open:
                    Opens++;
                    foreach (var entry in enrolled.Where(e => e.Kind is not ("import" or "source" or "source-folder" or "receiver") &&
                        (e.Kind != "policy" || policy is not null) && (e.Kind != "template" || template is not null) &&
                        e.Id != issued!.CopyProject))
                    {
                        Create(entry.Kind, entry.Id);
                        if (Fault == "partial-open") throw new NativeCaseFailureException("observer-unavailable");
                    }
                    foreach (var row in issued!.Rows)
                    {
                        if (!receivers.Any(r => r.FolderId == row.FolderId))
                        {
                            Create(kind: "receiver", id: row.FolderId.ToString());
                            receivers.Add(new(row.FolderId, row.Project, row.Environment, row.Path));
                        }
                        foreach (bool changed in new[] { false, true })
                        {
                            Create(kind: "source", id: row.Id + (changed ? ":b" : ":a"));
                            Create(kind: "source-folder", id: (changed ? row.ChangedSourceFolderId : row.SourceFolderId).ToString());
                            byte[] material = Encoding.UTF8.GetBytes(root!.Nonce + ":" + row.Id + ":" + (changed ? "source-b" : "source-a"));
                            Copies.Add(material);
                            sourceMaterial.Add(ImportPermissionContract.SourcePath(row, changed), material);
                            sources.Add(new(changed ? row.ChangedSourceFolderId : row.SourceFolderId, row.Project,
                                Environment: changed ? "source-b" : "source-a", Path: ImportPermissionContract.SourcePath(row, changed),
                                Key: "IMPORTED", MaterialHash: ImportPermissionContract.RawHash(material), Root: root!.Id, root.Nonce));
                        }
                        if (row.Window != "copy" || row.Control == "project") Bootstrap(row);
                    }
                    if (Fault == "lost-open") throw new NativeCaseFailureException("observer-unavailable");
                    break;
                case ImportPermissionStep.Before: window = "before"; ClearActions(); break;
                case ImportPermissionStep.After: window = "after"; ClearActions(); break;
                case ImportPermissionStep.Arm: window = ""; armed = true; break;
                case ImportPermissionStep.Settle: sealedDispatch = true; break;
                case ImportPermissionStep.ObserveBefore:
                case ImportPermissionStep.ObserveAfter: window = ""; break;
                case ImportPermissionStep.Close:
                    Closes++; closed = closing = sealedDispatch = true; armed = false; window = "";
                    foreach (var entry in resources.Values.ToArray())
                        if (Fault != "cleanup" || entry.Kind != "import") resources.Remove(entry.Kind + "/" + entry.Id);
                    if (Fault != "cleanup") definitions.Clear();
                    foreach (var material in sourceMaterial.Values) CryptographicOperations.ZeroMemory(material);
                    if (Fault != "source-cleanup") { sourceMaterial.Clear(); sources.Clear(); }
                    if (Fault != "receiver-cleanup") receivers.Clear();
                    if (Fault == "borrowed-change") hostTokens[Authorities.Runtime] = "changed";
                    if (Fault != "policy-cleanup") policy = template = copy = null;
                    break;
            }
            bool observe = step is ImportPermissionStep.ObserveBefore or ImportPermissionStep.ObserveAfter;
            string selectedWindow = step == ImportPermissionStep.Settle ? "original" : "after";
            var owner = new ImportPermissionOwner(step, CollisionChecked: true, PreEnrolled: true, Exclusive: true,
                Terminal: step is ImportPermissionStep.Settle or ImportPermissionStep.Close, Pending: 0, Registrations: closed ? 0 : 1,
                step == ImportPermissionStep.Open ? issued : null, Enrolled: enrolled.ToArray(), Remaining: resources.Values.ToArray(), Borrowed());
            var packet = new ImportPermissionPacket(Sign(ImportPermissionJournal.Ownership, step.ToString(), owner),
                observe ? ingress.Where(i => i.Payload.Header.Window == (step == ImportPermissionStep.ObserveBefore ? "before" : "after")).ToArray() :
                    step == ImportPermissionStep.Settle ? ingress.Where(i => i.Payload.Header.Window == "original").ToArray() : [],
                step is ImportPermissionStep.Settle or ImportPermissionStep.ObserveAfter ?
                    commits.Where(c => c.Payload.Header.Window == selectedWindow).ToArray() : [],
                observe ? decisions.ToArray() : [], observe ? changes.ToArray() : [],
                Sign(ImportPermissionJournal.Policy, step.ToString(), PolicyInventory()),
                Sign(ImportPermissionJournal.Resources, step.ToString(), definitions.Values.Select(State).OrderBy(s => s.Folder).ToArray()),
                Sign(ImportPermissionJournal.Resources, step.ToString(), Fault == "incomplete-source-inventory" && step == ImportPermissionStep.Open ?
                    sources.Skip(1).OrderBy(s => s.Path).ToArray() : Fault == "duplicate-source-inventory" && step == ImportPermissionStep.Open ?
                    sources.Concat(sources.Take(1)).OrderBy(s => s.Path).ToArray() : sources.OrderBy(s => s.Path).ToArray()),
                Sign(ImportPermissionJournal.Resources, step.ToString(), receivers.OrderBy(r => r.FolderId).ToArray()),
                []);
            return packet with
            {
                Seals = new[] { ImportPermissionJournal.Ingress, ImportPermissionJournal.Policy,
                    ImportPermissionJournal.Resources, ImportPermissionJournal.Issuance }.Select(j =>
                {
                    var content = ImportPermissionContract.Contents(packet, j);
                    return Sign(j, step.ToString(), new ImportPermissionSeal(content.Hash, content.Headers.Length, Terminal: true, 0));
                }).ToArray()
            };
        }
    }
    private void Bootstrap(ImportPermissionRow row)
    {
        if (row.Action == ImportPermissionAction.Create) return;
        Create(kind: "import", id: row.Id.ToString());
        definitions.Add(row.Id, new(row, new(row.Id, row.FolderId, SourceEnvironment: "source-a", SourcePath: ImportPermissionContract.SourcePath(row, changed: false),
            SourceProject: row.Project, 1, Replication: false, ReplicationSuccess: false, "idle", null), 1));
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
        if (method == "GET" && uri.AbsolutePath == "/api/v4/secrets/IMPORTED") return DeliveredSecret(principal, uri);
        if (method == "GET" && uri.AbsolutePath == "/api/v4/secrets")
        {
            var query = Query(uri);
            if (principal != Authorities.Observer || query["includeImports"] != "false" ||
                query["viewSecretValue"] != "false" || query["recursive"] != "false") return (403, new { });
            if (!receivers.Any(r => r.Project == query["projectId"] && r.Environment == query["environment"] &&
                r.Path == query["secretPath"])) return (404, new { });
            return (200, new
            {
                secrets = sources.Where(s => s.Project == query["projectId"] &&
                    s.Environment == query["environment"] && s.Path == query["secretPath"]).Select(s =>
                    new
                    {
                        secretKey = s.Key,
                        workspace = s.Project,
                        environment = s.Environment,
                        secretPath = s.Path,
                        type = "shared",
                        version = 1
                    }).ToArray()
            });
        }
        if (uri.AbsolutePath == "/api/v2/secret-imports/secrets") return ImportedSecrets(principal, uri);
        if (uri.AbsolutePath.StartsWith("/api/v2/secret-imports", StringComparison.Ordinal))
            return Imports(method, uri, principal, bearer, body, bytes);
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
                ImportPermissionContract.RawHash(intent), null, bootstrap: false, allowed: true, "after");
            }
            finally { CryptographicOperations.ZeroMemory(intent); }
            commits.Add(Sign(ImportPermissionJournal.Policy, "after", new ImportPermissionCommit(request, Resource: issued.Membership,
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
        string requestId = Guid.NewGuid().ToString("N"), intentHash = ImportPermissionContract.RawHash(bytes);
        if (!role && !isTemplate)
        {
            byte[] intent = JsonSerializer.SerializeToUtf8Bytes(new object?[]
                { issued.Slug, issued.Membership, create ? null : issued.PolicyId, body });
            try { intentHash = ImportPermissionContract.RawHash(intent); }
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
            commits.Add(Sign(ImportPermissionJournal.Policy, "original", new ImportPermissionCommit(Request: requestId,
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
        Ingress(request, principal, bearer, method: "POST", path: "/api/v1/projects", bytes, ImportPermissionContract.RawHash(bytes),
            null, bootstrap: false, allowed: true, "after");
        commits.Add(Sign(ImportPermissionJournal.Policy, "after", new ImportPermissionCommit(request, Resource: issued.CopyProject,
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
        ingress.Add(Sign(ImportPermissionJournal.Ingress, selectedWindow, new ImportPermissionIngress(request,
            principal, TokenHash: ImportPermissionContract.Hash(bearer), method, path, BodyHash: ImportPermissionContract.RawHash(body),
            IntentHash: intent, folder, bootstrap, Authorized: allowed)));
    private (int, object) Imports(string method, Uri uri, string principal, string bearer, JsonElement body, byte[] bytes)
    {
        if (window is not ("before" or "after") || principal == "unknown") return (403, new { });
        bool list = method == "GET" && uri.AbsolutePath == "/api/v2/secret-imports";
        ImportPermissionRow? row;
        if (list)
        {
            var query = Query(uri);
            row = issued!.Rows.SingleOrDefault(r => r.List && r.Principal == principal &&
                r.Project == query["projectId"] && r.Environment == query["environment"] && r.Path == query["path"] &&
                r.Window == (window == "after" && copied ? "copy" : window));
        }
        else if (method == "POST")
            row = issued!.Rows.SingleOrDefault(r => ImportPermissionContract.SourcePath(r, changed: true) == body.GetProperty("import").GetProperty("path").GetString() &&
                r.Project == body.GetProperty("projectId").GetString() && r.Environment == body.GetProperty("environment").GetString() &&
                r.Path == body.GetProperty("path").GetString());
        else row = issued!.Rows.SingleOrDefault(r => r.Id.ToString() == Uri.UnescapeDataString(uri.Segments.Last()));
        if (row is null || !resources.ContainsKey("environment/" + row.EnvironmentId) ||
            !resources.ContainsKey("project/" + row.Project) || !receivers.Any(r => r.FolderId == row.FolderId)) return (404, new { });
        if (method is "PATCH" or "DELETE" && (body.GetProperty("projectId").GetString() != row.Project ||
            body.GetProperty("environment").GetString() != row.Environment || body.GetProperty("path").GetString() != row.Path)) return (403, new { });
        var action = method switch
        {
            "GET" => ImportPermissionAction.Read,
            "PATCH" => ImportPermissionAction.Edit,
            "DELETE" => ImportPermissionAction.Delete,
            _ => ImportPermissionAction.Create
        };
        if (!measured.Add(row.Id) || row.Action != action || row.List != list) return (409, new { });
        var effective = row.Project == issued!.CopyProject ? copy : policy;
        string wire = method switch { "GET" => "read", "POST" => "create", "PATCH" => "edit", _ => "delete" };
        bool allowed = principal == Authorities.Setup || principal == Authorities.Observer || effective is not null && principal == effective.Principal &&
            assigned && (row.Project == issued.Project || row.Project == issued.CopyProject) && effective.Subject == "secret-imports" &&
            effective.Environment == row.Environment && effective.Path == row.Path && effective.Actions.Contains(wire);
        if (Fault == "action-leak" && revision == "policy-2" && principal == Authorities.Runtime) allowed = true;
        if (Fault == "scope-leak" && revision == "policy-2" && principal == Authorities.Runtime && effective is not null && effective.Actions.Contains(wire)) allowed = true;
        string actor = Fault == "wrong-principal" && allowed && principal == Authorities.Runtime ? Authorities.Observer : principal;
        string request = Guid.NewGuid().ToString("N");
        Ingress(request, principal: actor, bearer, method, path: uri.AbsolutePath, bytes, "", row.Id, bootstrap: false, allowed, window);
        decisions.Add(Sign(ImportPermissionJournal.Policy, window, new ImportPermissionDecision(request, Principal: actor,
            TokenHash: ImportPermissionContract.Hash(bearer), row.Project, row.Id, revision, action, allowed)));
        var previous = State(row.Id); object result = new { };
        if (allowed)
        {
            switch (action)
            {
                case ImportPermissionAction.Read:
                    if (list)
                    {
                        var items = definitions.Values.Where(v => v.Row.Project == row.Project && v.Row.Environment == row.Environment && v.Row.Path == row.Path).Select(v =>
                        {
                            var item = Import(v);
                            item["importEnv"]!["projectId"] = Fault == "wrong-list-project" ?
                                Organization : v.Value.SourceProject;
                            return item;
                        }).ToArray();
                        if (Fault == "incomplete-list") items = items.Skip(1).ToArray();
                        if (Fault == "duplicate-list") items = items.Concat(items.Take(1)).ToArray();
                        result = new { message = "listed", secretImports = items };
                    }
                    else result = GetImport(definitions[row.Id]);
                    break;
                case ImportPermissionAction.Create:
                    var incoming = body.GetProperty("import");
                    string environment = incoming.GetProperty("environment").GetString()!, path = incoming.GetProperty("path").GetString()!;
                    string project = incoming.GetProperty("sourceProjectId").GetString()!;
                    if (!sources.Any(s => s.Project == project && s.Environment == environment && s.Path == path)) return (404, new { });
                    Create(kind: "import", id: row.Id.ToString());
                    definitions.Add(row.Id, new(row, new(row.Id, row.FolderId, SourceEnvironment: environment, SourcePath: path, SourceProject: project, 1,
                        Replication: body.GetProperty("isReplication").GetBoolean(), ReplicationSuccess: false, "idle", null), 1));
                    result = new { message = "created", secretImport = Import(definitions[row.Id]) }; break;
                case ImportPermissionAction.Edit:
                    var old = definitions[row.Id]; var patch = body.GetProperty("import");
                    var next = old.Value with
                    {
                        SourceEnvironment = patch.GetProperty("environment").GetString()!,
                        SourcePath = patch.GetProperty("path").GetString()!,
                        Position = patch.GetProperty("position").GetDouble()
                    };
                    if (Fault == "ignored-linkage") next = old.Value;
                    if (Fault == "ignored-source") next = next with { SourcePath = old.Value.SourcePath };
                    if (Fault == "ignored-environment") next = next with { SourceEnvironment = old.Value.SourceEnvironment };
                    definitions[row.Id] = old with { Value = next, Version = old.Version + 1 };
                    result = new { message = "updated", secretImport = Import(definitions[row.Id]) }; break;
                case ImportPermissionAction.Delete:
                    result = new { message = "deleted", secretImport = Import(definitions[row.Id]) };
                    definitions.Remove(row.Id); resources.Remove("import/" + row.Id); break;
            }
            if (Fault == "wrong-linkage" && !list)
            {
                var other = definitions.Values.First(v => v.Row.Id != row.Id);
                result = method == "GET" ? GetImport(other) : new { message = "applied", secretImport = Import(other) };
            }
        }
        var persisted = State(row.Id);
        if (Fault == "wrong-journal-project" && allowed && action == ImportPermissionAction.Create && persisted.Value is { } created)
            persisted = persisted with { Value = created with { SourceProject = Organization } };
        changes.Add(Sign(ImportPermissionJournal.Resources, window, new ImportPermissionChange(request, Before: previous, After: persisted)));
        return (allowed ? 200 : 403, result);
    }
    private static Dictionary<string, string> Query(Uri uri) => uri.Query.TrimStart('?').Split('&')
        .Select(s => s.Split('=', 2)).ToDictionary(keySelector: s => s[0], elementSelector: s => Uri.UnescapeDataString(s[1]));
    // Independent source store, never an effect-produced value. Secret-read admission
    // under setup/observer is a controlled prerequisite, UNQUALIFIED natively.
    private (int, object) ImportedSecrets(string principal, Uri uri)
    {
        if (principal != Authorities.Setup && principal != Authorities.Observer) return (403, new { });
        var query = Query(uri);
        var links = definitions.Values.Where(v => v.Row.Project == query["projectId"] &&
            v.Row.Environment == query["environment"] && v.Row.Path == query["path"]).ToArray();
        if (Fault == "wrong-receiver")
            links[0] = definitions.Values.First(v => v.Row.Project != query["projectId"]);
        return (200, new
        {
            secrets = links.Select(v => new
            {
                environment = v.Value.SourceEnvironment,
                environmentInfo = new
                {
                    id = v.Value.SourceProject + ":" + v.Value.SourceEnvironment,
                    name = v.Value.SourceEnvironment,
                    slug = v.Value.SourceEnvironment
                },
                secretPath = v.Value.SourcePath,
                folderId = sources.Single(s => s.Path == v.Value.SourcePath).FolderId,
                secrets = sources.Where(s => s.Project == v.Value.SourceProject && s.Environment == v.Value.SourceEnvironment &&
                    s.Path == v.Value.SourcePath).Select(Secret).ToArray()
            }).ToArray()
        });
    }
    private (int, object) DeliveredSecret(string principal, Uri uri)
    {
        // This is a separately admitted setup/observer secret-read contract, not
        // permission.SecretImports.read. Neither runtime nor admin gets it.
        if (principal != Authorities.Setup && principal != Authorities.Observer) return (403, new { });
        var query = Query(uri);
        var source = sources.SingleOrDefault(s => s.Project == query["projectId"] && s.Environment == query["environment"] &&
            s.Path == query["secretPath"] && s.Key == "IMPORTED");
        if (source is null)
        {
            if (query["includeImports"] != "true") return (404, new { });
            var link = definitions.Values.Where(v => v.Row.Project == query["projectId"] &&
                v.Row.Environment == query["environment"] && v.Row.Path == query["secretPath"])
                .OrderByDescending(v => v.Value.Position).FirstOrDefault();
            if (link is null) return (404, new { });
            source = sources.Single(s => s.Project == link.Value.SourceProject &&
                s.Environment == link.Value.SourceEnvironment && s.Path == link.Value.SourcePath);
        }
        var secret = Secret(source);
        secret["secretValueHidden"] = false;
        secret["secretPath"] = source.Path;
        return (200, new { secret });
    }
    private JsonObject Secret(ImportPermissionSourceState source) => new()
    {
        ["id"] = source.FolderId + ":" + source.Key,
        ["_id"] = source.FolderId + ":" + source.Key,
        ["secretKey"] = source.Key,
        ["secretValue"] = Encoding.UTF8.GetString(sourceMaterial[Fault == "wrong-material" ?
            sources.First(s => s.Path != source.Path).Path : source.Path]),
        ["secretComment"] = "",
        ["workspace"] = source.Project,
        ["environment"] = source.Environment,
        ["type"] = "shared",
        ["version"] = 1,
        ["createdAt"] = "2026-01-01T00:00:00Z",
        ["updatedAt"] = "2026-01-01T00:00:00Z"
    };
    private static Policy ParsePolicy(JsonElement permissions, string principal)
    {
        ImportPermissionContract.Require(permissions.GetArrayLength() == 1);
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
        ImportPermissionContract.Hash(new[] { p.Subject, p.Actions[0], p.Environment, p.Path }) : "partial";
    private ImportPermissionPolicyState[] PolicyInventory()
    {
        var result = new List<ImportPermissionPolicyState>();
        if (policy is not null && resources.ContainsKey("project/" + issued!.Project))
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        if (template is not null && (resources.ContainsKey("template/" + issued!.TemplateId) || closed && Fault == "policy-cleanup"))
            result.Add(new(Resource: issued!.TemplateId, template.Principal, issued.Project, Revision: templateRevision, PolicyHash: PolicyHash(template)));
        if (copy is not null) result.Add(new(Resource: issued!.CopyProject, copy.Principal, Project: issued.CopyProject, Revision: copyRevision, PolicyHash: PolicyHash(copy)));
        if (closed && Fault == "policy-cleanup" && policy is not null)
            result.Add(new(Resource: issued!.PolicyId, policy.Principal, issued.Project, Revision: policyRevision, PolicyHash: PolicyHash(policy)));
        return result.OrderBy(p => p.Resource).ToArray();
    }
    private ImportPermissionState State(Guid id) => definitions.TryGetValue(id, out var value) ? State(value) : new(id, Exists: false, 0, null);
    private static ImportPermissionState State(StoredDefinition value) => new(value.Row.Id, Exists: true, value.Version, value.Value);
    private static object GetImport(StoredDefinition value)
    {
        var item = Import(value);
        item["projectId"] = value.Row.Project;
        item["secretPath"] = value.Row.Path;
        item["environment"] = new JsonObject
        { ["id"] = value.Row.EnvironmentId, ["slug"] = value.Row.Environment, ["name"] = value.Row.Environment };
        return new { secretImport = item };
    }
    private static JsonObject Import(StoredDefinition value) => new()
    {
        ["id"] = value.Value.Id,
        ["folderId"] = value.Value.FolderId,
        ["importEnv"] = new JsonObject
        {
            ["id"] = value.Value.SourceProject + ":" + value.Value.SourceEnvironment,
            ["slug"] = value.Value.SourceEnvironment,
            ["name"] = value.Value.SourceEnvironment
        },
        ["importPath"] = value.Value.SourcePath,
        ["position"] = value.Value.Position,
        ["isReplication"] = value.Value.Replication,
        ["isReplicationSuccess"] = value.Value.ReplicationSuccess,
        ["replicationStatus"] = value.Value.ReplicationStatus,
        ["lastReplicated"] = value.Value.LastReplicated,
        ["createdAt"] = "2026-01-01T00:00:00Z",
        ["updatedAt"] = "2026-01-01T00:00:00Z"
    };
    internal Task DrainAsync() => server.DrainAsync();
    public async ValueTask DisposeAsync()
    {
        try { await server.DisposeAsync(); }
        finally
        {
            foreach (var bytes in sourceMaterial.Values.Concat(borrowedSources.Values)) CryptographicOperations.ZeroMemory(bytes);
            Source.Dispose(); foreach (var writer in writers.Values) writer.Dispose();
        }
    }
}
