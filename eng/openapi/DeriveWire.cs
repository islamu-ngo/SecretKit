#:property PublishAot=false
// Run from the checkout root: dotnet run --file eng/openapi/DeriveWire.cs -- runtime|management /outside/raw.json
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

const string digest = "18cee2603dac8af7fad9da8225a3fb4b220b30ff72c59b0305cad3cf96f87284";
if (args.Length != 2 || args[0] is not ("runtime" or "management"))
    throw new ArgumentException("Select runtime or management and one external export.");
string profile = args[0];
byte[] bytes = File.ReadAllBytes(args[1]);
if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != digest)
    throw new InvalidDataException("Wrong export digest.");
JsonNode root = JsonNode.Parse(bytes, documentOptions: new() { AllowDuplicateProperties = false })!;
string[] policy = profile == "runtime" ? RuntimeOperationIds() : ManagementOperationIds();
var remaining = policy.ToHashSet(StringComparer.Ordinal);
if (policy.Length != (profile == "runtime" ? 163 : 224) || remaining.Count != policy.Length)
    throw new InvalidDataException("Operation selection is incomplete or ambiguous.");
var operationNames = new HashSet<string>(StringComparer.Ordinal);
JsonNode? templateUnion = null;
var selected = new JsonObject();
var models = new JsonObject();
var branchTypes = new HashSet<string>(StringComparer.Ordinal);
var sharedManagementShapes = new Dictionary<string, string>(StringComparer.Ordinal);
var membershipShapes = new Dictionary<string, string>(StringComparer.Ordinal);
var sqlReaders = new Dictionary<string, string>(StringComparer.Ordinal);
var sqlFields = new JsonArray();
var sqlKinds = new Dictionary<string, string>(StringComparer.Ordinal);
var gatewayShapes = new Dictionary<string, string>(StringComparer.Ordinal);
var gatewayFieldKinds = new Dictionary<string, string>(StringComparer.Ordinal);
var gatewayFields = new JsonArray();
var privilegeShapes = new Dictionary<string, string>(StringComparer.Ordinal);
var privilegeFields = new JsonArray();
var privilegeKinds = new Dictionary<string, string>(StringComparer.Ordinal);
var shareShapes = new Dictionary<string, string>(StringComparer.Ordinal);
var shareFields = new JsonArray();
var shareTypes = new Dictionary<string, string>(StringComparer.Ordinal);
var membershipFields = new JsonArray();
var membershipKinds = new Dictionary<string, string>(StringComparer.Ordinal);
var publicProjectRows = new Dictionary<string, string>(StringComparer.Ordinal);
JsonNode? projectTemplateRow = null;
JsonObject rotationList = root["paths"]!.AsObject().SelectMany(path => path.Value!.AsObject())
    .Select(method => method.Value).OfType<JsonObject>()
    .Single(operation => operation["operationId"]?.GetValue<string>() == "listSecretRotations");
JsonArray rotationAlternatives = Schema(rotationList["responses"]!.AsObject()
    .Single(response => response.Key.StartsWith('2')).Value!["content"]!["application/json"]!["schema"]!)
    ["properties"]!["secretRotations"]!["items"]!["anyOf"]!.AsArray();
foreach (var (path, pathItem) in root["paths"]!.AsObject())
    foreach (var (method, operation) in pathItem!.AsObject())
    {
        if (operation is not JsonObject op) continue;
        string? originalId = op["operationId"]?.GetValue<string>();
        string? id = originalId ?? (method, path) switch
        {
            ("get", "/api/v1/proxied-services") => "listProxiedServices",
            ("post", "/api/v1/proxied-services") => "createProxiedService",
            ("get", "/api/v1/proxied-services/{serviceId}") => "getProxiedService",
            ("patch", "/api/v1/proxied-services/{serviceId}") => "updateProxiedService",
            ("delete", "/api/v1/proxied-services/{serviceId}") => "deleteProxiedService",
            ("get", "/api/v1/proxied-services/slug/{name}") => "getProxiedServiceBySlug",
            _ => null
        };
        if (id is null || !policy.Contains(id, StringComparer.Ordinal)) continue;
        if (!remaining.Remove(id)) throw new InvalidDataException($"Ambiguous operation ID: {id}.");
        CheckKeys(pathItem, "get", "post", "patch", "put", "delete");
        CheckKeys(op, "operationId", "security", "parameters", "requestBody", "responses", "tags", "description", "deprecated");
        if (!Regex.IsMatch(path, @"^/api(?:/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z0-9_]+\}))+$") ||
            method is not ("get" or "post" or "patch" or "put" or "delete"))
            throw new InvalidDataException($"Unreviewed request route for {id}.");
        string prefix = ClrName(id);
        if (!operationNames.Add(prefix)) throw new InvalidDataException($"Ambiguous wire name: {prefix}.");

        var result = Pick(op, "operationId", "security", "deprecated");
        if (originalId is null)
        {
            result["operationId"] = id;
            result["x-secretkit-local-operation-id"] = true;
        }
        result["x-secretkit-method-name"] = prefix;
        var declarations = new JsonArray();
        result["x-secretkit-models"] = declarations;
        var repeatedQuery = new JsonArray();
        result["x-secretkit-repeated-query"] = repeatedQuery;
        var coordinates = new HashSet<string>(StringComparer.Ordinal);
        if (op["parameters"] is JsonArray parameters)
            result["parameters"] = new JsonArray(parameters.Select(p =>
            {
                CheckKeys(p!, "in", "name", "required", "schema", "description");
                var parameter = Pick(p!, "in", "name", "required");
                string name = p!["name"]!.GetValue<string>();
                string location = p["in"]!.GetValue<string>();
                bool required = p["required"]!.GetValue<bool>();
                if (!Regex.IsMatch(name, @"^[a-zA-Z_][a-zA-Z0-9_]*$") ||
                    !coordinates.Add($"{location}:{name}") ||
                    location is not ("path" or "query") || (location == "path" && !required))
                    throw new InvalidDataException($"Unreviewed parameter for {id}.");
                parameter["schema"] = Schema(p!["schema"]!);
                if (location == "query" && HasArrayAlternative(parameter["schema"]!))
                    repeatedQuery.Add(name);
                return (JsonNode)parameter;
            }).ToArray());
        // Preserve public inventory dispatch order independently of the raw source-ordered factory.
        if (prefix == "ListOrganizationAuditLogs")
        {
            string[] ordered = ["offset", "limit", "startDate", "endDate", "projectId", "actor", "actorType", "environment", "eventClass", "eventMetadata", "eventType", "secretKey", "secretPath", "userAgentType"];
            if (!result["parameters"]!.AsArray().Select(p => (string?)p!["name"]).ToHashSet().SetEquals(ordered))
                throw new InvalidDataException("Unreviewed audit query coordinates.");
            result["x-secretkit-dispatch-order"] = new JsonArray(ordered.Select(name => (JsonNode)JsonValue.Create(name)!).ToArray());
        }
        string[]? queryOrder = prefix switch
        {
            "SearchIdentityAuthTemplates" => ["offset", "limit", "search"],
            "ListGroupUsers" => ["offset", "limit", "filter", "search", "username"],
            "ListGroupMachineIdentities" => ["offset", "limit", "filter", "search"],
            "ListGroupMembers" => ["offset", "limit", "orderBy", "orderDirection", "search", "memberTypeFilter"],
            "ListGroupProjects" => ["offset", "limit", "orderBy", "orderDirection", "search", "filter"],
            "ListOrganizationGroupMemberships" => ["offset", "limit", "orderBy", "orderDirection", "search", "roles"],
            "ListIdentityProjectAdditionalPrivileges" => ["projectId", "identityId"],
            "GetPostgreSQLCredentialsRotationByName" or "GetMySQLCredentialsRotationByName" or "GetMicrosoftSQLServerCredentialsRotationByName" => ["projectId", "environment", "secretPath"],
            "ListProjects" => ["type", "includeRoles", "limit", "offset"],
            _ => null
        };
        if (queryOrder is not null && result["parameters"] is JsonArray templateQuery)
        {
            if (!templateQuery.Where(p => (string?)p!["in"] == "query").Select(p => (string?)p!["name"]).ToHashSet().SetEquals(queryOrder))
                throw new InvalidDataException("Unreviewed inventory query coordinates.");
            result["parameters"] = new JsonArray(templateQuery.OrderBy(p => Array.IndexOf(queryOrder, (string?)p!["name"]))
                .Select(p => p!.DeepClone()).ToArray());
        }
        if (!Regex.Matches(path, @"\{([a-zA-Z0-9_]+)\}").Select(m => $"path:{m.Groups[1].Value}")
            .ToHashSet(StringComparer.Ordinal).SetEquals(coordinates.Where(k => k.StartsWith("path:", StringComparison.Ordinal))))
            throw new InvalidDataException($"Path parameters disagree with the route for {id}.");
        if (op["requestBody"] is { } body)
        {
            CheckKeys(body, "required", "content");
            if (body["required"]?.GetValue<bool>() != true)
                throw new InvalidDataException($"Unreviewed request body presence for {id}.");
            result["requestBody"] = Pick(body, "required");
            result["requestBody"]!["content"] = Content(body, required: true);
            result["x-secretkit-has-body"] = true;
            Lift(result["requestBody"]!["content"]!["application/json"]!, prefix + "Input", models, declarations, branchTypes, rotationAlternatives, profile == "management", sharedManagementShapes);
        }
        var responses = new JsonObject();
        int successes = 0;
        foreach (var (status, response) in op["responses"]!.AsObject())
        {
            CheckKeys(response!, "description", "content");
            if (!Regex.IsMatch(status, "^[1-5][0-9]{2}$"))
                throw new InvalidDataException($"Unreviewed response status for {id}.");
            var projected = new JsonObject { ["description"] = "" };
            bool success = status[0] == '2';
            if (Content(response!, required: false) is { } content)
            {
                projected["content"] = content;
                // Error responses stay inline for the bounded status-aware reader.
                if (success) Lift(content["application/json"]!, prefix + "Result", models, declarations, branchTypes, rotationAlternatives, profile == "management", sharedManagementShapes);
            }
            if (success)
            {
                successes++;
                declarations.OfType<JsonObject>().Single(model =>
                    model["Name"]?.GetValue<string>() == prefix + "Result")["ResponseStatus"] =
                    int.Parse(status, System.Globalization.CultureInfo.InvariantCulture);
                if (profile == "management" && prefix is ("GetOrganizationRoleById" or "CreateProjectRoleV1"))
                {
                    string evidence = prefix + "Evidence";
                    new WireProjection(evidence, declarations, branchTypes, rotationAlternatives, true, sharedManagementShapes)
                        .Describe(models[prefix + "Result"]!, evidence, "");
                    declarations[^1]!["StatusOwner"] = prefix + "Result";
                }
                else if (profile == "management" && prefix is ("UpdateProjectRoleV1" or "DeleteProjectRoleV1" or "GetProjectRoleBySlugV1" or "GetProjectRoleByIdV1"))
                {
                    string owner = prefix + "Result";
                    if (!JsonNode.DeepEquals(models[owner], models["CreateProjectRoleV1Result"]))
                        throw new InvalidDataException("Unreviewed project role contract.");
                    declarations.Add(new JsonObject { ["Name"] = prefix + "Evidence", ["StatusOwner"] = owner, ["ProjectRoleResponse"] = true });
                }
                else if (profile == "management" && path.StartsWith("/api/v2/secret-rotations", StringComparison.Ordinal) && !prefix.StartsWith("Check", StringComparison.Ordinal))
                {
                    var readers = new JsonArray();
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = prefix + "Result",
                        ["SqlEvidence"] = true,
                        ["SqlSubset"] = prefix is "ListSecretRotations" or "ListSecretRotationOptions"
                    };
                    if (sqlReaders.Count == 0) evidence["SqlFields"] = sqlFields;
                    string DescribeSql(JsonNode node, string position)
                    {
                        if (node["anyOf"] is JsonArray alternatives)
                        {
                            var selectedSql = alternatives.Where(v => (string?)v!["properties"]!["type"]!["enum"]![0] is
                                "postgres-credentials" or "mysql-credentials" or "mssql-credentials").ToArray();
                            if (selectedSql.Length != 3) throw new InvalidDataException("Unreviewed SQL catalog alternatives.");
                            return selectedSql.Select(v => DescribeSql(v!, position)).Distinct(StringComparer.Ordinal).Single();
                        }
                        var fields = new JsonArray();
                        foreach (var (wire, child) in node["properties"]!.AsObject().OrderBy(p => p.Key, StringComparer.Ordinal))
                        {
                            string member = char.ToUpperInvariant(wire[0]) + wire[1..];
                            string kind = (string?)child!["type"] switch
                            {
                                "string" when wire is "createUserStatement" or "rotationStatement" || position == "generatedCredentials" => "Material",
                                "string" => "Text",
                                "boolean" => "Flag",
                                "number" => "Number",
                                "array" => "Rows",
                                "object" => "Object",
                                _ => throw new InvalidDataException("Unreviewed SQL rotation field.")
                            };
                            if (position == "generatedCredentials") member = "Credential" + member;
                            if (wire == "connection" && kind == "Text") member = "ConnectionApp";
                            if (sqlKinds.TryAdd(member, kind)) sqlFields.Add(new JsonObject
                            {
                                ["Name"] = member,
                                ["Type"] = kind switch { "Text" => "string", "Flag" => "bool", "Number" => "double", "Material" => "SecretMaterial", "Rows" => "SqlRotationWire[]", _ => "SqlRotationWire" }
                            });
                            else if (sqlKinds[member] != kind) throw new InvalidDataException("Conflicting SQL property types.");
                            var field = new JsonObject { ["Name"] = member, ["Wire"] = wire, ["Kind"] = kind };
                            if (kind == "Object") field["Reader"] = DescribeSql(child, wire);
                            if (kind == "Rows")
                            {
                                field["Reader"] = DescribeSql(child["items"]!, wire);
                                field["Max"] = (int?)child["maxItems"] ?? 1000;
                            }
                            fields.Add(field);
                        }
                        // Share only equal public field readers (including subtree, bound and custody policy).
                        // Required/enum/format facts stay in each unmodified authoritative schema.
                        string key = fields.ToJsonString();
                        if (sqlReaders.TryGetValue(key, out string? existing)) return existing;
                        string label = "Node" + sqlReaders.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
                        sqlReaders.Add(key, label);
                        readers.Add(new JsonObject { ["Name"] = label, ["Fields"] = fields });
                        return label;
                    }
                    evidence["RootReader"] = DescribeSql(models[prefix + "Result"]!, "root");
                    evidence["SqlReaders"] = readers;
                    declarations.Add(evidence);
                }
                else if (profile == "management" && (path.StartsWith("/api/v3/gateways", StringComparison.Ordinal) ||
                    path.StartsWith("/api/v1/proxied-services", StringComparison.Ordinal)))
                {
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = prefix + "Result",
                        ["GatewayEvidence"] = true
                    };
                    if (gatewayShapes.Count == 0) evidence["GatewayFields"] = gatewayFields;
                    var readers = new JsonArray();
                    string DescribeGateway(JsonNode node, string label)
                    {
                        string key = node.ToJsonString();
                        if (gatewayShapes.TryGetValue(key, out string? existing)) return existing;
                        gatewayShapes.Add(key, label);
                        var parser = new JsonObject { ["Name"] = label };
                        readers.Add(parser);
                        if (node["anyOf"] is JsonArray variants)
                        {
                            var branches = new JsonArray();
                            foreach (var variant in variants)
                            {
                                string methodName = variant!["properties"]!["method"]!["enum"]!.AsArray().Single()!.GetValue<string>();
                                branches.Add(new JsonObject
                                {
                                    ["Method"] = methodName,
                                    ["Reader"] = DescribeGateway(variant, label + ClrName(methodName))
                                });
                            }
                            parser["Branches"] = branches;
                            return label;
                        }
                        var fields = new JsonArray();
                        foreach (var (wire, field) in node["properties"]!.AsObject())
                        {
                            // CLI-version reporting is not part of the gateway public projection.
                            if (wire is "cliVersion" or "cliVersionReportedAt") continue;
                            string member = char.ToUpperInvariant(wire[0]) + wire[1..];
                            string kind = (string?)field!["type"] switch
                            {
                                "string" when wire is "token" or "placeholderValue" => "Material",
                                "string" => "Text",
                                "boolean" => "Flag",
                                "number" => "Number",
                                "object" => "Object",
                                null when field["anyOf"] is JsonArray => "Object",
                                "array" when (string?)field["items"]!["type"] == "object" => "Rows",
                                "array" when (string?)field["items"]!["type"] == "string" => "Strings",
                                _ => throw new InvalidDataException("Unreviewed gateway or proxy projection.")
                            };
                            string readerName = kind switch
                            {
                                "Object" => DescribeGateway(field, label + member),
                                "Rows" => DescribeGateway(field["items"]!, label + member + "Item"),
                                _ => kind
                            };
                            fields.Add(new JsonObject { ["Name"] = member, ["Wire"] = wire, ["Kind"] = kind, ["Reader"] = readerName });
                            if (gatewayFieldKinds.TryAdd(wire, kind)) gatewayFields.Add(new JsonObject
                            {
                                ["Name"] = member,
                                ["Type"] = kind switch
                                {
                                    "Text" => "string",
                                    "Flag" => "bool",
                                    "Number" => "double",
                                    "Material" => "SecretMaterial",
                                    "Object" => "GatewayResponseFields",
                                    "Rows" => "GatewayResponseFields[]",
                                    _ => "string[]"
                                }
                            });
                            else if (gatewayFieldKinds[wire] != kind) throw new InvalidDataException("Conflicting gateway field types.");
                        }
                        parser["Fields"] = fields;
                        return label;
                    }
                    evidence["RootReader"] = DescribeGateway(models[prefix + "Result"]!, prefix);
                    evidence["GatewayReaders"] = readers;
                    declarations.Add(evidence);
                }
                else if (profile == "management" && path.StartsWith("/api/v1/additional-privilege/identity", StringComparison.Ordinal) ||
                    profile == "management" && path.StartsWith("/api/v2/identity-project-additional-privilege", StringComparison.Ordinal))
                {
                    var envelope = models[prefix + "Result"]!["properties"]!.AsObject().Single();
                    bool list = envelope.Value!["items"] is not null;
                    var row = envelope.Value["items"] ?? envelope.Value;
                    string key = row.ToJsonString();
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = prefix + "Result",
                        ["PrivilegeEvidence"] = true,
                        ["Envelope"] = envelope.Key,
                        ["List"] = list
                    };
                    if (privilegeShapes.Count == 0) evidence["PrivilegeFields"] = privilegeFields;
                    if (!privilegeShapes.TryGetValue(key, out string? owner))
                    {
                        owner = prefix + "Evidence";
                        privilegeShapes.Add(key, owner);
                        evidence["StrictShape"] = JsonSerializer.Serialize(key);
                        foreach (var (name, field) in row["properties"]!.AsObject())
                        {
                            string kind = (string?)field!["type"] switch
                            {
                                "string" => "Text",
                                "boolean" => "Flag",
                                "array" when name == "permissions" => "Permissions",
                                _ => throw new InvalidDataException("Unsupported privilege row field.")
                            };
                            if (privilegeKinds.TryAdd(name, kind)) privilegeFields.Add(new JsonObject
                            {
                                ["Name"] = char.ToUpperInvariant(name[0]) + name[1..],
                                ["Wire"] = name,
                                ["Kind"] = kind,
                                ["Type"] = kind switch { "Text" => "string", "Flag" => "bool", _ => "IReadOnlyList<global::SecretKit.Infisical.Management.RolePermissionSummary>" }
                            });
                            else if (privilegeKinds[name] != kind) throw new InvalidDataException("Conflicting privilege field types.");
                        }
                    }
                    evidence["ShapeOwner"] = owner;
                    declarations.Add(evidence);
                }
                else if (profile == "management" && prefix == "ListOrganizationAuditLogs")
                    declarations.Add(new JsonObject { ["Name"] = prefix + "Evidence", ["StatusOwner"] = prefix + "Result", ["AuditPage"] = true });
                else if (profile == "management" && prefix is ("ListSharedSecrets" or "GetSharedSecretById" or "DeleteSharedSecret" or "CreateSharedSecret" or "AccessSharedSecret"))
                {
                    bool list = prefix == "ListSharedSecrets";
                    var schema = models[prefix + "Result"]!;
                    var shape = (list ? schema["properties"]!["secrets"]!["items"]! : schema).DeepClone();
                    // Optional audience labels are public nullable metadata, even with a schema default.
                    shape["properties"]!["accessType"]!["nullable"] = true;
                    string key = shape.ToJsonString();
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = prefix + "Result",
                        ["ShareEvidence"] = true,
                        ["List"] = list,
                        ["MaterialField"] = prefix switch { "CreateSharedSecret" => "sharedSecretLink", "AccessSharedSecret" => "secretValue", _ => null }
                    };
                    if (shareShapes.Count == 0) evidence["ShareFields"] = shareFields;
                    if (!shareShapes.TryGetValue(key, out string? owner))
                    {
                        owner = prefix + "Evidence";
                        shareShapes.Add(key, owner);
                        evidence["StrictShape"] = JsonSerializer.Serialize(key);
                        foreach (var (name, field) in shape["properties"]!.AsObject())
                        {
                            string? kind = (string?)field!["type"] switch
                            {
                                "string" when name is "sharedSecretLink" or "secretValue" => "Material",
                                "string" => "Text",
                                "boolean" => "Flag",
                                "number" => "Number",
                                null when name == "authorizedEmails" => null, // open policy is not exported
                                _ => throw new InvalidDataException("Unreviewed sharing field.")
                            };
                            if (kind is null) continue;
                            if (shareTypes.TryAdd(name, kind)) shareFields.Add(new JsonObject
                            {
                                ["Wire"] = name,
                                ["Name"] = char.ToUpperInvariant(name[0]) + name[1..],
                                ["Kind"] = kind,
                                ["Type"] = kind switch { "Text" => "string", "Flag" => "bool", "Number" => "double", _ => "SecretMaterial" }
                            });
                            else if (shareTypes[name] != kind) throw new InvalidDataException("Conflicting sharing scalar types.");
                        }
                    }
                    evidence["ShapeOwner"] = owner;
                    declarations.Add(evidence);
                }
                else if (profile == "management" && WireProjection.MembershipOperation(prefix))
                {
                    var owner = prefix + "Result";
                    var properties = models[owner]!["properties"]!.AsObject();
                    var field = properties.Single(p => p.Key != "totalCount");
                    var list = field.Value!["items"] is not null;
                    var shape = field.Value["items"] ?? field.Value;
                    if (prefix == "GetProjectIdentityMembershipById")
                    {
                        // Detail reports do not attest lockout methods or a protection flag when omitted.
                        shape = shape.DeepClone();
                        var required = shape["properties"]!["identity"]!["required"]!.AsArray();
                        foreach (string optional in new[] { "activeLockoutAuthMethods", "hasDeleteProtection" })
                            required.Remove(required.Single(value => (string?)value == optional));
                    }
                    if (prefix == "UpdateProjectGroupMembership")
                    {
                        // Returned group-role assignment timestamps are optional metadata.
                        // Keep the authoritative schema intact and preserve this public projection.
                        shape = shape.DeepClone();
                        var required = shape["required"]!.AsArray();
                        foreach (string optional in new[] { "createdAt", "updatedAt" })
                            required.Remove(required.Single(value => (string?)value == optional));
                    }
                    string key = shape.ToJsonString();
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["MembershipEvidence"] = true,
                        ["Envelope"] = field.Key,
                        ["List"] = list,
                        ["Counted"] = properties.ContainsKey("totalCount")
                    };
                    if (membershipShapes.Count == 0) evidence["MembershipFields"] = membershipFields;
                    if (!membershipShapes.TryGetValue(key, out string? shapeOwner))
                    {
                        shapeOwner = prefix + "Evidence";
                        membershipShapes.Add(key, shapeOwner);
                        evidence["StrictShape"] = JsonSerializer.Serialize(key);
                        void DescribeFields(JsonNode item)
                        {
                            foreach (var (name, child) in item["properties"]!.AsObject())
                            {
                                string kind = (string?)child!["type"] switch
                                {
                                    "string" => "Text",
                                    "boolean" => "Flag",
                                    "object" => "Object",
                                    "array" when (string?)child["items"]!["type"] == "object" => "Rows",
                                    "array" when (string?)child["items"]!["type"] == "string" => "Strings",
                                    null when child.AsObject().Count == 0 => "Presence",
                                    _ => throw new InvalidDataException("Unsupported membership field.")
                                };
                                if (membershipKinds.TryAdd(name, kind)) membershipFields.Add(new JsonObject
                                {
                                    ["Name"] = char.ToUpperInvariant(name[0]) + name[1..],
                                    ["Wire"] = name,
                                    ["Kind"] = kind,
                                    ["Type"] = kind switch { "Text" => "string", "Flag" or "Presence" => "bool", "Object" => "MembershipWireRow", "Rows" => "MembershipWireRow[]", _ => "string[]" }
                                });
                                else if (membershipKinds[name] != kind) throw new InvalidDataException("Incompatible membership field types.");
                                if (kind == "Object") DescribeFields(child);
                                if (kind == "Rows") DescribeFields(child["items"]!);
                            }
                        }
                        DescribeFields(shape);
                    }
                    evidence["ShapeOwner"] = shapeOwner;
                    declarations.Add(evidence);
                }
                else if (profile == "management" && WireProjection.ProjectTemplateResult(prefix + "Result"))
                {
                    string owner = prefix + "Result";
                    bool list = prefix == "ListProjectTemplates";
                    string envelope = list ? "projectTemplates" : "projectTemplate";
                    var field = models[owner]!["properties"]![envelope]!;
                    var row = list ? field["items"]! : field;
                    projectTemplateRow ??= row;
                    if (!JsonNode.DeepEquals(row, projectTemplateRow)) throw new InvalidDataException("Project template row schemas differ.");
                    var declaration = declarations.OfType<JsonObject>().Single(m => (string?)m["Name"] == owner);
                    var member = declaration["Properties"]!.AsArray().Single()!;
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["ProjectEvidence"] = true,
                        ["Kind"] = "Template",
                        ["Envelope"] = envelope,
                        ["List"] = list,
                        ["RowType"] = ((string)member["Type"]!).Replace("[]", "", StringComparison.Ordinal),
                        ["SharedDomain"] = "ListProjectTemplatesEvidence.Domain"
                    };
                    if (list)
                    {
                        var domain = IdentityDomainShape(row, "", prefix);
                        domain["properties"]!["identities"]!["items"]!["properties"]!["identityId"]!["format"] = "uuid";
                        evidence["DomainShape"] = JsonSerializer.Serialize(domain.ToJsonString());
                    }
                    declarations.Add(evidence);
                }
                else if (profile == "management" && WireProjection.ProjectKind(prefix) is { } projectKind)
                {
                    string owner = prefix + "Result";
                    JsonNode schema = models[owner]!;
                    var field = schema["properties"]!.AsObject().FirstOrDefault(p =>
                        p.Value?["type"]?.GetValue<string>() is "object" or "array" && prefix != "GetProjectBySlug");
                    bool list = (string?)field.Value?["type"] == "array";
                    var row = (field.Value?["items"] ?? field.Value ?? schema).DeepClone();
                    if (projectKind == "Project" && prefix != "CreateProject")
                    {
                        // List/get publicly distinguish omitted details from returned empty collections.
                        var required = row["required"]!.AsArray();
                        foreach (var item in required.Where(v => (string?)v is "_id" or "environments" or "deletedEnvironments").ToArray())
                            required.Remove(item);
                    }
                    string key = projectKind + ":" + row.ToJsonString();
                    if (!publicProjectRows.TryGetValue(key, out string? type))
                    {
                        type = prefix + "PublicRow";
                        new WireProjection(type, declarations, branchTypes, rotationAlternatives, true, sharedManagementShapes)
                            .Describe(row, type, "");
                        if (projectKind == "Project")
                        {
                            declarations[^1]!["WorkloadView"] = "IProjectMetadataRow";
                            declarations[^1]!["DeclareWorkloadView"] = prefix == "DeleteProject";
                        }
                        publicProjectRows.Add(key, type);
                    }
                    var domain = IdentityDomainShape(row, "", prefix);
                    if (projectKind == "Role")
                        foreach (string date in new[] { "createdAt", "updatedAt" }) domain["properties"]![date]!["format"] = "date-time";
                    declarations.Add(new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["ProjectEvidence"] = true,
                        ["RowType"] = type,
                        ["Envelope"] = field.Key,
                        ["List"] = list,
                        ["Kind"] = projectKind,
                        ["Echo"] = (string?)schema["properties"]?["projectId"]?["type"] == "string" && field.Key == "environment",
                        ["Counted"] = schema["properties"]?["totalCount"] is not null,
                        ["DomainShape"] = JsonSerializer.Serialize(domain.ToJsonString())
                    });
                }
                else if (profile == "management" && prefix is ("CreateOrganizationRole" or "UpdateOrganizationRole" or
                    "DeleteOrganizationRole" or "GetOrganizationRoleBySlug"))
                {
                    string owner = prefix + "Result";
                    var precedent = Schema(root["paths"]!["/api/v1/organization/roles/{roleId}"]!["get"]!["responses"]!["200"]!["content"]!["application/json"]!["schema"]!);
                    if (!JsonNode.DeepEquals(models[owner], precedent)) throw new InvalidDataException("Organization role shapes differ.");
                    declarations.Add(new JsonObject { ["Name"] = prefix + "Evidence", ["StatusOwner"] = owner, ["OrgRoleResponse"] = true });
                }
                else if (profile == "management" && WireProjection.GroupResult(prefix + "Result"))
                {
                    string owner = prefix + "Result";
                    var schema = models[owner]!;
                    var model = declarations.OfType<JsonObject>().Single(m => (string?)m["Name"] == owner);
                    var array = schema["properties"]?.AsObject().FirstOrDefault(p => (string?)p.Value!["type"] == "array");
                    string? envelope = array?.Key;
                    var row = schema["items"] ?? array?.Value?["items"] ?? schema;
                    bool list = row != schema;
                    string type = schema["items"] is not null ? (string)model["PayloadType"]! :
                        envelope is null ? owner : (string)model["Properties"]!.AsArray().Single(p => (string?)p!["Wire"] == envelope)!["Type"]!;
                    if (prefix is "GetGroupById" or "ListGroups" or "ListAvailableOrganizationGroups")
                    {
                        // Public metadata accepts omission/null of the role or available-candidate slug.
                        // The source schema and the required customRoleSlug on group GET are unchanged.
                        string optional = prefix == "ListAvailableOrganizationGroups" ? "slug" : "role";
                        row = row.DeepClone();
                        row["required"]!.AsArray().Remove(row["required"]!.AsArray().Single(v => (string?)v == optional));
                        row["properties"]![optional]!["nullable"] = true;
                        type = prefix + "Metadata";
                        new WireProjection(type, declarations, branchTypes, rotationAlternatives, true, sharedManagementShapes)
                            .Describe(row, type, "");
                    }
                    var domain = IdentityDomainShape(row, "", prefix);
                    // RoleSummary validates both dates while constructing each row, before
                    // correspondence of the next row. GroupMetadata defers date validation.
                    if (prefix == "ListOrganizationRoles")
                        foreach (string date in new[] { "createdAt", "updatedAt" })
                            domain["properties"]![date]!["format"] = row["properties"]![date]!["format"]!.DeepClone();
                    if (domain["anyOf"] is JsonArray alternatives)
                        for (int i = 0; i < alternatives.Count; i++) alternatives[i] = IdentityDomainShape(alternatives[i]!, "", prefix);
                    declarations.Add(new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["GroupEvidence"] = true,
                        ["RowType"] = type.Replace("[]", "", StringComparison.Ordinal),
                        ["Envelope"] = envelope,
                        ["List"] = list,
                        ["Counted"] = schema["properties"]?["totalCount"] is not null,
                        ["Mixed"] = prefix == "ListGroupMembers",
                        ["DomainShape"] = JsonSerializer.Serialize(domain.ToJsonString())
                    });
                }
                else if (profile == "management" && WireProjection.IdentityResult(prefix + "Result"))
                {
                    string owner = prefix + "Result";
                    var model = declarations.OfType<JsonObject>().Single(m => (string?)m["Name"] == owner);
                    var field = model["Properties"]!.AsArray().First()!;
                    string key = (string)field["Wire"]!;
                    var node = models[owner]!["properties"]![key]!;
                    bool page = (string?)node["type"] == "array";
                    var row = page ? node["items"]! : node;
                    declarations.Add(new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["IdentityEvidence"] = true,
                        ["RowType"] = ((string)field["PayloadType"]!).Replace("[]", "", StringComparison.Ordinal),
                        ["Envelope"] = key,
                        ["Page"] = page,
                        ["DomainShape"] = JsonSerializer.Serialize(IdentityDomainShape(row, "", prefix).ToJsonString())
                    });
                }
                else if (profile == "management" && (prefix == "RefreshSpiffeBundle" ||
                    Regex.IsMatch(prefix, "^(Attach|Update|Get|Delete)(Aws|Azure|Gcp|Alicloud|Jwt|Oidc|Kubernetes|Ldap|Oci|Spiffe|TlsCert|Universal|Token)Auth$")))
                {
                    string owner = prefix + "Result";
                    var envelope = models[owner]!["properties"]!.AsObject().Single();
                    var fields = envelope.Value!["properties"]!.AsObject();
                    if (models[owner]!["additionalProperties"]?.GetValue<bool>() != false ||
                        envelope.Value["additionalProperties"]?.GetValue<bool>() != false ||
                        fields["identityId"]?["format"]?.GetValue<string>() != "uuid" ||
                        new[] { "createdAt", "updatedAt" }.Any(field => fields[field]?["format"]?.GetValue<string>() != "date-time"))
                        throw new InvalidDataException("Unreviewed auth correspondence contract.");
                    bool cloud = envelope.Key is "identityAwsAuth" or "identityAzureAuth" or "identityGcpAuth" or "identityAliCloudAuth";
                    string? excluded = envelope.Key switch
                    {
                        "identityKubernetesAuth" => "hasTokenReviewerJwt",
                        "identityTlsCertAuth" => "bindAccessTokenToCertificate",
                        _ => null
                    };
                    if (excluded is not null && fields[excluded]?["type"]?.GetValue<string>() != "boolean")
                        throw new InvalidDataException("Unreviewed auth presence flag.");
                    declarations.Add(new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["AuthEvidence"] = true,
                        ["RequireDateStrings"] = cloud,
                        ["ExcludedFlag"] = excluded is null ? null :
                            char.ToUpperInvariant(excluded[0]) + excluded[1..],
                        ["Envelope"] = envelope.Key,
                        ["Member"] = declarations.OfType<JsonObject>().Single(model => (string?)model["Name"] == owner)
                            ["Properties"]!.AsArray().Single()!["Name"]!.DeepClone(),
                        ["DeclaredNames"] = string.Join(", ", fields.Where(field => field.Key != excluded)
                            .Select(field => JsonSerializer.Serialize(field.Key)))
                    });
                }
                else if (profile == "management" && path.StartsWith("/api/v1/identity-templates", StringComparison.Ordinal) &&
                    prefix != "DeleteIdentityAuthTemplate")
                {
                    string owner = prefix + "Result";
                    var schema = models[owner]!;
                    string mode = prefix switch
                    {
                        "GetIdentityAuthTemplate" or "CreateIdentityAuthTemplate" or "UpdateIdentityAuthTemplate" => "Single",
                        "SearchIdentityAuthTemplates" => "Search",
                        "ListIdentityAuthTemplates" => "List",
                        "GetIdentityAuthTemplateUsage" => "Usage",
                        "DeleteIdentityAuthTemplateUsage" => "Unlink",
                        _ => throw new InvalidDataException("Unreviewed template operation.")
                    };
                    var evidence = new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["TemplateMode"] = mode,
                        ["StrictShape"] = JsonSerializer.Serialize(schema.ToJsonString())
                    };
                    if (mode is "Usage" or "Unlink")
                    {
                        if (!schema["items"]!["properties"]!.AsObject().All(p => (string?)p.Value!["type"] == "string"))
                            throw new InvalidDataException("Unreviewed template usage fields.");
                    }
                    else
                    {
                        var row = mode switch { "Search" => schema["properties"]!["templates"]!["items"]!, "List" => schema["items"]!, _ => schema };
                        templateUnion ??= row;
                        if (!JsonNode.DeepEquals(templateUnion, row)) throw new InvalidDataException("Template union contracts differ.");
                        if (prefix == "GetIdentityAuthTemplate")
                        {
                            // Before the legacy final contract pass, extra members, organization UUID and
                            // timestamp format have not yet affected a row's domain verdict. Never admit on this shape.
                            var pre = row.DeepClone();
                            foreach (var branch in pre["anyOf"]!.AsArray())
                            {
                                var props = branch!["properties"]!.AsObject();
                                branch["additionalProperties"] = true;
                                props["templateFields"]!["additionalProperties"] = true;
                                foreach (string key in new[] { "orgId", "createdAt", "updatedAt" }) props[key]!.AsObject().Remove("format");
                                foreach (var field in props.Concat(props["templateFields"]!["properties"]!.AsObject()))
                                    if ((string?)field.Value!["type"] == "string")
                                        field.Value["x-secretkit-utf16-max"] = (int?)field.Value["maxLength"] ?? 16384;
                            }
                            evidence["DomainShape"] = JsonSerializer.Serialize(pre.ToJsonString());
                        }
                    }
                    declarations.Add(evidence);
                }
                else if (profile == "management" && prefix is ("GetUniversalAuthClientSecret" or "RevokeUniversalAuthClientSecret" or
                    "GetTokenAuthTokenById" or "UpdateTokenAuthToken" or "CreateTokenAuthToken" or "GetTokenAuthTokens"))
                {
                    string owner = prefix + "Result";
                    var fields = models[owner]!["properties"]!.AsObject();
                    var entry = fields.Single(p => p.Value!["type"]?.GetValue<string>() is "object" or "array");
                    bool page = entry.Value!["items"] is not null;
                    var row = entry.Value["items"] ?? entry.Value;
                    string coordinate = prefix is "CreateTokenAuthToken" or "GetTokenAuthTokens" ? "identityId" : "id";
                    if (models[owner]!["additionalProperties"]?.GetValue<bool>() != false ||
                        row["additionalProperties"]?.GetValue<bool>() != false || (string?)row["properties"]?[coordinate]?["type"] != "string")
                        throw new InvalidDataException("Unreviewed credential metadata correspondence.");
                    declarations.Add(new JsonObject
                    {
                        ["Name"] = prefix + "Evidence",
                        ["StatusOwner"] = owner,
                        ["AuthEvidence"] = true,
                        ["CredentialMetadata"] = true,
                        ["TokenPage"] = page,
                        ["Envelope"] = entry.Key,
                        ["Coordinate"] = coordinate,
                        ["RootNames"] = string.Join(", ", fields.Select(p => JsonSerializer.Serialize(p.Key))),
                        ["DeclaredNames"] = string.Join(", ", row["properties"]!.AsObject().Select(p => JsonSerializer.Serialize(p.Key)))
                    });
                }
            }
            responses.Add(status, projected);
        }
        if (successes != 1) throw new InvalidDataException($"Missing or ambiguous success response for {id}.");
        result["responses"] = responses;
        if (selected[path] is not JsonObject verbs) selected[path] = verbs = [];
        verbs.Add(method, result);
    }
if (remaining.Count != 0)
    throw new InvalidDataException("Missing selected operations: " + string.Join(", ", remaining.Order(StringComparer.Ordinal)));
var derived = new JsonObject
{
    ["openapi"] = root["openapi"]!.DeepClone(),
    ["info"] = new JsonObject { ["title"] = "SecretKit " + (profile == "runtime" ? "Runtime" : "Management") + " selection", ["version"] = root["info"]!["version"]!.DeepClone() },
    ["x-secretkit-source"] = new JsonObject
    {
        ["release"] = "v0.167.14",
        ["sha256"] = digest,
        ["producerManifest"] = "sha256:9f764645381e531586e6a1a1d70baa11957c788ac14ad677e5410d782ac8d204",
        ["transform"] = "eng/openapi/DeriveWire.cs",
        ["render"] = "eng/openapi/nswag." + profile + ".json + eng/openapi/templates",
        ["pointers"] = "Original method/path. Expand local component references in requestBody or responses/{status} to recover inline schemas."
    },
    ["paths"] = selected,
    ["components"] = new JsonObject
    {
        ["schemas"] = models,
        ["securitySchemes"] = new JsonObject
        {
            ["bearerAuth"] = Pick(root["components"]!["securitySchemes"]!["bearerAuth"]!, "type", "scheme", "bearerFormat")
        }
    }
};
File.WriteAllText("eng/openapi/infisical-wire-" + profile + ".openapi.json",
    derived.ToJsonString() + "\n", new UTF8Encoding(false));

static JsonObject? Content(JsonNode container, bool required)
{
    if (container["content"] is null && !required) return null;
    if (container["content"] is not JsonObject content || content.Count != 1 ||
        content["application/json"] is not JsonObject media)
        throw new InvalidDataException("Unreviewed content media type.");
    CheckKeys(media, "schema");
    return new() { ["application/json"] = new JsonObject { ["schema"] = Schema(media["schema"]!) } };
}

static JsonNode IdentityDomainShape(JsonNode source, string path, string operation)
{
    var copy = source.DeepClone().AsObject();
    if (copy["properties"] is JsonObject properties)
    {
        copy["additionalProperties"] = true;
        foreach (var (name, child) in properties.ToArray())
            properties[name] = IdentityDomainShape(child!, path + "." + name, operation);
    }
    if (copy["items"] is { } items)
    {
        copy["items"] = IdentityDomainShape(items, path + "[]", operation);
        copy["x-secretkit-row-limit"] = path == ".roles" ? 100 : 1000;
    }
    if ((string?)copy["type"] == "string")
    {
        if (!(operation == "SearchMachineIdentitiesV2" && path == ".lastLoginTime")) copy.Remove("format");
        copy["x-secretkit-utf16-max"] = 16384;
    }
    return copy;
}

static void Lift(JsonNode media, string name, JsonObject models, JsonArray declarations, HashSet<string> branchTypes,
    JsonArray rotationAlternatives, bool management, Dictionary<string, string> sharedManagementShapes)
{
    JsonNode model = media["schema"]!;
    var projection = new WireProjection(name, declarations, branchTypes, rotationAlternatives, management, sharedManagementShapes);
    if (model["type"]?.GetValue<string>() is "array" or "string" or "number" or "integer" or "boolean")
    {
        string type = projection.Describe(model, name + "Value", "");
        declarations.Add(new JsonObject
        {
            ["Name"] = name,
            ["RootValue"] = true,
            ["PayloadType"] = type,
            ["RegisterPayloadType"] = branchTypes.Add(type),
            ["SchemaLiteral"] = JsonSerializer.Serialize(model.ToJsonString())
        });
    }
    else projection.Describe(model, name, "");
    media["schema"] = new JsonObject { ["$ref"] = "#/components/schemas/" + name };
    models.Add(name, model);
}

static bool HasArrayAlternative(JsonNode schema) =>
    schema["type"]?.GetValue<string>() == "array" ||
    new[] { "anyOf", "allOf" }.Any(key =>
        schema[key] is JsonArray branches && branches.Any(branch => HasArrayAlternative(branch!)));

static string ClrName(string wireName)
{
    // The pinned export has slash-separated Unix/Linux operation IDs.
    string name = Regex.Replace(wireName, @"[-/_.]+([a-zA-Z])", match => match.Groups[1].Value.ToUpperInvariant());
    if (!Regex.IsMatch(name, @"^[a-zA-Z_][a-zA-Z0-9_]*$"))
        throw new InvalidDataException("Unreviewed CLR identifier.");
    return char.ToUpperInvariant(name[0]) + name[1..];
}

static JsonObject Schema(JsonNode node)
{
    var result = new JsonObject();
    foreach (var (key, value) in node.AsObject())
    {
        switch (key)
        {
            case "description": case "example": case "examples": case "title": break;
            case "properties":
                var fields = new JsonObject();
                foreach (var (name, field) in value!.AsObject()) fields[name] = Schema(field!);
                result[key] = fields;
                break;
            case "items":
            case "additionalProperties" when value is JsonObject:
                result[key] = Schema(value!);
                break;
            case "anyOf":
            case "allOf":
                result[key] = new JsonArray(value!.AsArray().Select(x => (JsonNode)Schema(x!)).ToArray());
                break;
            case "not":
                result[key] = Schema(value!);
                break;
            case "pattern":
                // Reject patterns that the streaming branch matcher cannot run.
                _ = new Regex(value!.GetValue<string>(), RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
                result[key] = value.DeepClone();
                break;
            case "type":
            case "format":
            case "nullable":
            case "required":
            case "enum":
            case "default":
            case "minLength":
            case "maxLength":
            case "minimum":
            case "maximum":
            case "exclusiveMinimum":
            case "minItems":
            case "maxItems":
            case "additionalProperties" when value is JsonValue:
                result[key] = value?.DeepClone();
                break;
            default: throw new InvalidDataException($"Unreviewed schema keyword: {key}.");
        }
    }
    return result;
}

static void CheckKeys(JsonNode node, params string[] allowed)
{
    foreach (var (key, _) in node.AsObject())
        if (!allowed.Contains(key, StringComparer.Ordinal))
            throw new InvalidDataException($"Unreviewed OpenAPI member: {key}.");
}

static JsonObject Pick(JsonNode source, params string[] keys)
{
    var result = new JsonObject();
    foreach (string key in keys)
        if (source.AsObject().TryGetPropertyValue(key, out var value)) result[key] = value?.DeepClone();
    return result;
}

// Explicit operation IDs selected by matching the current Runtime interfaces to
// the pinned export, including the closed 30-profile rotation map. No routes or
// API revisions are inferred here.
static string[] RuntimeOperationIds() => """
    getSecretByNameV4 loginWithUniversalAuth renewIdentityAccessToken
    listSecretsV4 createSecretV4 updateSecretV4 createManySecretsV4 updateManySecretsV4 deleteManySecretsV4
    createEnvironment getEnvironmentById getEnvironmentBySlug updateEnvironment deleteEnvironment restoreEnvironment
    listSecretTags createSecretTag getSecretTagById getSecretTagBySlug updateSecretTag deleteSecretTag
    listSecretFolders createSecretFolder getSecretFolderById updateSecretFolder deleteSecretFolder updateSecretFoldersBatch moveSecretFolder
    listSecretImports createSecretImport getSecretImport updateSecretImport deleteSecretImport getRawSecretsFromImports
    listSecretValidationRules
    listStaticSecretsValidationRules createStaticSecretsValidationRule getStaticSecretsValidationRule updateStaticSecretsValidationRule deleteStaticSecretsValidationRule
    listDynamicSecretsValidationRules createDynamicSecretsValidationRule getDynamicSecretsValidationRule updateDynamicSecretsValidationRule deleteDynamicSecretsValidationRule
    listSecretRotationsValidationRules createSecretRotationsValidationRule getSecretRotationsValidationRule updateSecretRotationsValidationRule deleteSecretRotationsValidationRule
    listDynamicSecrets getDynamicSecret createDynamicSecret updateDynamicSecret deleteDynamicSecret
    listDynamicSecretLeases getDynamicSecretLease createDynamicSecretLease renewDynamicSecretLease revokeDynamicSecretLease
    loginWithAlicloudAuth loginWithAwsAuth loginWithAzureAuth loginWithGcpAuth loginWithJwtAuth loginWithKubernetesAuth
    loginWithLdapAuth loginWithOciAuth loginWithOidcAuth loginWithSpiffeAuth loginWithTlsCertAuth revokeIdentityAccessToken
    listSecretRotations
    getAuth0ClientSecretRotation rotateAuth0ClientSecretRotation updateAuth0ClientSecretRotation
    getAWSIAMUserSecretRotation rotateAWSIAMUserSecretRotation updateAWSIAMUserSecretRotation
    getAzureClientSecretRotation rotateAzureClientSecretRotation updateAzureClientSecretRotation
    getCloudflareAPITokenRotation rotateCloudflareAPITokenRotation updateCloudflareAPITokenRotation
    getCloudflareR2AccessKeyRotation rotateCloudflareR2AccessKeyRotation updateCloudflareR2AccessKeyRotation
    getConvexAccessKeyRotation rotateConvexAccessKeyRotation updateConvexAccessKeyRotation
    getDatabricksServicePrincipalSecretRotation rotateDatabricksServicePrincipalSecretRotation updateDatabricksServicePrincipalSecretRotation
    getDatadogAPIKeyRotation rotateDatadogAPIKeyRotation updateDatadogAPIKeyRotation
    getDatadogApplicationKeyRotation rotateDatadogApplicationKeyRotation updateDatadogApplicationKeyRotation
    getDBTServiceTokenRotation rotateDBTServiceTokenRotation updateDBTServiceTokenRotation
    getFireworksSecretRotation rotateFireworksSecretRotation updateFireworksSecretRotation
    getGCPServiceAccountKeyRotation rotateGCPServiceAccountKeyRotation updateGCPServiceAccountKeyRotation
    getHPiLOLocalAccountRotation rotateHPiLOLocalAccountRotation updateHPiLOLocalAccountRotation
    getLDAPPasswordRotation rotateLDAPPasswordRotation updateLDAPPasswordRotation
    getLiteLLMAPIKeyRotation rotateLiteLLMAPIKeyRotation updateLiteLLMAPIKeyRotation
    getMongoDBCredentialsRotation rotateMongoDBCredentialsRotation updateMongoDBCredentialsRotation
    getMicrosoftSQLServerCredentialsRotation rotateMicrosoftSQLServerCredentialsRotation updateMicrosoftSQLServerCredentialsRotation
    getMySQLCredentialsRotation rotateMySQLCredentialsRotation updateMySQLCredentialsRotation
    getOktaClientSecretRotation rotateOktaClientSecretRotation updateOktaClientSecretRotation
    getOpenRouterAPIKeyRotation rotateOpenRouterAPIKeyRotation updateOpenRouterAPIKeyRotation
    getOpenAIServiceAccountRotation rotateOpenAIServiceAccountRotation updateOpenAIServiceAccountRotation
    getOracleDBCredentialsRotation rotateOracleDBCredentialsRotation updateOracleDBCredentialsRotation
    getPostgreSQLCredentialsRotation rotatePostgreSQLCredentialsRotation updatePostgreSQLCredentialsRotation
    getRedisCredentialsRotation rotateRedisCredentialsRotation updateRedisCredentialsRotation
    getSalesforceOAuthCredentialsRotation rotateSalesforceOAuthCredentialsRotation updateSalesforceOAuthCredentialsRotation
    getSnowflakeUserKeyPairRotation rotateSnowflakeUserKeyPairRotation updateSnowflakeUserKeyPairRotation
    getStripeAPIKeyRotation rotateStripeAPIKeyRotation updateStripeAPIKeyRotation
    getSupabaseAPIKeyRotation rotateSupabaseAPIKeyRotation updateSupabaseAPIKeyRotation
    getUnix/LinuxLocalAccountRotation rotateUnix/LinuxLocalAccountRotation updateUnix/LinuxLocalAccountRotation
    getWindowsLocalAccountRotation rotateWindowsLocalAccountRotation updateWindowsLocalAccountRotation
    """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

static string[] ManagementOperationIds() => """
    accessSharedSecret addMachineIdentityToGroup addUserToGroup attachAlicloudAuth
    attachAwsAuth attachAzureAuth attachGcpAuth attachJwtAuth
    attachKubernetesAuth attachLdapAuth attachOciAuth attachOidcAuth
    attachSpiffeAuth attachTlsCertAuth attachTokenAuth attachUniversalAuth
    bulkDeleteOrgMemberships checkMicrosoftSQLServerCredentialsRotationCredentials checkMySQLCredentialsRotationCredentials checkPostgreSQLCredentialsRotationCredentials
    clearLdapAuthLockouts clearUniversalAuthLockouts countMachineIdentitiesV2 createEnvironment
    createGateway createGroup createIdentityAuthTemplate createIdentityProjectAdditionalPrivilege
    createIdentityProjectPermanentPrivilegeV1 createIdentityProjectTemporaryPrivilegeV1 createMachineIdentity createMicrosoftSQLServerCredentialsRotation
    createMySQLCredentialsRotation createOrganizationGroupMembership createOrganizationRole createPostgreSQLCredentialsRotation
    createProject createProjectGroupMembership createProjectIdentityMembership createProjectMachineIdentity
    createProjectRoleV1 createProjectTemplate createSecretTag createSharedSecret
    createTokenAuthToken createUniversalAuthClientSecret deleteAlicloudAuth deleteAwsAuth
    deleteAzureAuth deleteEnvironment deleteGcpAuth deleteGroup
    deleteIdentityAuthTemplate deleteIdentityAuthTemplateUsage deleteIdentityProjectAdditionalPrivilege deleteIdentityProjectAdditionalPrivilegeV1
    deleteJwtAuth deleteKubernetesAuth deleteLdapAuth deleteMachineIdentity
    deleteMicrosoftSQLServerCredentialsRotation deleteMySQLCredentialsRotation deleteOciAuth deleteOidcAuth
    deleteOrgMembership deleteOrganizationGroupMembership deleteOrganizationRole deletePostgreSQLCredentialsRotation
    deleteProject deleteProjectIdentityMembership deleteProjectMachineIdentity deleteProjectRoleV1
    deleteProjectTemplate deleteSecretTag deleteSharedSecret deleteSpiffeAuth
    deleteTlsCertAuth deleteTokenAuth deleteUniversalAuth getAlicloudAuth
    getAwsAuth getAzureAuth getEnvironmentById getEnvironmentBySlug
    getGateway getGcpAuth getGroupById getIdentityAuthTemplate
    getIdentityAuthTemplateUsage getIdentityProjectAdditionalPrivilege getIdentityProjectAdditionalPrivilegeBySlug getIdentityProjectAdditionalPrivilegeBySlugV1
    getJwtAuth getKubernetesAuth getLdapAuth getMachineIdentityById
    getMachineIdentityDetails getMicrosoftSQLServerCredentialsRotation getMicrosoftSQLServerCredentialsRotationByName getMicrosoftSQLServerCredentialsRotationGeneratedCredentials
    getMySQLCredentialsRotation getMySQLCredentialsRotationByName getMySQLCredentialsRotationGeneratedCredentials getOciAuth
    getOidcAuth getOrganizationAuditLogSettings getOrganizationGroupMembership getOrganizationRoleById
    getOrganizationRoleBySlug getPostgreSQLCredentialsRotation getPostgreSQLCredentialsRotationByName getPostgreSQLCredentialsRotationGeneratedCredentials
    getProjectAuditLogSettings getProjectById getProjectBySlug getProjectGroupMembership
    getProjectIdentityMembershipById getProjectMachineIdentityById getProjectMembershipByUsername getProjectRoleByIdV1
    getProjectRoleBySlugV1 getProjectTemplateById getSecretTagById getSecretTagBySlug
    getSharedSecretById getSpiffeAuth getTlsCertAuth getTokenAuth
    getTokenAuthTokenById getTokenAuthTokens getUniversalAuth getUniversalAuthClientSecret
    inviteProjectMembers listAvailableOrganizationGroups listAvailableOrganizationIdentities listAvailableProjectIdentities
    listGroupMachineIdentities listGroupMembers listGroupProjects listGroupUsers
    listGroups listIdentityAuthTemplates listIdentityProjectAdditionalPrivileges listIdentityProjectAdditionalPrivilegesV1
    listMachineIdentities listMicrosoftSQLServerCredentialsRotations listMySQLCredentialsRotations listOrgIdentityMemberships
    listOrgMemberships listOrganizationAuditLogs listOrganizationGroupMemberships listOrganizationRoles
    listPostgreSQLCredentialsRotations listProjectGroupMemberships listProjectIdentityMemberships listProjectIntegrationAuthorizations
    listProjectIntegrations listProjectMachineIdentities listProjectMemberships listProjectRolesV1
    listProjectTemplates listProjects listSecretRotationOptions listSecretRotations
    listSecretTags listSharedSecrets listUniversalAuthClientSecrets mintGatewayEnrollmentToken
    moveMicrosoftSQLServerCredentialsRotation moveMySQLCredentialsRotation movePostgreSQLCredentialsRotation refreshSpiffeBundle
    removeMachineIdentityFromGroup removeProjectGroupMembership removeProjectMembers removeUserFromGroup
    restoreEnvironment revokeTokenAuthToken revokeUniversalAuthClientSecret searchIdentityAuthTemplates
    searchMachineIdentitiesV2 updateAlicloudAuth updateAwsAuth updateAzureAuth
    updateEnvironment updateGateway updateGcpAuth updateGroup
    updateIdentityAuthTemplate updateIdentityProjectAdditionalPrivilege updateIdentityProjectAdditionalPrivilegeV1 updateJwtAuth
    updateKubernetesAuth updateLdapAuth updateMachineIdentity updateMicrosoftSQLServerCredentialsRotation
    updateMySQLCredentialsRotation updateOciAuth updateOidcAuth updateOrgMembership
    updateOrganizationAuditLogSettings updateOrganizationGroupMembership updateOrganizationRole updatePostgreSQLCredentialsRotation
    updateProject updateProjectAuditLogSettings updateProjectGroupMembership updateProjectIdentityMembership
    updateProjectMachineIdentity updateProjectMembership updateProjectRoleV1 updateProjectTemplate
    updateSecretTag updateSpiffeAuth updateTlsCertAuth updateTokenAuth
    updateTokenAuthToken updateUniversalAuth
    listProxiedServices createProxiedService getProxiedService updateProxiedService deleteProxiedService getProxiedServiceBySlug
    """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);


// CLR projection is local policy. The schema above remains the wire authority,
// including constrained primitive types that intentionally have broader CLR types.
sealed class WireProjection(string root, JsonArray declarations, HashSet<string> branchTypes,
    JsonArray rotationAlternatives, bool management, Dictionary<string, string> sharedManagementShapes)
{
    private int? _rotationVariant;
    private static readonly HashSet<string> MaterialFields = """
        accessKey accessToken adminPrivateKey apiKey apiToken applicationKey authorization bindpass
        clientSecret clusterToken consumerSecret iamRequestBody iamRequestHeaders jwt managementKey
        password privateKey secret secretAccessKey secretValue serviceAccountKey serviceToken Signature
        """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

    private bool IsInput => root.EndsWith("Input", StringComparison.Ordinal);
    private bool IsNamedRead => root == "GetSecretByNameV4Result";
    internal static bool IdentityResult(string name) => name is "CreateProjectMachineIdentityResult" or
        "ListProjectMachineIdentitiesResult" or
        "UpdateProjectMachineIdentityResult" or
        "DeleteProjectMachineIdentityResult" or
        "GetProjectMachineIdentityByIdResult" or
        "CreateMachineIdentityResult" or
        "ListMachineIdentitiesResult" or
        "UpdateMachineIdentityResult" or
        "DeleteMachineIdentityResult" or
        "GetMachineIdentityByIdResult" or
        "GetMachineIdentityDetailsResult" or
        "SearchMachineIdentitiesV2Result";
    internal static bool GroupResult(string root) => root is "CreateGroupResult" or "GetGroupByIdResult" or "UpdateGroupResult" or
        "DeleteGroupResult" or "ListGroupsResult" or "ListGroupMembersResult" or "ListGroupProjectsResult" or "ListGroupUsersResult" or
        "ListGroupMachineIdentitiesResult" or "AddUserToGroupResult" or "RemoveUserFromGroupResult" or "AddMachineIdentityToGroupResult" or
        "RemoveMachineIdentityFromGroupResult" or "ListAvailableOrganizationIdentitiesResult" or "ListAvailableOrganizationGroupsResult" or "ListOrganizationRolesResult";

    internal static bool MembershipOperation(string name) => name is "ListOrganizationGroupMemberships" or
        "CreateOrganizationGroupMembership" or
        "GetOrganizationGroupMembership" or
        "UpdateOrganizationGroupMembership" or
        "DeleteOrganizationGroupMembership" or
        "ListProjectMemberships" or
        "InviteProjectMembers" or
        "RemoveProjectMembers" or
        "GetProjectMembershipByUsername" or
        "UpdateProjectMembership" or
        "CreateProjectIdentityMembership" or
        "UpdateProjectIdentityMembership" or
        "DeleteProjectIdentityMembership" or
        "GetProjectIdentityMembershipById" or
        "ListProjectIdentityMemberships" or
        "ListAvailableProjectIdentities" or
        "ListProjectGroupMemberships" or
        "CreateProjectGroupMembership" or
        "GetProjectGroupMembership" or
        "UpdateProjectGroupMembership" or
        "RemoveProjectGroupMembership" or
        "ListOrgMemberships" or
        "BulkDeleteOrgMemberships" or
        "UpdateOrgMembership" or
        "DeleteOrgMembership" or
        "ListOrgIdentityMemberships";
    internal static bool ProjectTemplateResult(string name) => name is "ListProjectTemplatesResult" or "CreateProjectTemplateResult" or
        "GetProjectTemplateByIdResult" or "UpdateProjectTemplateResult" or "DeleteProjectTemplateResult";
    private bool TemplateDateText => management && (root == "ListOrganizationAuditLogsResult" || ProjectTemplateResult(root) || GroupResult(root) || IdentityResult(root) || root is "GetGroupByIdMetadata" or "ListGroupsMetadata" or "GetIdentityAuthTemplateResult" or "CreateIdentityAuthTemplateResult" or
        "UpdateIdentityAuthTemplateResult" or "ListIdentityAuthTemplatesResult" or "SearchIdentityAuthTemplatesResult");
    internal static string? ProjectKind(string prefix) => prefix switch
    {
        "CreateProject" or "ListProjects" or "GetProjectById" or "GetProjectBySlug" or "UpdateProject" or "DeleteProject" => "Project",
        "ListProjectIntegrationAuthorizations" => "Authorization",
        "ListProjectIntegrations" => "Integration",
        "ListProjectRolesV1" => "Role",
        "CreateEnvironment" or "GetEnvironmentById" or "GetEnvironmentBySlug" or "UpdateEnvironment" or "DeleteEnvironment" or "RestoreEnvironment" => "Environment",
        "CreateSecretTag" or "ListSecretTags" or "GetSecretTagById" or "GetSecretTagBySlug" or "UpdateSecretTag" or "DeleteSecretTag" => "Tag",
        _ => null
    };
    private bool ProjectPublic => management && root.EndsWith("PublicRow", StringComparison.Ordinal);
    private bool IsRoleEvidence => management && root is ("GetOrganizationRoleByIdEvidence" or "CreateProjectRoleV1Evidence");
    private string? WorkloadView(string path) => management && root.EndsWith("Result", StringComparison.Ordinal) &&
        path is "identityJwtAuth" or "identityOidcAuth" or "identityKubernetesAuth" or "identityLdapAuth" or "identityTlsCertAuth"
            ? "I" + MemberName(path) : null;
    private static readonly HashSet<string> ManagementMaterialFields = """
        bindPass ldapCaCertificate bundle caCert caCertificate tokenReviewerJwt token
        sharedSecretLink placeholderValue createUserStatement rotationStatement
        """.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);

    internal string Describe(JsonNode schema, string name, string path)
    {
        if (!management || path.Length == 0 || path == "secretRotation" ||
            schema["type"]?.GetValue<string>() != "object")
            return DescribeCore(schema, name, path);
        // Identical nested shapes share a private CLR type only within the same
        // input/output and material-projection policy. Authoritative schemas
        // remain intact in each operation; only generated declarations are shared.
        string key = $"{IsInput}:{IsRoleEvidence}:{root.EndsWith("GeneratedCredentialsResult", StringComparison.Ordinal)}:" +
            $"{root == "ListSecretRotationsResult" && path == "secretRotations[]"}:" +
            $"{path.Contains("secretMetadata", StringComparison.Ordinal)}:{TemplateDateText}:{ProjectPublic}:{IdentityResult(root)}:{WorkloadView(path)}:{schema.ToJsonString()}";
        if (sharedManagementShapes.TryGetValue(key, out string? shared)) return shared;
        string type = DescribeCore(schema, name, path);
        sharedManagementShapes.Add(key, type);
        return type;
    }

    private string DescribeCore(JsonNode schema, string name, string path)
    {
        if (root == "ListOrganizationAuditLogsResult" && path is ("auditLogs[].actor.metadata" or "auditLogs[].event.metadata") && schema.AsObject().Count == 0)
            return "AuditMetadataPresence";
        if (ProjectPublic && path is ("metadata" or "roles[].permissions") && schema["type"] is null)
            return "IdentityPermissionPresence";
        if (IdentityResult(root) && path.EndsWith("customRole.permissions", StringComparison.Ordinal) && schema.AsObject().Count == 0)
            return "IdentityPermissionPresence";
        if (management && !IsInput && path == "identityTlsCertAuth.encryptedCaCertificate")
            return schema.AsObject().Count == 0 ? "ProtectedJsonToken" :
                throw new InvalidDataException("Unreviewed encrypted CA wire shape.");
        if (!IsInput && path == "secretRotation")
        {
            int[] matches = rotationAlternatives.Select((variant, index) => (variant, index))
                .Where(entry => JsonNode.DeepEquals(entry.variant, schema)).Select(entry => entry.index + 1).ToArray();
            if (matches.Length != 1)
                throw new InvalidDataException($"Rotation detail differs from its list contract: {root}.");
            _rotationVariant = matches[0];
            return "ListSecretRotationsResultSecretRotationsItem";
        }
        if (schema["anyOf"] is JsonArray alternatives)
        {
            bool single = root is "CreateSecretV4Result" or "UpdateSecretV4Result";
            bool bulk = root is "CreateManySecretsV4Result" or "UpdateManySecretsV4Result" or "DeleteManySecretsV4Result";
            if (path.Length == 0 && (single || bulk))
            {
                // The adapter consumes effect evidence, not a full returned
                // resource. The authoritative union still remains in schemas.
                string[] envelopes = alternatives.Select(variant =>
                    variant?["properties"]?.AsObject().Single().Key ?? "").ToArray();
                if (!envelopes.SequenceEqual([bulk ? "secrets" : "secret", "approval"]))
                    throw new InvalidDataException("Unreviewed static acknowledgement envelope.");
                declarations.Add(new JsonObject
                {
                    ["Name"] = name,
                    [bulk ? "BulkAcknowledgement" : "StaticAcknowledgement"] = true,
                    ["SkipAdditional"] = true,
                    ["Properties"] = new JsonArray()
                });
                return name;
            }
            if (alternatives.Count == 0)
                throw new InvalidDataException($"Empty union: {root}/{path}.");
            var variants = new JsonArray();
            for (int i = 0; i < alternatives.Count; i++)
            {
                JsonNode variant = alternatives[i]!;
                string suffix = (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
                string type = Describe(variant, name + "Variant" + suffix, path);
                bool reference = IsReference(type);
                variants.Add(new JsonObject
                {
                    ["Number"] = i + 1,
                    ["Type"] = type,
                    ["Reference"] = reference,
                    ["RegisterType"] = branchTypes.Add(type),
                    ["SchemaLiteral"] = JsonSerializer.Serialize(variant.ToJsonString())
                });
            }
            declarations.Add(new JsonObject
            {
                ["Name"] = name,
                ["Variants"] = variants,
                ["RegisterType"] = branchTypes.Add(name),
                ["RotationUnion"] = root == "ListSecretRotationsResult" && path == "secretRotations[]"
            });
            return name;
        }
        return schema["type"]?.GetValue<string>() switch
        {
            "object" when schema["additionalProperties"] is JsonObject values =>
                $"Dictionary<string, {Describe(values, name + "Value", path + ".*")}>",
            "object" => DescribeObject(schema, name, path),
            "array" => $"{Describe(schema["items"]!, name + "Item", path + "[]")}{NullableSuffix(schema["items"]!)}[]",
            "number" when (IsNamedRead && path == "secret.version") ||
                (root == "GetRawSecretsFromImportsResult" && path == "secrets[].secrets[].version") => "WireVersion",
            "number" => management ? "global::SecretKit.Infisical.Management.ManagementNumber" : "double",
            "integer" => "long",
            "boolean" => "bool",
            "string" => StringType(schema, path),
            null when schema.AsObject().All(property => property.Key == "nullable") => "WireOpenValue",
            _ => throw new InvalidDataException($"Unreviewed CLR shape: {root}/{path}.")
        };
    }

    private string DescribeObject(JsonNode schema, string name, string path)
    {
        bool rotationMetadata = root == "ListSecretRotationsResult" && path == "secretRotations[]";
        if (rotationMetadata) ValidateRotationMetadata(schema);
        if (schema["additionalProperties"]?.GetValue<bool>() != false)
            throw new InvalidDataException($"Unreviewed open object: {root}/{path}.");
        if (IsRoleEvidence)
        {
            // Only CLR evidence changes. The strict DTO and authoritative required list remain intact.
            var fields = new JsonArray();
            foreach (var (wire, child) in schema["properties"]!.AsObject())
            {
                string member = MemberName(wire);
                bool nested = path == "" && wire == "role";
                bool permissions = path == "role" && wire == "permissions";
                string type = child!["type"]?.GetValue<string>() switch
                {
                    "object" when nested => Describe(child, name + member, wire),
                    "array" when permissions => "IReadOnlyList<global::SecretKit.Infisical.Management.RolePermissionSummary>",
                    "string" when path == "role" => "string",
                    _ => throw new InvalidDataException($"Unreviewed role evidence: {path}/{wire}.")
                };
                fields.Add(new JsonObject
                {
                    ["Name"] = member,
                    ["Wire"] = wire,
                    ["Type"] = type,
                    ["Nested"] = nested,
                    ["Permissions"] = permissions,
                    ["Nullable"] = child["nullable"]?.GetValue<bool>() == true,
                    // The public role summary distinguishes omitted permissions from a returned empty array.
                    ["Required"] = !permissions && schema["required"]!.AsArray().Any(v => v!.GetValue<string>() == wire),
                    ["SchemaLiteral"] = nested ? null : JsonSerializer.Serialize((permissions ? child["items"]! : child).ToJsonString())
                });
            }
            declarations.Add(new JsonObject { ["Name"] = name, ["RoleEvidence"] = true, ["Properties"] = fields });
            return name;
        }
        if (path.Length == 0 && DynamicResultFields(root) is { } evidence)
        {
            var evidenceProperties = new JsonArray();
            foreach (var (member, wire, type) in evidence)
            {
                if (schema["properties"]?[wire] is null)
                    throw new InvalidDataException("Unreviewed dynamic response envelope.");
                evidenceProperties.Add(new JsonObject
                {
                    ["Name"] = member,
                    ["Wire"] = wire,
                    ["Type"] = type,
                    ["PresenceName"] = "Has" + member
                });
            }
            declarations.Add(new JsonObject
            {
                ["Name"] = name,
                ["SkipAdditional"] = true,
                ["DynamicEvidence"] = true,
                ["Properties"] = evidenceProperties
            });
            return name;
        }
        if (root == "ListDynamicSecretsResult" && path.Length == 0)
        {
            if (schema["properties"]?["dynamicSecrets"]?["items"]?["type"]?.GetValue<string>() != "object")
                throw new InvalidDataException("Unreviewed dynamic definition list envelope.");
            declarations.Add(new JsonObject
            {
                ["Name"] = name,
                ["SkipAdditional"] = true,
                ["Properties"] = new JsonArray
                {
                    new JsonObject { ["Name"] = "DynamicSecrets", ["Wire"] = "dynamicSecrets",
                        ["Type"] = "DynamicDefinitionWireRow?[]?", ["PresenceName"] = "HasDynamicSecrets" }
                }
            });
            return name;
        }
        if (root == "ListSecretsV4Result" && path.Length == 0)
        {
            // Inventory publishes observations rather than the provider's full
            // secret representation. Lift still retains the original schema.
            var fields = schema["properties"]?.AsObject();
            if (fields?.Count != 2 || fields["secrets"]?["type"]?.GetValue<string>() != "array" ||
                fields["imports"]?["type"]?.GetValue<string>() != "array")
                throw new InvalidDataException("Unreviewed inventory response envelope.");
            declarations.Add(new JsonObject
            {
                ["Name"] = name,
                ["SkipAdditional"] = true,
                ["Properties"] = new JsonArray
                {
                    new JsonObject { ["Name"] = "Secrets", ["Wire"] = "secrets",
                        ["Type"] = "InventoryField<InventoryWireRow>[]?", ["PresenceName"] = "HasSecrets" },
                    new JsonObject { ["Name"] = "Imports", ["Wire"] = "imports",
                        ["Type"] = "InventoryField<InventoryField<InventoryWireImport>[]>", ["PresenceName"] = "HasImports" }
                }
            });
            return name;
        }
        name = IsNamedRead ? path switch
        {
            "secret" => "Secret",
            "secret.actor" => "Actor",
            "secret.tags[]" => "Tags",
            "secret.secretMetadata[]" => "SecretMetadata",
            _ => name
        } : name;
        var required = schema["required"]?.AsArray().Select(v => v!.GetValue<string>())
            .ToHashSet(StringComparer.Ordinal) ?? [];
        var properties = new JsonArray();
        var memberNames = new HashSet<string>(StringComparer.Ordinal) { name };
        var declaredNames = schema["properties"]?.AsObject().Select(property => MemberName(property.Key))
            .ToHashSet(StringComparer.Ordinal) ?? [];
        foreach (var (wire, value) in schema["properties"]?.AsObject() ?? [])
        {
            string member = MemberName(wire);
            string presenceName = declaredNames.Contains("Has" + member) ? member + "IsSpecified" : "Has" + member;
            bool isRequired = required.Remove(wire);
            if (!memberNames.Add(member) || (!isRequired && !memberNames.Add(presenceName)))
                throw new InvalidDataException($"Ambiguous CLR property: {root}/{path}/{wire}.");
            JsonNode shape = value!;
            string type = Describe(shape, name + member, path.Length == 0 ? wire : $"{path}.{wire}");
            string nullable = NullableSuffix(shape);
            bool optionalValue = !isRequired &&
                (IsInput ? nullable.Length != 0 || type == "WireOpenValue" : management);
            bool omitNull = IsInput && !isRequired && !optionalValue;
            bool uuid = shape["format"]?.GetValue<string>() == "uuid";
            bool nonNullOptional = optionalValue && !IsInput && nullable.Length == 0 && type is not ("WireOpenValue" or "IdentityPermissionPresence" or "AuditMetadataPresence");
            string? converter = optionalValue ?
                $"{(nonNullOptional ? "WireOptionalNonNullConverter" : "WireOptionalConverter")}<{type}>" : null;
            if (!optionalValue && type == "global::SecretKit.Infisical.Management.ManagementNumber")
                converter = "ManagementNumberWireConverter";
            if ((TemplateDateText || ProjectPublic) && (string?)shape["format"] == "date-time")
                converter = optionalValue ? "OptionalIdentityDateTextConverter" : "TemplateDateTextConverter";
            if (uuid)
                converter = optionalValue ?
                    nonNullOptional ? "WireOptionalNonNullUuidConverter" : "WireOptionalUuidConverter" :
                    type == "WireText" ? "WireUuidTextConverter" : "WireUuidStringConverter";
            properties.Add(new JsonObject
            {
                ["Name"] = member,
                ["Wire"] = wire,
                ["Required"] = isRequired,
                ["PresenceName"] = presenceName,
                ["Type"] = optionalValue ? $"WireOptional<{type}>" : type + (omitNull ? "?" : nullable),
                ["OmitNull"] = omitNull,
                ["OptionalValue"] = optionalValue,
                ["RejectNull"] = nullable.Length == 0 &&
                    (IsReference(type) || (omitNull && type != "WireOpenValue")),
                ["PayloadType"] = type,
                ["RegisterOptionalType"] = optionalValue && branchTypes.Add(type),
                ["Converter"] = converter,
                ["Initialize"] = !optionalValue && IsReference(type) && !isRequired && !omitNull && nullable.Length == 0,
                ["HasMaximumLength"] = shape["maxLength"] is not null,
                ["MinimumLength"] = shape["minLength"]?.DeepClone() ?? JsonValue.Create(0),
                ["MaximumLength"] = shape["maxLength"]?.DeepClone()
            });
        }
        if (required.Count != 0) throw new InvalidDataException($"Required fields lack schemas: {root}/{path}.");
        string? workloadView = WorkloadView(path);
        declarations.Add(new JsonObject
        {
            ["Name"] = name,
            ["Properties"] = properties,
            ["RotationMetadata"] = rotationMetadata,
            ["OptionalResponseValues"] = management && !IsInput,
            ["RotationResponse"] = path.Length == 0 && _rotationVariant is not null,
            ["RotationVariant"] = path.Length == 0 ? _rotationVariant : null,
            ["SkipAdditional"] = path.Length == 0 &&
                (root.StartsWith("LoginWith", StringComparison.Ordinal) || root == "RenewIdentityAccessTokenResult") &&
                !IsInput
        });
        if (workloadView is not null)
        {
            declarations[^1]!["WorkloadView"] = workloadView;
            declarations[^1]!["DeclareWorkloadView"] = path is "identityLdapAuth" or "identityTlsCertAuth" ?
                root.StartsWith("Attach", StringComparison.Ordinal) : root.StartsWith("Delete", StringComparison.Ordinal);
        }
        return name;
    }

    private static (string Member, string Wire, string Type)[]? DynamicResultFields(string result) => result switch
    {
        "GetDynamicSecretResult" or "CreateDynamicSecretResult" or "UpdateDynamicSecretResult" or
        "DeleteDynamicSecretResult" => [("DynamicSecret", "dynamicSecret", "DynamicDefinitionWireRow?")],
        "ListDynamicSecretLeasesResult" => [("Leases", "leases", "DynamicLeaseWireRow?[]?")],
        "GetDynamicSecretLeaseResult" => [("Lease", "lease", "DynamicLeaseDetailWireRow?")],
        "RenewDynamicSecretLeaseResult" or "RevokeDynamicSecretLeaseResult" => [("Lease", "lease", "DynamicLeaseWireRow?")],
        "CreateDynamicSecretLeaseResult" =>
        [
            ("Lease", "lease", "DynamicLeaseWireRow?"),
            ("DynamicSecret", "dynamicSecret", "DynamicDefinitionWireRow?"),
            ("Data", "data", "DynamicSqlLeaseData?")
        ],
        _ => null
    };

    private static void ValidateRotationMetadata(JsonNode schema)
    {
        var required = schema["required"]!.AsArray().Select(value => value!.GetValue<string>())
            .ToHashSet(StringComparer.Ordinal);
        JsonObject fields = schema["properties"]!.AsObject();
        foreach (string name in new[] { "id", "projectId", "type", "rotationStatus" })
            Check(name, "string", true, false);
        foreach (string name in new[] { "lastRotationAttemptedAt", "lastRotatedAt" })
            Check(name, "string", true, false, "date-time");
        Check("nextRotationAt", "string", false, true, "date-time");
        Check("lastRotationJobId", "string", false, true);
        Check("isAutoRotationEnabled", "boolean", false, false);
        Check("isLastRotationManual", "boolean", false, false);
        Check("rotationInterval", "number", true, false);
        foreach ((string name, string member) in new[] { ("environment", "slug"), ("folder", "path") })
        {
            Check(name, "object", true, false);
            JsonNode child = fields[name]!;
            if (!child["required"]!.AsArray().Any(value => value!.GetValue<string>() == member) ||
                child["properties"]![member]!["type"]!.GetValue<string>() != "string" ||
                child["properties"]![member]!["nullable"]?.GetValue<bool>() == true)
                throw new InvalidDataException("Rotation metadata coordinate shape changed.");
        }

        void Check(string name, string type, bool presence, bool nullable, string? format = null)
        {
            if (fields[name] is not { } field || field["type"]?.GetValue<string>() != type ||
                required.Contains(name) != presence || (field["nullable"]?.GetValue<bool>() == true) != nullable ||
                (format is not null && field["format"]?.GetValue<string>() != format))
                throw new InvalidDataException("Rotation metadata field shape changed: " + name);
        }
    }

    private string StringType(JsonNode schema, string path)
    {
        string field = path[(path.LastIndexOf('.') + 1)..];
        if (!IsInput && !management && field == "message") return "WireText";
        if (MaterialFields.Contains(field)) return "SecretMaterial";
        if (management && (ManagementMaterialFields.Contains(field) ||
            field == "username" && root.EndsWith("GeneratedCredentialsResult", StringComparison.Ordinal)))
            return "SecretMaterial";
        if (schema["format"]?.GetValue<string>() == "date-time") return TemplateDateText || ProjectPublic ? "string" : "DateTimeOffset";
        // Formats such as uuid and uri remain schema facts, not CLR coercions.
        if (IsNamedRead && path is not ("secret.id" or "secret.workspace" or "secret.environment" or
            "secret.type" or "secret.secretKey" or "secret.secretPath")) return "WireText";
        if (field is "secretComment" or "secretReminderNote" ||
            (field == "value" && path.Contains("secretMetadata", StringComparison.Ordinal))) return IsInput ? "SecretMaterial" : "WireText";
        return "string";
    }

    private bool IsReference(string type) => type is "string" or "SecretMaterial" ||
        type.EndsWith("[]", StringComparison.Ordinal) || type.StartsWith("Dictionary<", StringComparison.Ordinal) ||
        sharedManagementShapes.Values.Contains(type, StringComparer.Ordinal) ||
        declarations.Any(model => model?["Name"]?.GetValue<string>() == type);

    private static string NullableSuffix(JsonNode schema) => schema["nullable"]?.GetValue<bool>() == true ? "?" : "";

    private static string MemberName(string wire)
    {
        string name = Regex.Replace(wire, @"[-.]+([a-zA-Z])", match => match.Groups[1].Value.ToUpperInvariant());
        if (name.StartsWith('$')) name = "Dollar" + char.ToUpperInvariant(name[1]) + name[2..];
        if (!Regex.IsMatch(name, @"^[a-zA-Z_][a-zA-Z0-9_]*$"))
            throw new InvalidDataException("Unreviewed CLR property name.");
        return char.ToUpperInvariant(name[0]) + name[1..];
    }
}
