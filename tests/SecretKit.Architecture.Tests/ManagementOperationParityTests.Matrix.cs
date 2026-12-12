using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    [Test]
    public async Task MaintainedDescriptorMatrixMatchesAdmissionAndCompiledWireSelections()
    {
        using JsonDocument matrix = Open(MatrixPath);
        await VerifyMatrix(matrix.RootElement);
    }

    [Test]
    [Arguments("missing-member", "matrix public member keys")]
    [Arguments("repointed-branch", "compiled wire selection")]
    [Arguments("wrong-repeated-query", "repeated query keys")]
    [Arguments("wrong-reader-type", "configured reader")]
    [Arguments("swapped-reader-arguments", "configured reader")]
    [Arguments("delete-role-writer", "project identity resolved binding")]
    [Arguments("delete-role-target", "project identity resolved binding")]
    [Arguments("delete-post-grant", "project identity resolved binding")]
    public async Task MaintainedDescriptorMatrixRejectsIncorrectRows(string change, string expected)
    {
        // Mutate an in-memory copy, never the tracked matrix or its independent inputs.
        JsonNode copy = JsonNode.Parse(File.ReadAllText(Path.Combine(Root, MatrixPath)))!;
        JsonArray members = copy["members"]!.AsArray();
        if (change == "missing-member")
        {
            members.RemoveAt(members.IndexOf(members.First(row => (string?)row!["kind"] == "factory")));
        }
        else if (change == "repointed-branch")
        {
            JsonArray wire = copy["wire"]!.AsArray();
            JsonNode member = members.First(row => row!["branches"]!.AsArray().Count == 1 &&
                wire.Any(reverse => (string?)reverse!["wireId"] == (string?)row["branches"]![0]!["wireId"] &&
                    reverse["uses"]!.AsArray().Count > 1))!;
            JsonNode branch = member["branches"]![0]!;
            var oldWire = copy["wire"]!.AsArray().Single(row => (string?)row!["wireId"] == (string?)branch["wireId"])!;
            var newWire = copy["wire"]!.AsArray().First(row => row != oldWire && row!["uses"]!.AsArray().Count > 0)!;
            JsonArray oldUses = oldWire["uses"]!.AsArray();
            JsonNode use = oldUses.Single(row => (string?)row!["key"] == (string?)member["key"] &&
                (string?)row["selector"] == (string?)branch["selector"])!;
            oldUses.Remove(use);
            newWire["uses"]!.AsArray().Add(use);
            foreach (string field in new[] { "wireId", "method", "path" })
                branch[field] = newWire[field]!.DeepClone();
        }
        else
        {
            JsonNode Branch(string member) => members.Single(row =>
                ((string)row!["key"]!).Contains("." + member + "(", StringComparison.Ordinal))!["branches"]![0]!;
            var group = Branch("ListOrganizationGroups");
            var delete = Branch("RemoveProjectIdentity");
            var create = Branch("AddProjectIdentity");
            switch (change)
            {
                case "wrong-repeated-query":
                    group["repeatedQueryKeys"]!.AsArray().Add("search");
                    break;
                case "wrong-reader-type":
                    group["response"]!["configuredReader"]!["type"] = group["response"]!["readerType"]!.DeepClone();
                    break;
                case "swapped-reader-arguments":
                    group["response"]!["configuredReader"]!["arguments"] = new JsonArray("limit", "offset");
                    break;
                case "delete-role-writer":
                    delete["request"]!["writer"] = create["request"]!["writer"]!.DeepClone();
                    break;
                case "delete-role-target":
                    delete["target"] = create["target"]!.DeepClone();
                    break;
                case "delete-post-grant":
                    delete["grantOperation"] = create["grantOperation"]!.DeepClone();
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(change));
            }
        }

        using JsonDocument altered = JsonDocument.Parse(copy.ToJsonString());
        InvalidDataException? failure = null;
        try { await VerifyMatrix(altered.RootElement); }
        catch (InvalidDataException error) { failure = error; }
        await Assert.That(failure?.Message.StartsWith(expected + ":", StringComparison.Ordinal) == true)
            .IsTrue().Because(failure?.Message ?? "The corrupted matrix passed.");
    }

    private static async Task VerifyMatrix(JsonElement matrix)
    {
        Require(matrix.GetProperty("schemaVersion").GetInt32() == 1, "descriptor matrix schema");
        AdmissionRow[] admission = Admission();
        var (factories, executor) = PublicOperations();
        var methods = factories.Append(executor).ToDictionary(MemberId, StringComparer.Ordinal);
        var admitted = admission.ToDictionary(row => row.Member, StringComparer.Ordinal);
        WireOperation[] selections = WireOperations();
        var selected = selections.ToDictionary(row => row.Id, StringComparer.Ordinal);
        JsonElement[] members = matrix.GetProperty("members").EnumerateArray().ToArray();
        RequireSame("matrix public member keys", expected: methods.Keys, actual: members.Select(row => Text(row, "key")));
        Dictionary<string, string> compiled = await CompiledLinks(factories, selections);
        Dictionary<string, SourceBinding> source = SourceBindings();
        Require(source.Values.Count(site => site.Reader is not null) == 14, "configured reader site census");
        using var compiledEvidence = new CompiledWireEvidence(executor.DeclaringType!.Assembly.Location);
        var observed = new HashSet<string>(StringComparer.Ordinal);
        int configuredBranches = 0;
        var forward = new List<(string Key, string Selector, string WireId)>();
        foreach (JsonElement row in members)
        {
            string key = Text(row, "key");
            var method = methods[key];
            bool isExecutor = method == executor;
            Require(Text(row, "admissionId") == admitted[key].Id, $"admission mapping: {key}");
            Require(Text(row, "kind") == (isExecutor ? "executor" : "factory") &&
                row.GetProperty("genericArity").GetInt32() == method.GetGenericArguments().Length &&
                Text(row, "returnType") == TypeName(method.ReturnType), $"compiled signature: {key}");
            if (!isExecutor)
                Require(Text(row, "executorSelector") == "factory." + admitted[key].Id, $"executor selector: {key}");
            else
                Require(Text(row, "dispatchPolicy") == "management-execute-once", "executor dispatch policy");

            JsonElement[] branches = row.GetProperty("branches").EnumerateArray().ToArray();
            string[] selectors = branches.Select(branch => Text(branch, "selector")).ToArray();
            RequireSame($"wire branch selectors: {key}", expected: isExecutor ? [] : ["default"], actual: selectors);
            RequireSame($"compiled wire selection: {key}", expected: isExecutor ? [] : [compiled[key]],
                actual: branches.Select(branch => Text(branch, "wireId")));
            foreach (JsonElement branch in branches)
            {
                string wireId = Text(branch, "wireId");
                RequireWire(branch, selected[wireId]);
                RequireBranchContract(branch, selected[wireId]);
                RequireRepeatKeys(branch, compiledEvidence.RepeatKeys(method), selected[wireId], method.Name);
                RequireSourceBinding(branch, method.Name, source, observed);
                if (branch.GetProperty("response").GetProperty("configuredReader").ValueKind != JsonValueKind.Null)
                    configuredBranches++;
                if (ProjectIdentityBinding.For(method) is { } identity)
                    identity.RequireMatrix(branch);
                forward.Add((key, Text(branch, "selector"), wireId));
            }
        }
        RequireSame("configured reader source binding sites", expected: source.Keys, actual: observed);
        // Two shared SQL source bindings are each selected by three public dialect factories.
        Require(configuredBranches == 18, "configured reader branch census");

        JsonElement[] reverseRows = matrix.GetProperty("wire").EnumerateArray().ToArray();
        RequireSame("matrix wire keys", expected: selected.Keys, actual: reverseRows.Select(row => Text(row, "wireId")));
        var reverse = new List<(string Key, string Selector, string WireId)>();
        var compiledUses = compiled.Values.ToHashSet(StringComparer.Ordinal);
        foreach (JsonElement row in reverseRows)
        {
            string wireId = Text(row, "wireId");
            RequireWire(row, selected[wireId]);
            JsonElement[] uses = row.GetProperty("uses").EnumerateArray().ToArray();
            Require((uses.Length > 0) == compiledUses.Contains(wireId), $"compiled reverse use: {wireId}");
            bool explained = row.TryGetProperty("unusedReason", out var reason) &&
                reason.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(reason.GetString());
            Require(explained == (uses.Length == 0), $"unused wire explanation: {wireId}");
            reverse.AddRange(uses.Select(use => (Text(use, "key"), Text(use, "selector"), wireId)));
        }

        Require(reverse.Count == reverse.Distinct().Count() && reverse.ToHashSet().SetEquals(forward),
            "forward and reverse wire links differ");
    }

    private static void RequireRepeatKeys(JsonElement branch, string[] compiled, WireOperation selection, string member)
    {
        string[] expected = selection.Id switch
        {
            "listOrganizationGroupMemberships" => ["roles"],
            "listGroupMembers" => ["memberTypeFilter"],
            "listOrganizationAuditLogs" => ["eventClass", "eventType"],
            _ => []
        };
        RequireSame($"owned repeat keys: {member}", expected, actual: selection.RepeatKeys);
        Require(compiled.SequenceEqual(expected),
            $"compiled repeated query keys: {member}: expected [{string.Join(", ", expected)}], found [{string.Join(", ", compiled)}]");
        Require(Texts(branch, "repeatedQueryKeys").SequenceEqual(expected), $"repeated query keys: {member}");
    }

    private static void RequireWire(JsonElement row, WireOperation selection) =>
        Require(Text(row, "method") == selection.Method && Text(row, "path") == selection.Path &&
            Text(row, "wireMethod") == selection.Builder,
            $"owned wire method/path: {selection.Id}");

    private static void RequireBranchContract(JsonElement branch, WireOperation selection)
    {
        // These three POST builders explicitly opt out of mutation receipts.
        bool read = selection.Method == "GET" || selection.Id is
            "searchMachineIdentitiesV2" or "countMachineIdentitiesV2" or "getProjectMembershipByUsername";
        Require(Text(branch, "authority") == "exact-management-grant" &&
            Text(branch, "intent") == (read ? "read" : "mutation") &&
            Text(branch, "receipt") == (read ? "forbidden" : "fresh-exact-request"),
            $"intent, authority and receipt: {selection.Id}");
        JsonElement request = branch.GetProperty("request");
        JsonElement response = branch.GetProperty("response");
        Require(request.GetProperty("wireType").GetString() == selection.Input,
            $"owned wire request model: {selection.Id}");
        Require(response.GetProperty("status").GetInt32() == selection.SuccessStatus &&
            Text(response, "wireType") == selection.Output, $"owned wire success response: {selection.Id}");
        Require(Text(response, "readPolicy") == (selection.SuccessStatus == 204 ? "no-content" :
            read ? "bounded-json" : "acknowledgement"), $"response settlement policy: {selection.Id}");
    }

    private static void RequireSame(string census, IEnumerable<string> expected, IEnumerable<string> actual)
    {
        string differences = Differences(expected, actual);
        Require(differences.Length == 0, $"{census}: {differences}");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidDataException(message);
    }
}
