using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Samples.OperatorWorkflow;

namespace SecretKit.Consumer.Tests;

public sealed class OperatorCompositionTests
{
    [Test]
    [Arguments("", null, 2)]
    [Arguments("conflict", null, 2)]
    [Arguments("lost", SecretErrorCategory.Unknown, 1)]
    [Arguments("wrong-child", SecretErrorCategory.Unknown, 1)]
    public async Task ExplicitPathKeepsEachReceiptAndStopsAfterUncertainCreation(string fault,
        SecretErrorCategory? expected, int created)
    {
        using var wire = new FolderWire(fault);
        using var material = SecretMaterial.FromText("operator-admin");
        using var tokens = new InfisicalSuppliedTokenSource(material);
        await using var client = new InfisicalConnection(OperatorWorkflow.Origin, tokens, OperatorWorkflow.Network(wire));
        var authority = new InfisicalNativeAuthority(client.Authority, tokens, projectId: "project", environment: "dev");
        var receipts = new List<MutationReceipt>();

        SecretError? result = await CreateReviewedPathAsync(client, authority, receipts);

        await Assert.That(result?.Category).IsEqualTo(expected);
        await Assert.That(wire.Folders.Count).IsEqualTo(created);
        await Assert.That(receipts.Count).IsEqualTo(created);
        await Assert.That(receipts[0].Evidence).IsEqualTo(fault switch
        {
            "lost" => DispatchEvidence.PossiblyDispatched,
            "conflict" or "wrong-child" => DispatchEvidence.Conflict,
            _ => DispatchEvidence.Applied
        });
        if (result is null)
            await Assert.That(wire.Folders.ContainsKey("/parent/child")).IsTrue();
    }

    // This executable host recipe creates two explicitly reviewed segments, not an SDK auto-create policy.
    private static async Task<SecretError?> CreateReviewedPathAsync(InfisicalConnection client,
        InfisicalNativeAuthority authority, List<MutationReceipt> receipts)
    {
        string parent = "/";
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        foreach (string name in new[] { "parent", "child" })
        {
            string expectedPath = parent == "/" ? "/" + name : parent + "/" + name;
            var scope = new SecretReference(client.Authority,
                new InfisicalFolderAddress(projectId: "project", environment: "dev", OperatorWorkflow.EnvironmentId, parentPath: parent));
            var listed = await new InfisicalInventoryClient(client).ListFoldersAsync(scope, maximumItems: 10, cancellationToken: budget.Token);
            if (!listed.IsSuccess) return listed.Error;
            if (!listed.Value.IsComplete) return new SecretError(SecretErrorCode.Unknown);
            var existing = listed.Value.Items.Where(item => item.Name == name && item.Path == expectedPath).ToArray();
            if (existing.Length > 1) return new SecretError(SecretErrorCode.Unknown);
            if (existing.Length == 0)
            {
                var target = new SecretReference(client.Authority,
                    new InfisicalFolderAddress(projectId: "project", environment: "dev", OperatorWorkflow.EnvironmentId, parentPath: parent, name: name));
                var receipt = client.CreateReceipt(target);
                receipts.Add(receipt); // Retain before dispatch; cancellation cannot erase evidence.
                var created = await new InfisicalPolicyClient(client).CreateFolderAsync(target, authority, receipt, cancellationToken: budget.Token);
                if (!created.IsSuccess)
                {
                    if (created.Error!.Category != SecretErrorCategory.Conflict || receipt.Evidence != DispatchEvidence.Conflict)
                        return created.Error;
                    // One explicit bounded inspection may resolve confirmed conflict; never replay creation.
                    var inspected = await new InfisicalInventoryClient(client).ListFoldersAsync(scope, maximumItems: 10, cancellationToken: budget.Token);
                    if (!inspected.IsSuccess || !inspected.Value.IsComplete ||
                        inspected.Value.Items.Count(item => item.Name == name && item.Path == expectedPath) != 1)
                        return new SecretError(SecretErrorCode.Unknown);
                }
                else if (created.Value.Path != expectedPath) return new SecretError(SecretErrorCode.Unknown);
            }
            parent = expectedPath;
        }
        return null;
    }

    [Test]
    [Arguments(false, null, DispatchEvidence.Applied)]
    [Arguments(true, SecretErrorCategory.Unknown, DispatchEvidence.PossiblyDispatched)]
    public async Task OneItemDeleteRetainsReceiptWhenAcknowledgmentIsLost(bool loseResponse,
        SecretErrorCategory? expected, DispatchEvidence evidence)
    {
        using var wire = new DeleteWire(loseResponse);
        using var material = SecretMaterial.FromText("operator-admin");
        using var tokens = new InfisicalSuppliedTokenSource(material);
        await using var client = new InfisicalConnection(OperatorWorkflow.Origin, tokens, OperatorWorkflow.Network(wire));
        var authority = new InfisicalNativeAuthority(client.Authority, tokens, projectId: "project", environment: "dev", folder: "/");
        var target = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "dev", folder: "/"));
        InfisicalBulkSecret[] items = [new("RETIRED")];
        var receipt = new InfisicalBulkReceipt(client, target, items, InfisicalBulkOperation.Delete);

        var result = await new InfisicalSecretClient(client).DeleteSecretsAsync(target, items, authority, receipt);

        await Assert.That(result.IsSuccess).IsEqualTo(expected is null);
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
        await Assert.That(receipt.Items.Single().Evidence).IsEqualTo(evidence);
        await Assert.That(wire.Exists).IsFalse();
        await Assert.That(wire.Deletes).IsEqualTo(1);
    }

    private sealed class FolderWire(string fault) : HttpMessageHandler
    {
        public Dictionary<string, FolderRow> Folders { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Method == HttpMethod.Get)
            {
                string query = Uri.UnescapeDataString(request.RequestUri!.Query);
                string parent = query.Contains("path=/parent", StringComparison.Ordinal) ? "/parent" : "/";
                return Json(new
                {
                    folders = Folders.Where(pair =>
                        pair.Key[..pair.Key.LastIndexOf('/')] == (parent == "/" ? "" : parent))
                        .Select(pair => pair.Value).Select(row => new
                        {
                            id = row.Id,
                            envId = OperatorWorkflow.EnvironmentId,
                            name = row.Name,
                            relativePath = row.Path,
                            createdAt = Stamp,
                            updatedAt = Stamp
                        })
                });
            }
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            string name = body.RootElement.GetProperty("name").GetString()!;
            string path = name == "parent" ? "/parent" : "/parent/child";
            var row = new FolderRow(Id: name == "parent" ? OperatorWorkflow.FolderId : "66666666-6666-4666-8666-666666666666",
                name, Path: fault == "wrong-child" ? "/foreign" : path);
            var folder = new
            {
                id = row.Id,
                envId = OperatorWorkflow.EnvironmentId,
                name,
                path = row.Path,
                createdAt = Stamp,
                updatedAt = Stamp
            };
            Folders[path] = row;
            if (fault == "lost") throw new HttpRequestException("private-folder-detail");
            return fault is "conflict" or "wrong-child" ? Json(new { }, HttpStatusCode.Conflict) : Json(new { folder });
        }

        private const string Stamp = "2026-11-01T00:00:00Z";
        public sealed record FolderRow(string Id, string Name, string Path);
    }

    private sealed class DeleteWire(bool loseResponse) : HttpMessageHandler
    {
        public bool Exists { get; private set; } = true;
        public int Deletes { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (request.Method != HttpMethod.Delete) return Task.FromResult(Json(new { }, HttpStatusCode.NotFound));
            Exists = false;
            Deletes++;
            if (loseResponse) throw new HttpRequestException("private-delete-detail");
            return Task.FromResult(Json(new
            {
                secrets = new[] { new { secretKey = "RETIRED", type = "shared", workspace = "project", environment = "dev", version = 1 } }
            }));
        }
    }

    private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json") };
}
