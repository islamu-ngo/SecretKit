using System.Net;
using System.Text;
using System.Text.Json;

namespace SecretKit.Samples.OperatorWorkflow;

// Deterministic wire fixtures model provider state, not operator policy. No real endpoint is contacted.
public sealed class OfflineProvider : HttpMessageHandler
{
    public string Fault { get; init; } = "";
    public Dictionary<string, string> Values { get; } = new() { ["FIRST"] = "original", ["SECOND"] = "original" };
    public int ApplyAttempts { get; private set; }
    public int RuntimeReads { get; private set; }
    public int SignOuts { get; private set; }
    public TaskCompletionSource SignoutEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource SignoutRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource ApplyEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource ApplyRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _inventories;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        string path = request.RequestUri!.AbsolutePath;
        if (path.EndsWith("/universal-auth/login", StringComparison.Ordinal))
            return Json(new { accessToken = "operator-runtime", accessTokenMaxTTL = 3600, expiresIn = 3600, tokenType = "Bearer" });
        if (path.EndsWith("/token/revoke", StringComparison.Ordinal))
        {
            SignOuts++;
            SignoutEntered.TrySetResult();
            if (Fault == "hold-signout") await SignoutRelease.Task.WaitAsync(token);
            if (Fault == "signout-loss") throw new HttpRequestException("private-signout-detail");
            return Json(new { message = "revoked" });
        }
        if (path.Contains("/projects/", StringComparison.Ordinal))
        {
            var project = new Dictionary<string, object?>
            {
                ["id"] = "project",
                ["orgId"] = OperatorWorkflow.Organization,
                ["type"] = "secret-manager",
                ["name"] = "private-project",
                ["slug"] = "project",
                ["createdAt"] = "2026-11-01T00:00:00Z",
                ["updatedAt"] = "2026-11-01T00:00:00Z"
            };
            if (Fault != "unknown-policy") project["autoCapitalization"] = Fault == "null-policy" ? null : Fault != "lowercase-policy";
            return Json(new { project });
        }
        if (request.Method == HttpMethod.Get && path == "/api/v4/secrets")
        {
            _inventories++;
            if (Fault is "concealed" or "missing-route") return Json(new { }, HttpStatusCode.NotFound);
            object[] rows = [Row(Fault == "noncanonical" ? "first" : "FIRST"), Row("SECOND")];
            if (Fault == "incomplete") ((Dictionary<string, object?>)rows[0]).Remove("version");
            object[] imports = Fault == "imported"
                ? [new { environment = "upstream", secretPath = "/source", secrets = new[] { Row("IMPORTED", "/source", "upstream") } }]
                : [];
            return Json(new { secrets = rows, imports });
        }
        if (request.Method == HttpMethod.Get && path.StartsWith("/api/v4/secrets/", StringComparison.Ordinal))
        {
            if (request.Headers.Authorization?.Parameter != "operator-runtime")
                return Json(new { }, HttpStatusCode.Forbidden);
            RuntimeReads++;
            return Fault == "read-denied" ? Json(new { }, HttpStatusCode.Forbidden)
                : Json(new { secret = Row(Uri.UnescapeDataString(path.Split('/')[^1])) });
        }
        if (request.Method == HttpMethod.Patch && path.EndsWith("/batch", StringComparison.Ordinal))
        {
            ApplyAttempts++;
            if (request.Headers.Authorization?.Parameter != "operator-admin" || Fault == "apply-denied")
                return Json(new { }, HttpStatusCode.Forbidden);
            if (Fault == "pending")
                return Json(new
                {
                    approval = new
                    {
                        id = "44444444-4444-4444-8444-444444444444",
                        folderId = OperatorWorkflow.FolderId,
                        policyId = "55555555-5555-4555-8555-555555555555",
                        hasMerged = false
                    }
                });
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            var changed = new List<object>();
            foreach (var item in body.RootElement.GetProperty("secrets").EnumerateArray())
            {
                string key = item.GetProperty("secretKey").GetString()!;
                Values[key] = item.GetProperty("secretValue").GetString()!;
                changed.Add(Row(key));
                if (Fault == "partial") break;
            }
            ApplyEntered.TrySetResult();
            if (Fault == "hold-apply") await ApplyRelease.Task.WaitAsync(token);
            if (Fault == "lost-response") throw new HttpRequestException("private-provider-detail");
            return Json(new { secrets = changed });
        }
        return Json(new { }, HttpStatusCode.NotFound);
    }

    private Dictionary<string, object?> Row(string key, string path = "/", string environment = "dev") => new()
    {
        ["id"] = key,
        ["_id"] = key,
        ["workspace"] = "project",
        ["environment"] = environment,
        ["secretPath"] = path,
        ["type"] = "shared",
        ["secretKey"] = key,
        ["version"] = Fault == "changed-revision" && _inventories > 1 ? 2 : 1,
        ["secretValue"] = Values.GetValueOrDefault(key, "private-value"),
        ["secretValueHidden"] = false,
        ["secretComment"] = "private-comment",
        ["createdAt"] = "2026-11-01T00:00:00Z",
        ["isRotatedSecret"] = Fault == "unknown-rotation" ? null : Fault == "managed",
        ["updatedAt"] = "2026-11-01T00:00:00Z"
    };
    private static HttpResponseMessage Json(object value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json") };
}
