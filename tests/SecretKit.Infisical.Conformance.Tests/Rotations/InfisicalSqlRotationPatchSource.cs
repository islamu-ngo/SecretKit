using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal sealed class InfisicalSqlRotationPatchSource(InfisicalSqlRotationPatchFixture.Lease lease)
    : ISqlRotationPatchSource
{
    private SqlRotationPatchBinding? original;
    internal int SeedStarts { get; set; }
    internal List<string> SeedCommits { get; } = [];
    internal DispatchEvidence? SeedReceipt { get; private set; }
    internal int ReadAttempts { get; private set; }
    internal int ControlAttempts { get; private set; }
    internal int Registrations { get; private set; }
    internal int CompletedCallbacks { get; private set; }
    internal DispatchEvidence? CallerReceipt { get; private set; }
    internal List<SqlRotationPatchBinding> RecoveryRoots { get; } = [];
    private InfisicalSqlRotationPatchFixture Store => lease.Owner;

    public ValueTask OpenAsync(SqlRotationPatchBinding binding, CancellationToken token)
    {
        SqlRotationPatchTrial.Require(original is null && binding == lease.SqlRotationPatch?.Binding);
        original = binding;
        Registrations = 1;
        if (Store.Mode == "arm-loss") throw new NativeCaseFailureException("observer-unavailable");
        return ValueTask.CompletedTask;
    }
    private void Bound(SqlRotationPatchBinding binding) =>
        SqlRotationPatchTrial.Require(original is null || binding == original, "cleanup-incomplete");

    public ValueTask<SqlRotationSeedSettlement> CompleteSeedAsync(SqlRotationPatchBinding binding,
        DispatchEvidence receipt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        SqlRotationPatchTrial.Require(binding == original && Registrations == 1 && SeedReceipt is null);
        SeedReceipt = receipt;
        // The loopback CREATE runs synchronously under the store lock. Commit is recorded
        // after its last write; no job can apply an additional part of the original CREATE.
        int pending = SeedStarts - SeedCommits.Count;
        var seed = new SqlRotationSeedSettlement(binding, SeedCommits.Count == 1 ? SeedCommits[0] : "",
            MatchedCreates: SeedStarts, TerminalCommits: SeedCommits.Count, pending, Locks: pending, pending == 0);
        return ValueTask.FromResult(Store.Mode switch
        {
            "seed-binding" => seed with { Binding = binding with { Nonce = "foreign" } },
            "seed-duplicate" => seed with { MatchedCreates = 2 },
            "seed-no-commit" => seed with { TerminalCommits = 0 },
            "seed-pending" => seed with { Pending = 1 },
            "seed-lock" => seed with { Locks = 1 },
            "seed-late" => seed with { ExcludesLateApplication = false },
            _ => seed
        });
    }

    public ValueTask<SqlRotationPatchMeasurement> ReadAsync(SqlRotationPatchBinding binding,
        string rotationId, CancellationToken token)
    {
        ReadAttempts++;
        Bound(binding);
        JsonObject row = Store.Configurations[rotationId];
        JsonNode p = row["parameters"]!, m = row["secretsMapping"]!, t = row["rotateAtUtc"]!;
        string S(JsonNode n, string key) => n[key]!.GetValue<string>();
        double N(JsonNode n, string key) => n[key]!.GetValue<double>();
        DatabasePasswordRequirements? requirements = p["passwordRequirements"] is not JsonObject r ? null :
            new(Length: N(r, "length"), Digits: N(r["required"]!, "digits"), Lowercase: N(r["required"]!, "lowercase"),
                Symbols: N(r["required"]!, "symbols"), Uppercase: N(r["required"]!, "uppercase"),
                r["allowedSymbols"]?.GetValue<string>());
        var configuration = new DatabaseConfiguration(Name: S(row, "name"), ConnectionId: S(row, "connectionId"),
            Environment: S(row["environment"]!, "slug"), Path: S(row["folder"]!, "path"), Username1: S(p, "username1"),
            Username2: S(p, "username2"), UsernameKey: S(m, "username"), PasswordKey: S(m, "password"), Interval: N(row, "rotationInterval"),
            Hours: N(t, "hours"), Minutes: N(t, "minutes"), row["isAutoRotationEnabled"]!.GetValue<bool>(),
            row.ContainsKey("description"), row["description"]?.GetValue<string>(), requirements);
        if (Store.Mode == "echo-only" && Store.Attempts[rotationId] == 1)
            configuration = new SqlRotationPatchPlan(lease, binding.Case.Key.Variant).Expected;
        SqlRotationPatchBinding returned = Store.Mode switch
        {
            "nonce" => binding with { Nonce = "foreign" },
            "version" => binding with { Version = "other" },
            "deployment" => binding with { Deployment = "other" },
            "clock" => binding with { ClockId = "other" },
            "source" => binding with { SourceId = "other" },
            "case" => binding with { Case = binding.Case with { Key = binding.Case.Key with { Case = "other" } } },
            "root" => binding with { ProjectId = "other" },
            _ => binding
        };
        return ValueTask.FromResult(new SqlRotationPatchMeasurement(returned, rotationId, configuration,
            Store.Statements.TryGetValue(key: rotationId, value: out string? statement) ? SecretMaterial.FromText(statement) : null,
            Attempts: Store.Attempts[rotationId], Pending: Store.Pending[rotationId], Locks: Store.Pending[rotationId],
            Scheduled: Store.Attempts[rotationId], SourceRegistrations: Registrations, OwnedRotations: Store.Configurations.Count,
            Store.BorrowedIntact, Store.Mode == "epoch" ? binding.Epoch + 1 : binding.Epoch,
            DateTimeOffset.Parse(InfisicalSqlRotationPatchFixture.Date),
            Store.Completion[rotationId].Task.IsCompletedSuccessfully ? Store.Attempts[rotationId] : 0));
    }

    internal static JsonObject InvalidPatch(string control, string username1, string username2)
    {
        var parameters = new JsonObject { ["username1"] = username1, ["username2"] = username2 };
        return control switch
        {
            "parameters.empty" => new() { ["parameters"] = new JsonObject() },
            "parameters.missing-username1" => new() { ["parameters"] = new JsonObject { ["username2"] = username2 } },
            "parameters.missing-username2" => new() { ["parameters"] = new JsonObject { ["username1"] = username1 } },
            "statement.null" => Parameters("rotationStatement", null),
            "passwordRequirements.null" => Parameters("passwordRequirements", null),
            "passwordRequirements.empty" => Parameters("passwordRequirements", new JsonObject()),
            "mapping.empty" => new() { ["secretsMapping"] = new JsonObject() },
            "mapping.missing-username" => new() { ["secretsMapping"] = new JsonObject { ["password"] = "PASSWORD" } },
            "mapping.missing-password" => new() { ["secretsMapping"] = new JsonObject { ["username"] = "USER" } },
            "time.empty" => new() { ["rotateAtUtc"] = new JsonObject() },
            "time.missing-hours" => new() { ["rotateAtUtc"] = new JsonObject { ["minutes"] = 3 } },
            "time.missing-minutes" => new() { ["rotateAtUtc"] = new JsonObject { ["hours"] = 2 } },
            _ => throw new InvalidOperationException("unknown-control")
        };
        JsonObject Parameters(string field, JsonNode? value)
        {
            parameters[field] = value;
            return new() { ["parameters"] = parameters };
        }
    }

    public async ValueTask<SqlRotationPatchControls> ControlsAsync(SqlRotationPatchBinding binding,
        string rotationId, CancellationToken token)
    {
        ControlAttempts++;
        Bound(binding);
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "administrative");
        string type = Store.Configurations[rotationId]["type"]!.GetValue<string>();
        List<SqlRotationPatchControl> rows = [];
        try
        {
            foreach (string control in SqlRotationPatchTrial.RejectionControls)
            {
                using var content = new StringContent(InvalidPatch(control, lease.Username1, lease.Username2).ToJsonString(),
                    Encoding.UTF8, "application/json");
                using var response = await http.PatchAsync(new Uri(Store.Origin, $"api/v2/secret-rotations/{type}/{rotationId}"), content, token);
                rows.Add(new(control, (int)response.StatusCode, await ReadAsync(binding, rotationId, token)));
            }
            return new(rows.ToArray());
        }
        catch { foreach (var row in rows) row.State.Dispose(); throw; }
    }

    public async ValueTask<SqlRotationPatchMeasurement> CompleteAsync(SqlRotationPatchBinding binding,
        string rotationId, DispatchEvidence receipt, CancellationToken token)
    {
        Bound(binding);
        CompletedCallbacks++;
        CallerReceipt = receipt;
        if (Store.Attempts[rotationId] != 0 && Store.Mode != "unsettled")
            await Store.Completion[rotationId].Task.WaitAsync(token);
        return await ReadAsync(binding, rotationId, token);
    }
    public ValueTask RecoverAsync(SqlRotationPatchBinding binding, CancellationToken token)
    {
        Bound(binding);
        RecoveryRoots.Add(binding);
        SqlRotationPatchTrial.Require(SeedStarts == SeedCommits.Count &&
            Store.Pending.Values.Sum() == 0 && Store.BorrowedIntact, "cleanup-incomplete");
        return ValueTask.CompletedTask;
    }
    public ValueTask<SqlRotationPatchCleanup> CloseAsync(SqlRotationPatchBinding binding, CancellationToken token)
    {
        Bound(binding);
        RecoveryRoots.Add(binding);
        Registrations = 0;
        return ValueTask.FromResult(new SqlRotationPatchCleanup(binding, Pending: Store.Pending.Values.Sum(), Locks: 0,
            SourceRegistrations: Registrations, OwnedResources: Store.Residual, Store.BorrowedIntact));
    }
    public override string ToString() => "[IndependentSqlRotationPatchJournals]";
}
