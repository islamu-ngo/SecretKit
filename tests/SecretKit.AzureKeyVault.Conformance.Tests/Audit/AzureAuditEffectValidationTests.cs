using System.Net;
using System.Text.Json;
using Azure.Core.Pipeline;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed class AzureAuditEffectValidationTests
{
    private const string Trigger = "selected-trigger";
    private static readonly DateTimeOffset Start = new(year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);

    [Test]
    [Arguments("complete", false)]
    [Arguments("complete", true)]
    [Arguments("partial-failure", false)]
    [Arguments("partial-failure", true)]
    [Arguments("row-limit", false)]
    [Arguments("row-limit", true)]
    public async Task DuplicateSubstitutionCannotReplaceIndependentOccurrences(string mode, bool workspace)
    {
        AuditQuery query = Query(mode, workspace);
        AuditQueryResult result = await ParseAsync(query, mode, [AuditOperation.SecretGet, AuditOperation.SecretGet]);
        AuditDiagnosticsEffects.MeasuredEvent[] observed =
        [
            Measured(query, AuditOperation.SecretGet, Trigger),
            Measured(query, AuditOperation.SecretList, "independent-list")
        ];
        if (mode != "complete")
            observed = [.. observed, Measured(query, AuditOperation.SecretSet, "independent-set")];

        await Assert.That(() => AuditDiagnosticsEffects.MatchEvents(result, query, observed, Trigger, AuditOperation.SecretGet))
            .Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("complete", false)]
    [Arguments("complete", true)]
    [Arguments("partial-failure", false)]
    [Arguments("partial-failure", true)]
    [Arguments("row-limit", false)]
    [Arguments("row-limit", true)]
    public async Task IdenticalPublicProjectionsRetainBothIndependentOccurrences(string mode, bool workspace)
    {
        AuditQuery query = Query(mode, workspace);
        AuditQueryResult result = await ParseAsync(query, mode, [AuditOperation.SecretGet, AuditOperation.SecretGet]);
        AuditDiagnosticsEffects.MeasuredEvent[] observed =
        [
            Measured(query, AuditOperation.SecretGet, "independent-get"),
            Measured(query, AuditOperation.SecretGet, Trigger)
        ];
        if (mode != "complete")
            observed = [.. observed, Measured(query, AuditOperation.SecretSet, "independent-set")];

        await Assert.That(result.Events.Count).IsEqualTo(2);
        AuditDiagnosticsEffects.MatchEvents(result, query, observed, Trigger, AuditOperation.SecretGet);
    }

    [Test]
    [Arguments("partial-failure", false)]
    [Arguments("partial-failure", true)]
    [Arguments("row-limit", false)]
    [Arguments("row-limit", true)]
    public async Task BoundedSubsetConsumesOnlyReturnedIndependentOccurrences(string mode, bool workspace)
    {
        AuditQuery query = Query(mode, workspace);
        AuditQueryResult result = await ParseAsync(query, mode, [AuditOperation.SecretGet, AuditOperation.SecretList]);
        AuditDiagnosticsEffects.MatchEvents(result, query,
        [
            Measured(query, AuditOperation.SecretGet, Trigger),
            Measured(query, AuditOperation.SecretList, "independent-list"),
            Measured(query, AuditOperation.SecretSet, "independent-set")
        ], Trigger, AuditOperation.SecretGet);
    }

    [Test]
    [Arguments("partial-failure")]
    [Arguments("row-limit")]
    public async Task BoundedSubsetStillRequiresSelectedTriggerWitness(string mode)
    {
        AuditQuery query = Query(mode, workspace: false);
        AuditQueryResult result = await ParseAsync(query, mode, [AuditOperation.SecretList, AuditOperation.SecretSet]);
        await Assert.That(() => AuditDiagnosticsEffects.MatchEvents(result, query,
        [
            Measured(query, AuditOperation.SecretGet, Trigger),
            Measured(query, AuditOperation.SecretList, "independent-list"),
            Measured(query, AuditOperation.SecretSet, "independent-set")
        ], Trigger, AuditOperation.SecretGet)).Throws<NativeCaseFailureException>();
    }

    [Test]
    public async Task CompleteResultCannotOmitIndependentOccurrence()
    {
        AuditQuery query = Query("complete", workspace: false);
        AuditQueryResult result = await ParseAsync(query, "complete", [AuditOperation.SecretGet]);
        await Assert.That(() => AuditDiagnosticsEffects.MatchEvents(result, query,
        [
            Measured(query, AuditOperation.SecretGet, Trigger),
            Measured(query, AuditOperation.SecretGet, "independent-get")
        ], Trigger, AuditOperation.SecretGet)).Throws<NativeCaseFailureException>();
    }

    [Test]
    [Arguments("exact")]
    [Arguments("unrelated-trigger")]
    [Arguments("other-vault")]
    [Arguments("other-workspace")]
    [Arguments("end-exclusive")]
    public async Task DeadlineRequiresSelectedTriggerInExactQueryWindow(string observation)
    {
        AuditQuery query = Query("deadline", workspace: true);
        AuditQueryResult result = await ParseAsync(query, "deadline", []);
        var selected = Measured(query, AuditOperation.SecretGet, Trigger);
        selected = observation switch
        {
            "unrelated-trigger" => selected with { TriggerId = "unrelated" },
            "other-vault" => selected with { VaultResourceId = selected.VaultResourceId + "-other" },
            "other-workspace" => selected with { WorkspaceId = null },
            "end-exclusive" => selected with { Timestamp = query.End },
            _ => selected
        };
        AuditDiagnosticsEffects.MeasuredEvent[] observed =
            [selected, Measured(query, AuditOperation.SecretGet, "unrelated")];

        if (observation == "exact")
            AuditDiagnosticsEffects.MatchEvents(result, query, observed, Trigger, AuditOperation.SecretGet);
        else
        {
            var rejection = await Assert.That(() => AuditDiagnosticsEffects.MatchEvents(result, query, observed, Trigger, AuditOperation.SecretGet))
                .Throws<NativeCaseFailureException>();
            await Assert.That(rejection!.Message).IsEqualTo("observer-unavailable");
        }
    }

    private static AuditQuery Query(string mode, bool workspace) =>
        new(new(new(new(Guid.Parse("11111111-1111-1111-1111-111111111111")), "owned-group"), "owned-vault"),
            Start, end: Start.AddHours(1), mode == "row-limit" ? 2 : 10,
            workspaceId: workspace ? Guid.Parse("22222222-2222-2222-2222-222222222222") : null);

    private static AuditDiagnosticsEffects.MeasuredEvent Measured(AuditQuery query, AuditOperation operation, string trigger) =>
        new(query.Vault.ExportResourceId(), query.WorkspaceId, Start, operation, AuditResultKind.Success, trigger);

    private static async Task<AuditQueryResult> ParseAsync(AuditQuery query, string mode, AuditOperation[] operations)
    {
        if (mode == "row-limit")
            operations = [.. operations, AuditOperation.SecretSet];
        string rows = JsonSerializer.Serialize(operations.Select(operation => new object[]
        {
            Start.ToString("O"), operation.ToString(), "Success", query.Vault.ExportResourceId(), "AuditEvent"
        }));
        string error = mode == "partial-failure"
            ? ""","error":{"code":"PartialError","message":"withheld","details":[{"code":"LimitsExceeded","message":"withheld"}]}"""
            : "";
        string body = $$$"""{"tables":[{"name":"PrimaryResult","columns":[{"name":"TimeGenerated","type":"datetime"},{"name":"OperationName","type":"string"},{"name":"ResultType","type":"string"},{"name":"_ResourceId","type":"string"},{"name":"Category","type":"string"}],"rows":{{{rows}}}}]{{{error}}}}""";
        var clock = mode == "deadline" ? new DeadlineClock() : null;
        using var backend = new Backend(body, clock);
        using var http = new HttpClient(backend);
        using var credential = new SelectedAudienceCredential(new("offline-monitoring", DateTimeOffset.MaxValue,
            AuditDiagnosticsEffects.PublicMonitoringScope));
        AuditQueryResult result = await new AuditDiagnostics(credential, new HttpClientTransport(http),
            timeProvider: clock).QueryAsync(query);
        AuditDiagnosticsEffects.ValidateResult(result, "result." + mode);
        return result;
    }

    private sealed class Backend(string body, DeadlineClock? clock) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            clock?.Expire();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class DeadlineClock : TimeProvider
    {
        private Action? expire;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            expire = () => callback(state);
            return System.CreateTimer(callback, state, dueTime: Timeout.InfiniteTimeSpan, period: Timeout.InfiniteTimeSpan);
        }

        internal void Expire() => (expire ?? throw new InvalidOperationException("No query deadline was armed"))();
    }
}
