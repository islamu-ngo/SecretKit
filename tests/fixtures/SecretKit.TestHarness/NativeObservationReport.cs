using System.Text.Json;
using SecretKit.Release;

namespace SecretKit.TestFixtures;

public sealed record NativeReportContext(ReleaseScope Scope, PackageRecord[] Packages,
    string[] ContractGaps);

public static class NativeObservationReport
{
    private static readonly HashSet<string> Reasons = new(StringComparer.Ordinal)
    {
        "observed", "missing-registration", "missing-contract", "missing-effect", "contract-mismatch",
        "missing-input", "missing-prerequisite", "observer-unavailable", "effect-mismatch",
        "unexpected-cancellation", "deadline-exceeded", "cleanup-incomplete", "unexpected-failure",
        "incomplete-execution", "legacy-privilege-id-cleanup-unavailable"
    };

    public static MachineReport Create(NativeRunRequest request, NativeReportContext context,
        NativeRunResult? result, InstallationObservation installation, DateTimeOffset started,
        DateTimeOffset completed, int processExitCode, string? processFailure = null)
    {
        request.Validate();
        Require(context.Scope.Version == request.Version && context.Scope.SourceCommit == request.SourceCommit &&
            Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(context.Scope, Manifest.JsonOptions)) == request.ScopeSha256,
            "native-report-binding");
        ProviderScope[] selectedScopes = context.Scope.ProviderScopes.Where(s => s.Provider == request.Provider).ToArray();
        Require(selectedScopes.Length == request.Scopes.Length &&
            selectedScopes.ToHashSet().SetEquals(request.Scopes.Select(s => new ProviderScope(s.Label, s.Provider,
                s.Deployment, s.ApiVersion, s.RuntimeIdentity, s.ObserverIdentity, s.SetupIdentity, s.DeniedIdentity,
                s.AdministrativeIdentity))), "native-report-scope-binding");
        Require(context.Packages.Length == Manifest.PackageIds.Count && context.Packages.Select(p => p.Id).Distinct().Count() == Manifest.PackageIds.Count &&
            context.Packages.Select(p => p.Id).Order().SequenceEqual(Manifest.PackageIds.Order()) &&
            context.Packages.All(p => p.File == $"{p.Id}.{request.Version}.nupkg" && Manifest.IsHash(p.Sha256)),
            "native-report-packages");
        Require(started.Offset == TimeSpan.Zero && completed.Offset == TimeSpan.Zero && completed >= started,
            "native-report-time");

        HashSet<NativeCaseKey> expectedKeys = request.Expected.Select(d => d.Key).ToHashSet();
        bool substituted = result is not null && (result.Provider != request.Provider || result.Kind != request.Kind ||
            result.Platform != request.Platform || result.Version != request.Version ||
            result.SourceCommit != request.SourceCommit || result.ScopeSha256 != request.ScopeSha256 ||
            result.Purpose != request.Purpose || result.RunId != request.RunId ||
            result.RunAttempt != request.RunAttempt || result.JobId != request.JobId ||
            result.StartedAt < started || result.CompletedAt < result.StartedAt || result.CompletedAt > completed ||
            result.Cases.Select(Key).Distinct().Count() != result.Cases.Length ||
            result.Cases.Any(c => !expectedKeys.Contains(Key(c))) ||
            result.Prerequisites.Select(p => new NativePrerequisiteKey(p.Provider, p.Scope, p.Prerequisite))
                .Distinct().Count() != result.Prerequisites.Length ||
            result.Prerequisites.Any(p => !request.Prerequisites.Contains(new(p.Provider, p.Scope, p.Prerequisite))));
        Dictionary<NativeCaseKey, NativeCaseResult> measuredCases = !substituted && result is not null
            ? result.Cases.ToDictionary(Key) : [];
        bool installed = result is not null &&
            result.Installation == new NativeInstallationResult(installation.OperatingSystem,
                installation.Architecture, installation.Framework) &&
            installation.ProcessExitCode == processExitCode && installation.ProjectReferences == 0 &&
            installation.IsolatedCache && installation.PackageSource == "candidate-only" &&
            installation.Architecture == "x64" && installation.Framework == "net10.0" &&
            $"{installation.OperatingSystem}-x64-net10.0" == request.Platform;
        var prerequisites = request.Prerequisites.Select(p => new PrerequisiteObservation(p.Provider, p.Scope,
            p.Prerequisite, !substituted && result is not null && result.Prerequisites.Any(r =>
                r.Provider == p.Provider && r.Scope == p.Scope && r.Prerequisite == p.Prerequisite && r.Confirmed))).ToArray();
        var rows = new List<NativeCaseObservation>(request.Expected.Length);
        foreach (NativeCaseDefinition definition in request.Expected)
        {
            NativeCaseResult? measured = measuredCases.GetValueOrDefault(definition.Key);
            string reason = substituted ? "substituted-result" : measured is null ? "incomplete-execution" :
                !Reasons.Contains(measured.ReasonCode) ? "unexpected-failure" : measured.ReasonCode;
            if (reason == "observed" && measured is { CleanupIncomplete: true })
                reason = "cleanup-incomplete";
            bool passed = reason == "observed" && measured is { Passed: true, EffectObserved: true };
            if (passed && (processExitCode != 0 || processFailure is not null))
            {
                passed = false;
                reason = processFailure is "deadline-exceeded" or "unexpected-cancellation" ? processFailure : "process-exit";
            }
            if (passed && !installed) { passed = false; reason = "installation-mismatch"; }
            if (passed && context.ContractGaps.Contains(definition.Key.Operation, StringComparer.Ordinal))
            { passed = false; reason = "contract-gap"; }
            if (passed && prerequisites.Any(p => p.Scope == definition.Key.Scope && !p.Confirmed))
            { passed = false; reason = "missing-prerequisite"; }
            if (!passed && reason == "observed") reason = "missing-effect";
            rows.Add(new(definition.Key.Provider, definition.Key.Operation, definition.Key.Variant,
                definition.Key.Scope, definition.Key.Case, passed, EffectObserved: measured?.EffectObserved == true, reason));
        }
        CheckObservation[] checks = rows.GroupBy(c => new NativeOperation(c.Provider, c.Operation,
            c.Variant, c.Scope, Depth: "complete").Key).Select(g =>
                new CheckObservation(g.Key, g.All(c => c.Passed), g.All(c => c.Passed) ? "observed" : "native-case-failed")).ToArray();
        int failed = rows.Count(c => !c.Passed);
        bool successful = failed == 0 && processExitCode == 0 && installed && prerequisites.All(p => p.Confirmed);
        return new(2, request.Purpose, request.Kind, request.Version, request.SourceCommit,
            request.RunId, request.RunAttempt, request.JobId, request.Platform,
            Environment: request.Purpose == "release-observation" ? "release-evidence" : "development",
            request.ScopeSha256, context.Scope.Inventories, context.Packages, context.Scope.ProviderScopes,
            StartedAt: started, CompletedAt: completed, Discovered: request.Expected.Length, failed, Skipped: 0, ExitCode: successful ? 0 : processExitCode == 0 ? 1 : processExitCode,
            checks, rows.ToArray(), prerequisites, installation);
    }

    public static async Task WriteAsync(string destination, MachineReport report, CancellationToken token)
    {
        Require(Path.IsPathFullyQualified(destination), "native-report-path");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(report, Manifest.JsonOptions);
        Require(bytes.Length <= EvidenceLimits.ReportBytes, "native-report-size");
        await using var stream = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await stream.WriteAsync(bytes, token).ConfigureAwait(false);
    }

    private static NativeCaseKey Key(NativeCaseResult result) =>
        new()
        {
            Provider = result.Provider,
            Operation = result.Operation,
            Variant = result.Variant,
            Scope = result.Scope,
            Case = result.Case
        };
    public static void Require(bool condition, string code)
    {
        if (!condition) throw new InvalidOperationException(code);
    }
}
