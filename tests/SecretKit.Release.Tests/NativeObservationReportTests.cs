using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.TestFixtures;
using TUnit.Assertions.Extensions;

namespace SecretKit.Release.Tests;

public sealed class NativeObservationReportTests
{
    private static readonly DateTimeOffset Started = new(year: 2026, month: 10, day: 12, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Completed = Started.AddMinutes(1);

    private static (NativeRunRequest Request, NativeReportContext Context, NativeRunResult Result,
        InstallationObservation Installation) Fixture()
    {
        var selected = new NativeProviderScope
        {
            Label = "owned",
            Provider = "AzureKeyVault",
            Deployment = "owned-deployment",
            ApiVersion = "selected-api",
            RuntimeIdentity = "runtime",
            ObserverIdentity = "observer",
            SetupIdentity = "setup",
            DeniedIdentity = "denied",
            AdministrativeIdentity = "administrative"
        };
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "AzureKeyVault",
            Operation = "read",
            Variant = "selected",
            Scope = "owned",
            Case = "selected-contract"
        },
            "Client.ReadAsync(Input,CancellationToken)");
        var scope = new ReleaseScope(Version: "0.1.0-preview.1", SourceCommit: new('a', 40), PackageCandidate.PackageIds,
            [new(Provider: "AzureKeyVault", Operation: "read", Variant: "selected", Scope: "owned", Depth: "complete")],
            ["linux-x64-net10.0", "windows-x64-net10.0"],
            [new(File: "azure-key-vault.json", Sha256: new('b', 64)), new(File: "infisical.json", Sha256: new('c', 64))],
            "complete-live", [new(selected.Label, selected.Provider, selected.Deployment, selected.ApiVersion,
                selected.RuntimeIdentity, selected.ObserverIdentity, selected.SetupIdentity, selected.DeniedIdentity,
                selected.AdministrativeIdentity)]);
        var request = new NativeRunRequest
        {
            Policy = scope.Policy,
            Purpose = "development-observation",
            Provider = "AzureKeyVault",
            Kind = "native-operations",
            Platform = "linux-x64-net10.0",
            Version = scope.Version,
            SourceCommit = scope.SourceCommit,
            ScopeSha256 = Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(scope, Manifest.JsonOptions)),
            RunId = 0,
            RunAttempt = 0,
            JobId = 0,
            Scopes = [selected],
            Expected = [definition],
            Prerequisites = [new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "backend-observer")]
        };
        PackageRecord[] packages = PackageCandidate.PackageIds.Select(id =>
            new PackageRecord(id, File: $"{id}.{scope.Version}.nupkg", Sha256: new('d', 64))).ToArray();
        var context = new NativeReportContext(scope, packages, []);
        var result = new NativeRunResult
        {
            Policy = request.Policy,
            Purpose = request.Purpose,
            Provider = request.Provider,
            Kind = request.Kind,
            Platform = request.Platform,
            Version = request.Version,
            SourceCommit = request.SourceCommit,
            ScopeSha256 = request.ScopeSha256,
            RunId = request.RunId,
            RunAttempt = request.RunAttempt,
            JobId = request.JobId,
            StartedAt = Started,
            CompletedAt = Completed,
            Cases = [new()
            {
                Provider = "AzureKeyVault",
                Operation = "read",
                Variant = "selected",
                Scope = "owned",
                Case = "selected-contract",
                Passed = true,
                EffectObserved = true,
                ReasonCode = "observed"
            }],
            Prerequisites = [new(Provider: "AzureKeyVault", Scope: "owned", Prerequisite: "backend-observer", Confirmed: true)],
            Installation = new(OperatingSystem: "linux", Architecture: "x64", Framework: "net10.0")
        };
        return (request, context, result, new(OperatingSystem: "linux", Architecture: "x64", Framework: "net10.0", ProcessExitCode: 0, ProjectReferences: 0, IsolatedCache: true, "candidate-only"));
    }

    [Test]
    public async Task NativeRequestCannotInferTheReleasePolicy()
    {
        var wire = JsonSerializer.SerializeToNode(Fixture().Request, NativeRunProtocol.JsonOptions)!.AsObject();
        wire.Remove("policy");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(wire, NativeRunProtocol.JsonOptions);
        await Assert.That(() => NativeRunProtocol.Parse<NativeRunRequest>(bytes)).Throws<JsonException>();
    }

    [Test]
    [Arguments("matched")]
    [Arguments("wrong-kind")]
    [Arguments("missing-witness")]
    [Arguments("untrusted-text")]
    public async Task PreviewReportsRequireTheReviewedKindAndBoundedWitnesses(string change)
    {
        var f = Fixture();
        const string operation = "i.runtime.InfisicalClient.ReadAsync";
        const string variant = "latest.Raw.direct";
        const string provider = "Infisical";
        string[] ids = ReleaseProfile.PackageIds(ReleaseProfile.Preview).ToArray();
        var scope = f.Context.Scope with
        {
            Policy = ReleaseProfile.Preview,
            PackageIds = ids,
            NativeOperations = [new(provider, operation, variant, Scope: "owned", Depth: "complete")],
            ProviderScopes = [f.Context.Scope.ProviderScopes.Single() with { Provider = provider }]
        };
        var expected = f.Request.Expected.Single();
        var request = f.Request with
        {
            Policy = scope.Policy,
            Purpose = "release-observation",
            Provider = provider,
            RunId = 1,
            RunAttempt = 1,
            JobId = 2,
            ScopeSha256 = Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(scope, Manifest.JsonOptions)),
            Scopes = [f.Request.Scopes.Single() with { Provider = provider }],
            Expected = [expected with
            {
                Key = expected.Key with { Provider = provider, Operation = operation, Variant = variant },
                ObservationKind = "real-provider"
            }],
            Prerequisites = []
        };
        var result = f.Result with
        {
            Policy = request.Policy,
            Purpose = request.Purpose,
            Provider = provider,
            RunId = request.RunId,
            RunAttempt = request.RunAttempt,
            JobId = request.JobId,
            ScopeSha256 = request.ScopeSha256,
            Cases = [f.Result.Cases.Single() with
            {
                Provider = provider,
                Operation = operation,
                Variant = variant,
                ObservationKind = change == "wrong-kind" ? "controlled-fault" : "real-provider",
                FixtureSha256 = change == "untrusted-text" ? "sensitive-fixture" : new('a', 64),
                WitnessSha256 = change == "missing-witness" ? null : new('b', 64)
            }],
            Prerequisites = []
        };
        var context = new NativeReportContext(scope, f.Context.Packages.Where(p => ids.Contains(p.Id)).ToArray(), []);
        MachineReport report = NativeObservationReport.Create(request, context, result, f.Installation, Started, Completed, 0);
        await Assert.That(report.ExitCode).IsEqualTo(change == "matched" ? 0 : 1);
        await Assert.That(report.NativeCases.Single().WitnessSha256).IsEqualTo(change == "matched" ? new string('b', 64) : null);
        await Assert.That(JsonSerializer.Serialize(report).Contains("sensitive-fixture", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task MeasuredCompletionCreatesCanonicalNonqualifyingDevelopmentReport()
    {
        var f = Fixture();
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context, f.Result, f.Installation,
            Started, Completed, 0);
        await Assert.That(report.SchemaVersion).IsEqualTo(2);
        await Assert.That(report.Discovered).IsEqualTo(1);
        await Assert.That(report.Failed).IsEqualTo(0);
        await Assert.That(report.ExitCode).IsEqualTo(0);
        await Assert.That(report.Purpose).IsEqualTo("development-observation");
        await Assert.That(report.RunId).IsEqualTo(0);
        await Assert.That(report.JobId).IsEqualTo(0);
        await Assert.That(report.NativeCases.Single().EffectObserved).IsTrue();
        await Assert.That(report.Checks.Single().Key).IsEqualTo(f.Context.Scope.NativeOperations.Single().Key);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(report, Manifest.JsonOptions);
        await Assert.That(Manifest.Parse<MachineReport>(bytes).Installation).IsEqualTo(f.Installation);
    }

    [Test]
    [Arguments("deployment")]
    [Arguments("api")]
    [Arguments("role")]
    public async Task NativeReportRejectsRequestScopeThatDisagreesWithBoundManifest(string changed)
    {
        var f = Fixture();
        var selected = f.Request.Scopes.Single();
        var scope = changed switch
        {
            "deployment" => selected with { Deployment = "other-deployment" },
            "api" => selected with { ApiVersion = "other-api" },
            _ => selected with { RuntimeIdentity = "other-runtime" }
        };
        var request = f.Request with { Scopes = [scope] };

        await Assert.That(() => NativeObservationReport.Create(request, f.Context, f.Result, f.Installation,
            Started, Completed, 0)).Throws<InvalidOperationException>().WithMessage("native-report-scope-binding");
    }

    [Test]
    [Arguments("exact")]
    [Arguments("missing")]
    [Arguments("extra")]
    [Arguments("duplicate-manifest")]
    public async Task NativeReportRequiresAllAndOnlySelectedProviderScopes(string selection)
    {
        var f = Fixture();
        var first = f.Request.Scopes.Single();
        var second = first with { Label = "other-owned" };
        var manifestScope = f.Context.Scope.ProviderScopes.Single();
        var context = f.Context with
        {
            Scope = f.Context.Scope with
            {
                ProviderScopes = [manifestScope, manifestScope with { Label = second.Label },
                    .. selection == "duplicate-manifest" ? new[] { manifestScope } : [],
                    manifestScope with { Label = "infisical-owned", Provider = "Infisical" }],
                NativeOperations = [f.Context.Scope.NativeOperations[0],
                    f.Context.Scope.NativeOperations[0] with { Scope = second.Label }]
            }
        };
        var definition = f.Request.Expected.Single();
        var prerequisite = f.Request.Prerequisites.Single();
        var request = f.Request with
        {
            Scopes = selection switch
            {
                "missing" => [first],
                "extra" => [second, first, first with { Label = "not-selected" }],
                _ => [second, first]
            },
            ScopeSha256 = Manifest.Hash(JsonSerializer.SerializeToUtf8Bytes(context.Scope, Manifest.JsonOptions)),
            Expected = selection == "missing" ? [definition] : [definition, definition with
                { Key = definition.Key with { Scope = second.Label } }],
            Prerequisites = selection == "missing" ? [prerequisite] :
                [prerequisite, prerequisite with { Scope = second.Label }]
        };
        var result = f.Result with
        {
            ScopeSha256 = request.ScopeSha256,
            Cases = selection == "missing" ? f.Result.Cases : [f.Result.Cases[0], f.Result.Cases[0] with { Scope = second.Label }],
            Prerequisites = selection == "missing" ? f.Result.Prerequisites :
                [f.Result.Prerequisites[0], f.Result.Prerequisites[0] with { Scope = second.Label }]
        };
        if (selection != "exact")
        {
            await Assert.That(() => NativeObservationReport.Create(request, context, result, f.Installation,
                Started, Completed, 0)).Throws<InvalidOperationException>().WithMessage("native-report-scope-binding");
            return;
        }

        MachineReport report = NativeObservationReport.Create(request, context, result, f.Installation,
            Started, Completed, 0);
        await Assert.That(report.ExitCode).IsEqualTo(0);
        await Assert.That(report.NativeCases.Length).IsEqualTo(2);
        await Assert.That(report.ProviderScopes.Length).IsEqualTo(3);
        await Assert.That(report.ProviderScopes.Single(scope => scope.Provider == "Infisical").Label)
            .IsEqualTo("infisical-owned");
    }

    [Test]
    [Arguments("matched")]
    [Arguments("policy")]
    [Arguments("stage-evidence")]
    [Arguments("recreation")]
    [Arguments("purpose")]
    [Arguments("run")]
    [Arguments("attempt")]
    [Arguments("job")]
    public async Task NativeReportRequiresChildProducerCoordinatesToMatchRequest(string change)
    {
        var f = Fixture();
        var request = f.Request with { Purpose = "release-observation", RunId = 17, RunAttempt = 2, JobId = 29 };
        var matching = f.Result with { Purpose = "release-observation", RunId = 17, RunAttempt = 2, JobId = 29 };
        var child = change switch
        {
            "policy" => matching with { Policy = ReleaseProfile.Preview },
            "stage-evidence" => matching with { DeniedUseSha256 = new('a', 64) },
            "recreation" => matching with { RecreatedUseSha256 = new('a', 64) },
            "purpose" => matching with { Purpose = "development-observation" },
            "run" => matching with { RunId = 18 },
            "attempt" => matching with { RunAttempt = 1 },
            "job" => matching with { JobId = 30 },
            _ => matching
        };

        MachineReport report = NativeObservationReport.Create(request, f.Context, child, f.Installation,
            Started, Completed, 0);

        bool matched = change == "matched";
        await Assert.That(report.ExitCode).IsEqualTo(matched ? 0 : 1);
        await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo(matched ? "observed" : "substituted-result");
        await Assert.That(report.NativeCases.Single().EffectObserved).IsEqualTo(matched);
        await Assert.That(report.Prerequisites.Single().Confirmed).IsEqualTo(matched);
    }

    [Test]
    [Arguments("policy")]
    [Arguments("purpose")]
    [Arguments("runId")]
    [Arguments("runAttempt")]
    [Arguments("jobId")]
    public async Task NativeChildWireRequiresExplicitProducerCoordinates(string field)
    {
        var f = Fixture();
        var wire = JsonSerializer.SerializeToNode(f.Result, NativeRunProtocol.JsonOptions)!.AsObject();
        await Assert.That(wire.Remove(field)).IsTrue();

        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(wire, NativeRunProtocol.JsonOptions);
        await Assert.That(() => NativeRunProtocol.Parse<NativeRunResult>(bytes)).Throws<JsonException>();
    }

    [Test]
    [Arguments("provider")]
    [Arguments("operation")]
    [Arguments("variant")]
    [Arguments("scope")]
    [Arguments("case")]
    public async Task NativeRequestRejectsAnIncompleteCaseKey(string field)
    {
        var wire = JsonSerializer.SerializeToNode(Fixture().Request, NativeRunProtocol.JsonOptions)!;
        var key = wire["expected"]![0]!["key"]!.AsObject();
        await Assert.That(key.Remove(field)).IsTrue();

        var request = NativeRunProtocol.Parse<NativeRunRequest>(JsonSerializer.SerializeToUtf8Bytes(wire));
        await Assert.That(() => request.Validate()).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task NativeChildWireRequiresExplicitCleanupStatus(bool incomplete)
    {
        var source = Fixture().Result;
        var result = source with { Cases = [source.Cases.Single() with { CleanupIncomplete = incomplete }] };
        var wire = JsonSerializer.SerializeToNode(result, NativeRunProtocol.JsonOptions)!.AsObject();
        var row = wire["cases"]!.AsArray().Single()!.AsObject();
        await Assert.That(row["cleanupIncomplete"]!.GetValue<bool>()).IsEqualTo(incomplete);
        var decoded = NativeRunProtocol.Parse<NativeRunResult>(JsonSerializer.SerializeToUtf8Bytes(wire));
        await Assert.That(decoded.Cases.Single().CleanupIncomplete).IsEqualTo(incomplete);
        await Assert.That(row.Remove("cleanupIncomplete")).IsTrue();
        byte[] missing = JsonSerializer.SerializeToUtf8Bytes(wire);
        await Assert.That(() => NativeRunProtocol.Parse<NativeRunResult>(missing)).Throws<JsonException>();
    }

    [Test]
    [Arguments("provider")]
    [Arguments("variant")]
    [Arguments("scope")]
    [Arguments("source")]
    [Arguments("version")]
    [Arguments("duplicate")]
    public async Task SubstitutedChildBindingOrCaseFails(string change)
    {
        var f = Fixture();
        NativeRunResult result = change switch
        {
            "provider" => f.Result with { Provider = "Infisical" },
            "variant" => f.Result with { Cases = [f.Result.Cases[0] with { Variant = "substituted" }] },
            "scope" => f.Result with { Cases = [f.Result.Cases[0] with { Scope = "substituted" }] },
            "source" => f.Result with { SourceCommit = new('f', 40) },
            "version" => f.Result with { Version = "0.2.0" },
            _ => f.Result with { Cases = [f.Result.Cases[0], f.Result.Cases[0]] }
        };
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context, result, f.Installation,
            Started, Completed, 0);
        await Assert.That(report.Failed).IsEqualTo(1);
        await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo("substituted-result");
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task MissingOutputOrUnfinishedRowFailsExpectedDenominator(bool missingOutput)
    {
        var f = Fixture();
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context,
            missingOutput ? null : f.Result with { Cases = [] }, f.Installation, Started, Completed, 0);
        await Assert.That(report.Discovered).IsEqualTo(1);
        await Assert.That(report.Failed).IsEqualTo(1);
        await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo("incomplete-execution");
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task MissingOrUnconfirmedPrerequisiteCannotPass(bool missing)
    {
        var f = Fixture();
        var result = f.Result with
        {
            Prerequisites = missing ? [] : [f.Result.Prerequisites[0] with { Confirmed = false }]
        };
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context, result, f.Installation,
            Started, Completed, 0);
        await Assert.That(report.Failed).IsEqualTo(1);
        await Assert.That(report.Prerequisites.Single().Confirmed).IsFalse();
        await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo("missing-prerequisite");
    }

    [Test]
    public async Task PrerequisiteCollectorStartsFalseAndRetainsObservedFailure()
    {
        var f = Fixture();
        var collector = new NativePrerequisiteObservations();
        await Assert.That(collector.Results(f.Request.Prerequisites).Single().Confirmed).IsFalse();
        collector.Confirm(provider: "AzureKeyVault", scope: "owned", prerequisite: "backend-observer", NativeObservation.Matched);
        await Assert.That(collector.Results(f.Request.Prerequisites).Single().Confirmed).IsTrue();
        collector.Confirm(provider: "AzureKeyVault", scope: "owned", prerequisite: "backend-observer", NativeObservation.Unavailable);
        collector.Confirm(provider: "AzureKeyVault", scope: "owned", prerequisite: "backend-observer", NativeObservation.Matched);
        await Assert.That(collector.Results(f.Request.Prerequisites).Single().Confirmed).IsFalse();
    }

    [Test]
    [Arguments("process-exit")]
    [Arguments("deadline-exceeded")]
    [Arguments("unexpected-cancellation")]
    public async Task ProcessOutcomeInvalidatesSuccessfulChildRows(string failure)
    {
        var f = Fixture();
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context, f.Result,
            f.Installation with { ProcessExitCode = 7 }, Started, Completed, 7,
            failure == "process-exit" ? null : failure);
        await Assert.That(report.ExitCode).IsEqualTo(7);
        await Assert.That(report.Failed).IsEqualTo(1);
        await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo(failure);
    }

    [Test]
    [Arguments("effect")]
    [Arguments("cleanup")]
    [Arguments("cleanup-flag")]
    [Arguments("prior-failure-and-cleanup")]
    [Arguments("reason")]
    [Arguments("gap")]
    [Arguments("installation")]
    public async Task MissingEffectCleanupOrContractGapCannotPass(string change)
    {
        var f = Fixture();
        NativeRunResult result = change switch
        {
            "effect" => f.Result with { Cases = [f.Result.Cases[0] with { EffectObserved = false }] },
            "cleanup" => f.Result with
            { Cases = [f.Result.Cases[0] with { Passed = false, ReasonCode = "cleanup-incomplete" }] },
            "cleanup-flag" => f.Result with { Cases = [f.Result.Cases[0] with { CleanupIncomplete = true }] },
            "prior-failure-and-cleanup" => f.Result with
            { Cases = [f.Result.Cases[0] with { Passed = false, ReasonCode = "observer-unavailable", CleanupIncomplete = true }] },
            "reason" => f.Result with { Cases = [f.Result.Cases[0] with { ReasonCode = "protected-raw-input" }] },
            _ => f.Result
        };
        MachineReport report = NativeObservationReport.Create(f.Request,
            change == "gap" ? f.Context with { ContractGaps = ["read"] } : f.Context, result,
            change == "installation" ? f.Installation with { ProjectReferences = 1 } : f.Installation,
            Started, Completed, 0);
        await Assert.That(report.Failed).IsEqualTo(1);
        if (change == "prior-failure-and-cleanup")
            await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo("observer-unavailable");
        if (change is "cleanup" or "cleanup-flag")
        {
            await Assert.That(report.NativeCases.Single().ReasonCode).IsEqualTo("cleanup-incomplete");
            await Assert.That(report.NativeCases.Single().EffectObserved).IsTrue();
            await Assert.That(report.Checks.Single().Passed).IsFalse();
            await Assert.That(report.ExitCode).IsNotEqualTo(0);
        }
        await Assert.That(JsonSerializer.Serialize(report).Contains("protected-raw-input", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments("setup")]
    [Arguments("runtime")]
    [Arguments("denied")]
    [Arguments("administrative")]
    [Arguments("observer")]
    [Arguments("duplicate")]
    public async Task EveryDistinctRoleLabelIsRequired(string role)
    {
        var f = Fixture();
        NativeProviderScope scope = role switch
        {
            "setup" => f.Request.Scopes[0] with { SetupIdentity = "" },
            "runtime" => f.Request.Scopes[0] with { RuntimeIdentity = "" },
            "denied" => f.Request.Scopes[0] with { DeniedIdentity = "" },
            "administrative" => f.Request.Scopes[0] with { AdministrativeIdentity = "" },
            "observer" => f.Request.Scopes[0] with { ObserverIdentity = "" },
            _ => f.Request.Scopes[0] with { ObserverIdentity = "runtime" }
        };
        await Assert.That(() => (f.Request with { Scopes = [scope] }).Validate()).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ReleasePurposeRequiresRealProducerIdentifiers()
    {
        var f = Fixture();
        await Assert.That(() => (f.Request with { Purpose = "release-observation" }).Validate())
            .Throws<InvalidOperationException>();
        await Assert.That(() => (f.Request with { RunId = 1 }).Validate()).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments(7)]
    [Arguments(9)]
    public async Task IncorrectOriginalPackageCountIsRejected(int count)
    {
        var f = Fixture();
        PackageRecord[] packages = count < f.Context.Packages.Length ? f.Context.Packages[..count] :
            [.. f.Context.Packages, f.Context.Packages[0]];
        await Assert.That(() => NativeObservationReport.Create(f.Request, f.Context with { Packages = packages },
            f.Result, f.Installation, Started, Completed, 0)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ProducerPrivateInputRejectsDuplicateProviderNamesBeforeSelection()
    {
        var request = Fixture().Request;
        byte[] settings = """
            {"AzureKeyVault":{},"\u0041zureKeyVault":{},"Infisical":{}}
            """u8.ToArray();

        await Assert.That(() => NativeConsumerLauncher.EncodePrivateInput(request, settings, producer: true))
            .Throws<InvalidOperationException>().WithMessage("native-input-duplicate");
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task NativePrivateInputFramesOnlyTheSelectedSettings(bool producer)
    {
        var request = Fixture().Request;
        byte[] settings = producer
            ? """{"Infisical":{"fixture":"other"},"AzureKeyVault":{"fixture":"selected"}}"""u8.ToArray()
            : """{"fixture":"selected"}"""u8.ToArray();

        byte[] stdin = NativeConsumerLauncher.EncodePrivateInput(request, settings, producer);

        var envelope = NativeRunProtocol.Parse<NativeRunEnvelope>(stdin);
        await Assert.That(envelope.Request.Provider).IsEqualTo(request.Provider);
        await Assert.That(envelope.FixtureSettings.EnumerateObject().Single().Name).IsEqualTo("fixture");
        await Assert.That(envelope.FixtureSettings.GetProperty("fixture").GetString()).IsEqualTo("selected");
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ChildDecodeClearsOwnedFrameOnSuccessAndRejection(bool duplicate)
    {
        var request = Fixture().Request;
        using JsonDocument settings = JsonDocument.Parse(duplicate
            ? """{"marker":"first","marker":"second"}"""
            : """{"marker":"controlled"}""");
        byte[] frame = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(request, settings.RootElement),
            NativeRunProtocol.JsonOptions);

        if (duplicate)
            await Assert.That(() => NativeRunProtocol.DecodePrivateInput(frame)).Throws<InvalidOperationException>()
                .WithMessage("native-input-duplicate");
        else
        {
            NativeRunEnvelope decoded = NativeRunProtocol.DecodePrivateInput(frame);
            decoded.Request.Validate();
            await Assert.That(decoded.FixtureSettings.GetProperty("marker").GetString()).IsEqualTo("controlled");
        }

        await Assert.That(frame.AsSpan().IndexOfAnyExcept((byte)0)).IsEqualTo(-1);
    }

    [Test]
    public async Task PrivateSettingsSerializeOnlyInStdinEnvelope()
    {
        var f = Fixture();
        var request = f.Request with { FixtureSettings = JsonSerializer.SerializeToElement(new { token = "fixture-private-token" }) };
        await Assert.That(JsonSerializer.Serialize(request, NativeRunProtocol.JsonOptions)
            .Contains("fixture-private-token", StringComparison.Ordinal)).IsFalse();
        byte[] stdin = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(request, request.FixtureSettings),
            NativeRunProtocol.JsonOptions);
        NativeRunEnvelope parsed = NativeRunProtocol.Parse<NativeRunEnvelope>(stdin);
        parsed.Request.Validate();
        await Assert.That(parsed.FixtureSettings.GetProperty("token").GetString()).IsEqualTo("fixture-private-token");
        await Assert.That(request.ToString()).IsEqualTo("[NativeRunRequest]");
    }

    [Test]
    public async Task ReportUsesCreateNewAndEnforcesByteBudget()
    {
        var f = Fixture();
        MachineReport report = NativeObservationReport.Create(f.Request, f.Context, f.Result, f.Installation,
            Started, Completed, 0);
        string directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "report.json");
        try
        {
            await NativeObservationReport.WriteAsync(path, report, CancellationToken.None);
            await Assert.That(() => NativeObservationReport.WriteAsync(path, report, CancellationToken.None)).Throws<IOException>();
            await Assert.That(() => NativeObservationReport.WriteAsync(Path.Combine(directory, "oversized.json"),
                report with { Environment = new('x', EvidenceLimits.ReportBytes) }, CancellationToken.None))
                .Throws<InvalidOperationException>();
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Test]
    public async Task DirectProcessExecutionUsesRealExitAndCancellation()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        await Assert.That(await NativeConsumerLauncher.ProcessAsync(root, ["--version"], null, CancellationToken.None)).IsEqualTo(0);
        await Assert.That(await NativeConsumerLauncher.ProcessAsync(root, ["secretkit-nonexistent-command"], null, CancellationToken.None))
            .IsNotEqualTo(0);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.That(() => NativeConsumerLauncher.ProcessAsync(root, ["--version"], null, cancellation.Token))
            .Throws<OperationCanceledException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task InstalledNativeEntryPointReportsMissingOwnedInputWithoutRemoteCalls(bool release)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        PackageCandidate candidate = PackageCandidate.FromEnvironment(root);
        var f = Fixture();
        NativeRunRequest request = f.Request with
        {
            Version = candidate.Version,
            Purpose = release ? "release-observation" : "development-observation",
            RunId = release ? 17 : 0,
            RunAttempt = release ? 2 : 0,
            JobId = release ? 29 : 0
        };
        string outputs = Path.Combine(root, "artifacts", "native-fixture-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outputs);
        ConsumerInstallation installation = candidate.PrepareConsumer(outputs);
        string project = Path.Combine(root, "tests/fixtures/SecretKit.PackageConsumer/SecretKit.PackageConsumer.csproj");
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        await Assert.That(await NativeConsumerLauncher.ProcessAsync(root,
            ["restore", project, "--configfile", installation.Configuration, .. installation.Properties],
            null, deadline.Token)).IsEqualTo(0);
        candidate.VerifyRestored(assetsPath: Path.Combine(installation.Intermediate, "project.assets.json"), packagesPath: installation.Packages);
        await Assert.That(await NativeConsumerLauncher.ProcessAsync(root,
            ["build", project, "--no-restore", "-c", "Release", .. installation.Properties],
            null, deadline.Token)).IsEqualTo(0);
        string destination = Path.Combine(outputs, "native-result.json");
        byte[] stdin = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(request,
            JsonSerializer.SerializeToElement(new { })), NativeRunProtocol.JsonOptions);
        int exit = await NativeConsumerLauncher.ProcessAsync(root,
            [Path.Combine(installation.Binary, "Release/net10.0/SecretKit.PackageConsumer.dll"),
                "native", "AzureKeyVault", destination], stdin, deadline.Token);
        await Assert.That(exit).IsEqualTo(1);
        NativeRunResult result = NativeRunProtocol.Parse<NativeRunResult>(await File.ReadAllBytesAsync(destination, deadline.Token));
        await Assert.That(result.Purpose).IsEqualTo(request.Purpose);
        await Assert.That(result.RunId).IsEqualTo(request.RunId);
        await Assert.That(result.RunAttempt).IsEqualTo(request.RunAttempt);
        await Assert.That(result.JobId).IsEqualTo(request.JobId);
        await Assert.That(result.Cases.Length).IsEqualTo(request.Expected.Length);
        await Assert.That(result.Cases.Single().ReasonCode).IsEqualTo("missing-input");
        await Assert.That(result.Cases.Single().Passed).IsFalse();
        await Assert.That(result.Prerequisites.Single().Confirmed).IsFalse();
        await Assert.That(result.Installation.Framework).IsEqualTo("net10.0");

        await CheckInstalledNotificationRefusal(root, outputs, installation, request, deadline.Token);
    }

    private static async Task CheckInstalledNotificationRefusal(string root, string outputs,
        ConsumerInstallation installation, NativeRunRequest request, CancellationToken token)
    {
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(await File.ReadAllBytesAsync(
            Path.Combine(root, "docs/internal/releases/admission/azure-key-vault.json"), token));
        var operation = inventory.Operations.Single(row =>
            row.Id == "a.management.VaultAdministration.GetNotificationFullUrlAsync");
        string scope = request.Scopes.Single().Label;
        var definition = new NativeCaseDefinition(new()
        {
            Provider = request.Provider,
            Operation = operation.Id,
            Variant = "selector.exact",
            Scope = scope,
            Case = "selected-contract"
        }, operation.Member);
        var selected = request with
        {
            Expected = [definition],
            Prerequisites = operation.Prerequisites
                .Select(name => new NativePrerequisiteKey(request.Provider, scope, Prerequisite: name)).ToArray()
        };
        var settings = JsonSerializer.SerializeToElement(new
        {
            vaultUri = "https://fixture.invalid",
            setup = Role("setup"),
            runtime = Role("runtime"),
            denied = Role("denied"),
            administrative = Role("administrative"),
            observer = Role("observer"),
            families = new { }
        });
        string destination = Path.Combine(outputs, "native-notification-refusal.json");
        byte[] stdin = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(selected, settings),
            NativeRunProtocol.JsonOptions);
        int exit = await NativeConsumerLauncher.ProcessAsync(root,
            [Path.Combine(installation.Binary, "Release/net10.0/SecretKit.PackageConsumer.dll"),
                "native", selected.Provider, destination], stdin, token);
        await Assert.That(exit).IsEqualTo(1);
        var result = NativeRunProtocol.Parse<NativeRunResult>(await File.ReadAllBytesAsync(destination, token));
        var expected = new NativeCaseResult
        {
            Provider = selected.Provider,
            Operation = operation.Id,
            Variant = definition.Key.Variant,
            Scope = scope,
            Case = definition.Key.Case,
            Passed = false,
            EffectObserved = false,
            ReasonCode = "missing-prerequisite"
        };
        await Assert.That(result.Cases.Single()).IsEqualTo(expected);
        await Assert.That(result.Prerequisites).IsEquivalentTo(selected.Prerequisites.Select(p =>
            new NativePrerequisiteResult(p.Provider, p.Scope, p.Prerequisite, Confirmed: false)).ToArray());

        static object Role(string name) => new { token = $"offline-{name}", expiresAt = "2099-01-01T00:00:00Z" };
    }

    [Test]
    [Arguments("AzureKeyVault")]
    [Arguments("Infisical")]
    public async Task ProducerInputsKeepOriginalRunAndSelectedRoles(string provider)
    {
        var f = Fixture();
        ReleaseManifest manifest = new(3, Family: "SecretKit", f.Context.Scope.Version, f.Context.Scope.SourceCommit,
            Manifest.Repository, 17, Publisher: "publisher", Owner: "owner", Prefix: "SecretKit.", Environment: "nuget-release", NoticesSha256: new('e', 64),
            new(File: "scope.json", Sha256: f.Request.ScopeSha256), f.Context.Packages, [], Policy: ReleaseProfile.Complete);
        var inputs = new CandidateInputs(2, "candidate-inputs-not-approved", 3, manifest);

        NativeHostInputs result = NativeConsumerLauncher.ProducerInputs(inputs, f.Context.Scope,
            provider, kind: "native-operations", platform: "linux-x64-net10.0", 29);

        await Assert.That(result.Provider).IsEqualTo(provider);
        await Assert.That(result.Purpose).IsEqualTo("release-observation");
        await Assert.That(result.SourceCommit).IsEqualTo(manifest.SourceCommit);
        await Assert.That(result.RunId).IsEqualTo(17);
        await Assert.That(result.RunAttempt).IsEqualTo(3);
        await Assert.That(result.JobId).IsEqualTo(29);
        await Assert.That(result.Scopes[0]).IsEqualTo(f.Request.Scopes[0]);
        await Assert.That(result.Operations.Length).IsEqualTo(0);
    }

    [Test]
    [Arguments("source")]
    [Arguments("version")]
    [Arguments("attempt")]
    [Arguments("job")]
    public async Task ProducerInputsRejectSubstitutedBinding(string changed)
    {
        var f = Fixture();
        ReleaseManifest manifest = new(3, Family: "SecretKit", f.Context.Scope.Version, f.Context.Scope.SourceCommit,
            Manifest.Repository, 17, Publisher: "publisher", Owner: "owner", Prefix: "SecretKit.", Environment: "nuget-release", NoticesSha256: new('e', 64),
            new(File: "scope.json", Sha256: f.Request.ScopeSha256), f.Context.Packages, [], Policy: ReleaseProfile.Complete);
        if (changed == "source") manifest = manifest with { SourceCommit = new('f', 40) };
        if (changed == "version") manifest = manifest with { Version = "different" };
        var inputs = new CandidateInputs(2, "candidate-inputs-not-approved", changed == "attempt" ? 0 : 3, manifest);

        await Assert.That(() => NativeConsumerLauncher.ProducerInputs(inputs, f.Context.Scope, provider: "AzureKeyVault",
            kind: "native-operations", platform: "linux-x64-net10.0", changed == "job" ? 0 : 29)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("AzureKeyVault", "azure-key-vault.json")]
    [Arguments("Infisical", "infisical.json")]
    public async Task CompleteCurrentAdmissionFitsBoundedPrivateProtocol(string provider, string file)
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(Manifest.ReadFile(
            directory: Path.Combine(root, "docs/internal/releases/admission"), name: file, 4 * 1024 * 1024));
        var f = Fixture();
        NativeCaseDefinition[] expected = inventory.Operations.SelectMany(o => o.Variants.SelectMany(v =>
            o.RequiredCases.Select(c => new NativeCaseDefinition(new()
            {
                Provider = provider,
                Operation = o.Id,
                Variant = v,
                Scope = "owned",
                Case = c
            }, o.Member)))).ToArray();
        NativeRunRequest request = f.Request with
        {
            Provider = provider,
            Scopes = [f.Request.Scopes[0] with { Provider = provider }],
            Expected = expected,
            Prerequisites = inventory.Operations.SelectMany(o => o.Prerequisites).Distinct()
                .Select(p => new NativePrerequisiteKey(provider, Scope: "owned", Prerequisite: p)).ToArray()
        };
        request.Validate();
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new NativeRunEnvelope(request,
            JsonSerializer.SerializeToElement(new { })), NativeRunProtocol.JsonOptions);
        await Assert.That(bytes.Length).IsLessThan(NativeRunProtocol.MaximumBytes);
        await Assert.That(NativeRunProtocol.Parse<NativeRunEnvelope>(bytes).Request.Expected.Length).IsEqualTo(expected.Length);
    }
}
