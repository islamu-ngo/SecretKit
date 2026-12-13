using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;
using static SecretKit.Infisical.Conformance.Tests.ControlledStaticFixture;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalStaticFamilyTests
{
    private const string CreateMember = "SecretKit.Infisical.InfisicalSecretClient.CreateAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)";
    private const string ReadMember = "SecretKit.Infisical.InfisicalSecretClient.ReadAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)";

    [Test]
    public async Task MissingInputFailsEveryRegisteredAdmissionCase()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        string[] methods = ["ReadAsync", "ReadNativeAsync", "InspectAsync", "InspectNativeAsync", "CreateAsync", "UpdateValueAsync",
            "CreateSecretsAsync", "UpdateSecretsAsync", "DeleteSecretsAsync"];
        NativeCaseDefinition[] expected = inventory.RootElement.GetProperty("operations").EnumerateArray()
            .Where(o => o.GetProperty("id").GetString() is { } id &&
                (id.StartsWith("i.runtime.InfisicalSecretScope.", StringComparison.Ordinal) ||
                    methods.Any(m => id == "i.runtime.InfisicalClient." + m)))
            .SelectMany(o => o.GetProperty("variants").EnumerateArray().SelectMany(v =>
                o.GetProperty("requiredCases").EnumerateArray().Select(c => new NativeCaseDefinition(
                    new()
                    {
                        Provider = "Infisical",
                        Operation = o.GetProperty("id").GetString()!,
                        Variant = v.GetString()!,
                        Scope = "local",
                        Case = c.GetString()!
                    },
                    o.GetProperty("member").GetString()!)))).ToArray();
        using NativeEnvironment env = Environment(new Uri("http://127.0.0.1:1"), new JsonObject());
        var registry = new NativeCaseRegistry();
        InfisicalStaticFamilies.Register(registry, env, expected);
        IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, expected, CancellationToken.None);
        await Assert.That(results.Count).IsEqualTo(expected.Length);
        await Assert.That(results.Count).IsGreaterThan(0);
        await Assert.That(results.All(r => !r.Passed && r.ReasonCode == "missing-input")).IsTrue();
    }

    [Test]
    [Arguments("folder-rejected")]
    [Arguments("folder-lost")]
    [Arguments("folder-bad-observer")]
    [Arguments("folder-unsafe-child")]
    [Arguments("folder-delete-denied")]
    [Arguments("folder-unconfirmed")]
    [Arguments("folder-id-retained")]
    [Arguments("folder-good")]
    [Arguments("folder-retain")]
    public async Task StaticFolderCleanupRequiresVerifiedIdentityAndConfirmedDescendantAbsence(string mode)
    {
        await using var backend = new OfflineBackend(mode);
        using NativeEnvironment env = Environment(backend.Origin, new JsonObject());
        var probe = new NativeCaseProbe();
        var key = new NativeCaseKey
        {
            Provider = "Infisical",
            Operation = "folder-cleanup",
            Variant = "exact",
            Scope = "local",
            Case = "independent-effect"
        };
        string? failure = null;
        try
        {
            await using var fixture = new StaticOwnedFixture(env, Fixture(), probe, "local");
            await fixture.InitializeAsync(default, "root");
            await fixture.AddFolderAsync(default, "sibling");
            await fixture.AddFolderAsync(default, "child", childOfRoot: true);
            if (mode == "folder-retain") fixture.RetainForRecovery();
            probe.Effect(NativeObservation.Matched);
        }
        catch (NativeCaseFailureException error) { failure = error.Message; }

        string[] expectedDeletes = mode switch
        {
            "folder-good" => ["child", "root", "sibling"],
            "folder-delete-denied" or "folder-unconfirmed" or "folder-id-retained" => ["child", "sibling"],
            "folder-unsafe-child" => ["sibling"],
            _ => []
        };
        var expected = expectedDeletes.Select(name => backend.FolderCoordinate(name)).ToArray();
        await Assert.That(string.Join(",", backend.FolderDeletes)).IsEqualTo(string.Join(",", expected));
        var result = probe.Result(key);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(mode != "folder-good");
        await Assert.That(failure).IsEqualTo(mode switch
        {
            "folder-rejected" or "folder-lost" or "folder-unsafe-child" => "missing-prerequisite",
            "folder-bad-observer" => "observer-unavailable",
            _ => null
        });
        await Assert.That(result.ReasonCode).IsEqualTo(failure ??
            (mode == "folder-good" ? "observed" : "cleanup-incomplete"));
    }

    [Test]
    [Arguments("good", "observed")]
    [Arguments("denied", "observed")]
    [Arguments("bad-effect", "effect-mismatch")]
    [Arguments("cleanup", "cleanup-incomplete")]
    [Arguments("observer", "observer-unavailable")]
    [Arguments("rights", "missing-prerequisite")]
    [Arguments("lost", "observed")]
    [Arguments("cancel", "cleanup-incomplete")]
    public async Task StaticMutationRequiresIndependentStateAndOwnedCleanup(string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        string caseName = mode == "denied" ? "denied-authority" :
            mode == "lost" ? "lost-response-no-replay" : mode == "cancel" ?
                "cancellation-boundary" : "independent-effect";
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.CreateAsync",
            Variant = "shared.raw.unversioned.Applied",
            Scope = "local",
            Case = caseName
        }, CreateMember);
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(), Key: "TARGET", Value: "new",
            mode == "denied" ? SecretErrorCategory.Denied : null,
            mode == "denied" ? DispatchEvidence.Rejected : mode is "lost" or "cancel" ?
                DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied,
            InfisicalChangeDisposition.Applied,
            [new("TARGET", mode is "denied" or "cancel" ? SecretErrorCategory.Absent : null,
                mode is "denied" or "cancel" ? null : "new", mode is "denied" or "cancel" ? null : 1)]);
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-InfisicalStaticChanges", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        if (mode != "cleanup") await Assert.That(backend.OwnedFolderCount).IsEqualTo(mode == "cancel" ? 1 : 0);
        if (mode == "lost") await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(1);
        if (mode == "cancel")
        {
            await Assert.That(backend.RuntimeMutationCount).IsEqualTo(0);
            await Assert.That(row.EffectObserved).IsTrue();
            await Assert.That(row.CleanupIncomplete).IsTrue();
        }
    }

    public static IEnumerable<(bool Update, string Variant, string Case, bool UnexpectedApproval)> StaticChangeCases()
    {
        foreach (string boundary in new[] { "selected-contract", "denied-authority", "cancellation-boundary",
            "independent-effect", "lost-response-no-replay" })
        {
            foreach (bool update in new[] { false, true })
            {
                yield return (update, "shared.raw.unversioned.Applied", boundary, false);
                yield return (update, "shared.raw.unversioned.SubmittedForApproval", boundary, false);
                yield return (update, update ? "update.shared.raw.unversioned" : "create.shared.raw.unversioned", boundary, false);
            }
            yield return (false, "pre-dispatch-recovery", boundary, false);
            yield return (false, "dispatched-no-replay", boundary, false);
        }
        yield return (false, "shared.raw.unversioned.Applied", "independent-effect", true);
        yield return (true, "shared.raw.unversioned.Applied", "independent-effect", true);
        yield return (false, "shared.raw.unversioned.Applied", "lost-response-no-replay", true);
        yield return (true, "shared.raw.unversioned.Applied", "lost-response-no-replay", true);
        yield return (false, "create.shared.raw.unversioned", "lost-response-no-replay", true);
        yield return (true, "update.shared.raw.unversioned", "lost-response-no-replay", true);
    }

    [Test]
    [MethodDataSource(nameof(StaticChangeCases))]
    public async Task StaticChangeRequiresOriginalReceiptAndSettledApproval(
        bool update, string variant, string caseName, bool unexpectedApproval)
    {
        bool denied = caseName == "denied-authority";
        bool lost = caseName == "lost-response-no-replay";
        bool cancel = caseName == "cancellation-boundary";
        bool approval = variant == "shared.raw.unversioned.SubmittedForApproval";
        bool prepared = !variant.StartsWith("shared.", StringComparison.Ordinal);
        bool pending = approval && !denied || unexpectedApproval;
        bool retain = pending || cancel;
        bool unchanged = approval || denied || cancel;
        string mode = (pending, lost) switch
        {
            (true, true) => "approval-lost",
            (true, false) => "approval",
            (false, true) => "lost",
            _ => "good"
        };
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = prepared ? "i.runtime.InfisicalMutationOperation.ExecuteAsync" :
                update ? "i.runtime.InfisicalClient.UpdateValueAsync" : "i.runtime.InfisicalClient.CreateAsync",
            Variant = variant,
            Scope = "local",
            Case = caseName
        }, prepared ? "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)" :
            update ? "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)" :
            CreateMember);
        var baseline = update ? new StaticExpectedSecret("TARGET", null, "old", 1) :
            new StaticExpectedSecret("TARGET", SecretErrorCategory.Absent, Value: null, Version: null);
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            update ? Fixture(new StaticSeed(Key: "TARGET", Value: "old")) : Fixture(), Key: "TARGET", Value: "new",
            denied ? SecretErrorCategory.Denied : null,
            denied ? DispatchEvidence.Rejected : cancel || lost ? DispatchEvidence.PossiblyDispatched :
                approval ? DispatchEvidence.Pending : DispatchEvidence.Applied,
            approval ? InfisicalChangeDisposition.SubmittedForApproval : InfisicalChangeDisposition.Applied,
            [unchanged ? baseline : new("TARGET", null, "new", update ? 2 : 1)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        string reason = (unexpectedApproval, lost, update) switch
        {
            (true, false, _) => "contract-mismatch",
            (true, true, true) => "effect-mismatch",
            _ => pending ? "observer-unavailable" : cancel ? "cleanup-incomplete" : "observed"
        };
        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.EffectObserved).IsEqualTo(!pending);
        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(denied || cancel ? 0 : 1);
        await Assert.That(backend.RuntimeMutationCount).IsEqualTo(unchanged || unexpectedApproval ? 0 : 1);
        await Assert.That(backend.FolderDeletes.Count).IsEqualTo(retain ? 0 : 1);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(retain ? 1 : 0);
        await Assert.That(backend.RetainedVersions).IsEqualTo(retain && update ? 1 : 0);
        await Assert.That(row.CleanupIncomplete).IsEqualTo(retain);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LostWriteCannotSelectUnchangedMaterialAsProof(bool update)
    {
        await using var backend = new OfflineBackend("approval-lost");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalMutationOperation.ExecuteAsync",
            Variant = update ? "update.shared.raw.unversioned" : "create.shared.raw.unversioned",
            Scope = "local",
            Case = "lost-response-no-replay"
        }, "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)");
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            update ? Fixture(new StaticSeed(Key: "TARGET", Value: "old")) : Fixture(), Key: "TARGET", Value: "new",
            null, DispatchEvidence.PossiblyDispatched, InfisicalChangeDisposition.Applied,
            [update ? new("TARGET", null, "old", 1) : new("TARGET", SecretErrorCategory.Absent, Value: null, Version: null)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(row.EffectObserved).IsFalse();
        await Assert.That(backend.SetupFolderCreates).IsEqualTo(0);
        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "no-op-same", "missing-input", 0)]
    [Arguments(true, "no-op-same", "missing-input", 0)]
    [Arguments(true, "no-op-different", "effect-mismatch", 1)]
    [Arguments(true, "frozen-version", "effect-mismatch", 1)]
    [Arguments(false, "stale-runtime-version", "effect-mismatch", 1)]
    [Arguments(true, "stale-runtime-version", "effect-mismatch", 1)]
    public async Task AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance(
        bool prepared, string mode, string reason, int writes)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = prepared ?
            "i.runtime.InfisicalMutationOperation.ExecuteAsync" : "i.runtime.InfisicalClient.UpdateValueAsync",
            Variant = prepared ? "update.shared.raw.unversioned" : "shared.raw.unversioned.Applied",
            Scope = "local",
            Case = "independent-effect"
        },
            prepared ? "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)" :
                "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        string requested = mode == "no-op-same" ? "old" : "new";
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(new StaticSeed(Key: "TARGET", Value: "old")), Key: "TARGET", Value: requested,
            null, DispatchEvidence.Applied, InfisicalChangeDisposition.Applied,
            [new("TARGET", null, requested, 2)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(backend.RuntimeMutationCount).IsEqualTo(writes);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("setup-create-lost", false, 1)]
    [Arguments("setup-update-lost", false, 2)]
    [Arguments("setup-update-lost", true, 2)]
    [Arguments("setup-update-pending", false, 1)]
    [Arguments("setup-update-pending", true, 1)]
    [Arguments("setup-update-denied", false, 0)]
    [Arguments("setup-update-denied", true, 0)]
    public async Task PinnedReadRetainsUnsettledSetupWithoutReplay(string mode, bool native, int retainedVersions)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = native ? "i.runtime.InfisicalClient.ReadNativeAsync" : "i.runtime.InfisicalClient.ReadAsync",
            Variant = "version.Raw.direct",
            Scope = "local",
            Case = "independent-effect"
        }, native
            ? "SecretKit.Infisical.InfisicalSecretClient.ReadNativeAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)"
            : ReadMember);
        var fixture = Fixture(new StaticSeed(Key: "TARGET", Value: "first"));
        object input = native ? new { fixture, key = "TARGET", latestValue = "second" }
            : new InfisicalClientEffects.StaticReadInput(fixture, "TARGET", 1, "second", [], null,
                [new("TARGET", null, "first", 1)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        var result = await RunAsync(env, definition);

        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(result.EffectObserved).IsFalse();
        await Assert.That(backend.SetupSecretWrites).IsEqualTo(mode == "setup-create-lost" ? 1 : 2);
        await Assert.That(backend.RetainedVersions).IsEqualTo(retainedVersions);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retainedVersions != 0);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(retainedVersions == 0 ? 0 : 1);
        await Assert.That(env.PrerequisiteResults([new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(retainedVersions == 0);
    }

    public static IEnumerable<(string Variant, string Case)> PortableReadCases()
    {
        foreach (string version in new[] { "latest", "version" })
            foreach (string resolution in new[] { "Raw", "ExpandedReferences" })
                foreach (string source in new[] { "direct", "imports" })
                    foreach (string boundary in new[] { "selected-contract", "denied-authority", "cancellation-boundary", "independent-effect" })
                        yield return ($"{version}.{resolution}.{source}", boundary);
    }

    [Test]
    [MethodDataSource(nameof(PortableReadCases))]
    public async Task PortableReadSelectsExactVersionResolutionAndSource(string variant, string caseName)
    {
        bool pinned = variant.StartsWith("version.", StringComparison.Ordinal);
        bool expanded = variant.Contains(".ExpandedReferences.", StringComparison.Ordinal);
        bool imported = variant.EndsWith(".imports", StringComparison.Ordinal);
        await using var backend = new OfflineBackend(imported ? "import-cleanup-confirmed" : "good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.ReadAsync",
            Variant = variant,
            Scope = "local",
            Case = caseName
        }, ReadMember);
        StaticSeed[] seeds = [new(Key: "OTHER", Value: "resolved"), new(Key: "TARGET", Value: "${OTHER}")];
        var input = new InfisicalClientEffects.StaticReadInput(imported ? Fixture() : Fixture(seeds),
            "TARGET", pinned ? 1 : null, pinned ? "replacement" : null, imported ? seeds : [],
            caseName == "denied-authority" ? SecretErrorCategory.Denied : null,
            [new("TARGET", null, expanded ? "resolved" : "${OTHER}", 1)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        var result = await RunAsync(env, definition);

        await Assert.That(result.Passed).IsTrue().Because(result.ReasonCode);
        await Assert.That(backend.SetupSecretWrites).IsEqualTo(pinned ? 3 : 2);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("ReadAsync", "cancellation-boundary")]
    [Arguments("ReadAsync", "selected-contract")]
    [Arguments("ReadAsync", "denied-authority")]
    [Arguments("ReadAsync", "independent-effect")]
    [Arguments("GetSecretAsync", "selected-contract")]
    [Arguments("GetSecretAsync", "denied-authority")]
    [Arguments("GetSecretAsync", "cancellation-boundary")]
    [Arguments("GetSecretAsync", "independent-effect")]
    [Arguments("optional", "selected-contract")]
    [Arguments("optional", "denied-authority")]
    [Arguments("optional", "cancellation-boundary")]
    [Arguments("optional", "independent-effect")]
    [Arguments("absent", "selected-contract")]
    [Arguments("absent", "denied-authority")]
    [Arguments("absent", "cancellation-boundary")]
    [Arguments("absent", "independent-effect")]
    public async Task ReadStillRequiresIndependentStateAcrossDispatchBoundaries(string route, string caseName)
    {
        await using var backend = new OfflineBackend("good");
        bool absent = route == "absent";
        bool denied = caseName == "denied-authority";
        string method = route is "optional" or "absent" ? "ReadAsync" : route;
        string variant = route switch
        {
            "ReadAsync" => "latest.Raw.direct.scoped-key",
            "GetSecretAsync" => "latest.Raw.direct.required-secret",
            "optional" => "latest.Raw.direct.optional-secret",
            "absent" => "latest.Raw.direct.absent",
            _ => throw new ArgumentOutOfRangeException(nameof(route))
        };
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalSecretScope." + method,
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            $"SecretKit.Infisical.InfisicalSecretScope.{method}(System.String,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticReadInput(
            absent ? Fixture() : Fixture(new StaticSeed(Key: "TARGET", Value: "seed")),
            "TARGET", Version: null, LatestValue: null, [], denied ? SecretErrorCategory.Denied : absent ? SecretErrorCategory.Unknown : null,
            absent ? [new("TARGET", SecretErrorCategory.Absent, Value: null, Version: null)] : [new("TARGET", null, "seed", 1)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("good", "selected-contract", false, "observed")]
    [Arguments("good", "denied-authority", false, "observed")]
    [Arguments("good", "cancellation-boundary", false, "observed")]
    [Arguments("good", "independent-effect", false, "observed")]
    [Arguments("good", "selected-contract", true, "observed")]
    [Arguments("good", "denied-authority", true, "observed")]
    [Arguments("good", "cancellation-boundary", true, "observed")]
    [Arguments("good", "independent-effect", true, "observed")]
    [Arguments("scoped-hidden", "independent-effect", true, "contract-mismatch")]
    [Arguments("target-first", "independent-effect", true, "missing-prerequisite")]
    public async Task ScopedInspectionDistinguishesSelectedMetadataFromIncompleteListing(
        string mode, string caseName, bool incomplete, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalSecretScope.InspectAsync",
            Variant = incomplete ? "direct-folder.metadata.incomplete-missing-unknown" : "direct-folder.metadata.selected-key",
            Scope = "local",
            Case = caseName
        },
            "SecretKit.Infisical.InfisicalSecretScope.InspectAsync(System.String,System.Int32,System.Threading.CancellationToken)");
        var fixture = !incomplete ? Fixture(new StaticSeed(Key: "TARGET", Value: "seed")) :
            mode == "target-first" ? Fixture(new(Key: "TARGET", Value: "seed"), new(Key: "FIRST", Value: "unselected")) :
            Fixture(new(Key: "FIRST", Value: "unselected"), new(Key: "TARGET", Value: "seed"));
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-InfisicalClient", definition, new { Fixture = fixture, Key = "TARGET" }));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("import-cleanup-denied", false)]
    [Arguments("import-cleanup-listed", false)]
    [Arguments("import-cleanup-confirmed", false)]
    [Arguments("import-cleanup-lost-create", false)]
    [Arguments("import-cleanup-invalid-delete-ack", false)]
    [Arguments("import-cleanup-denied", true)]
    [Arguments("import-cleanup-listed", true)]
    [Arguments("import-cleanup-confirmed", true)]
    [Arguments("import-cleanup-lost-create", true)]
    [Arguments("import-cleanup-invalid-delete-ack", true)]
    public async Task ImportedReadRetainsSourceUntilDestinationRemovalIsConfirmed(string mode, bool inventory)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = inventory ? "i.runtime.InfisicalClient.InspectNativeAsync" : "i.runtime.InfisicalClient.ReadAsync",
            Variant = inventory ? "imports.unresolved-provenance" : "latest.Raw.imports",
            Scope = "local",
            Case = "independent-effect"
        }, inventory
            ? "SecretKit.Infisical.InfisicalInventoryClient.InspectNativeAsync(SecretKit.Infisical.InfisicalInventorySelection,System.Threading.CancellationToken)"
            : ReadMember);
        var source = new StaticSeed(Key: "TARGET", Value: "source-only");
        object input = inventory
            ? new { fixture = Fixture(new StaticSeed(Key: "LOCAL", Value: "direct")), additionalSeed = source }
            : new InfisicalClientEffects.StaticReadInput(Fixture(), "TARGET", Version: null, LatestValue: null,
                [source], null, [new("TARGET", null, "source-only", 1)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        NativeCaseResult result = await RunAsync(env, definition);

        bool confirmed = mode == "import-cleanup-confirmed";
        bool lost = mode == "import-cleanup-lost-create";
        bool invalidDeleteAck = mode == "import-cleanup-invalid-delete-ack";
        await Assert.That(backend.ImportedExactReadRoles.ToArray()).IsEquivalentTo(
            lost || inventory ? Array.Empty<string>() : new[] { "runtime", "observer", "runtime" });
        await Assert.That(result.ReasonCode).IsEqualTo(confirmed ? "observed" : lost ? "missing-prerequisite" : "cleanup-incomplete");
        await Assert.That(result.Passed).IsEqualTo(confirmed);
        await Assert.That(result.EffectObserved).IsEqualTo(!lost);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!confirmed);
        await Assert.That(backend.HasImportedSourceMaterial).IsEqualTo(!confirmed);
        await Assert.That(backend.ImportCleanupEvents.ToArray()).IsEquivalentTo(confirmed
            ? new[] { "destination-delete", "destination-exact-absent", "destination-list-absent", "source-delete" }
            : invalidDeleteAck ? new[] { "destination-delete", "destination-exact-absent", "destination-list-absent" }
            : new[] { "destination-delete", mode == "import-cleanup-listed" ? "destination-exact-absent" : "destination-exact-present",
                "destination-list-present" });
        if (confirmed)
            await Assert.That(string.Join(",", backend.ImportCleanupEvents)).IsEqualTo(
                "destination-delete,destination-exact-absent,destination-list-absent,source-delete");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(confirmed ? 0 : invalidDeleteAck ? 1 : 2);
        await Assert.That(backend.ImportCount).IsEqualTo(confirmed || invalidDeleteAck ? 0 : 1);
        await Assert.That(env.PrerequisiteResults([new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(confirmed);
    }

    [Test]
    public async Task WrongFullMemberFailsBeforeFixtureCreation()
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.ReadAsync",
            Variant = "latest.Raw.direct",
            Scope = "local",
            Case = "selected-contract"
        }, ReadMember + ".wrong");
        using NativeEnvironment env = Environment(backend.Origin, new JsonObject());
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo("contract-mismatch");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BulkCreationNeedsObserverAndDeniedIdentity(bool denied)
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.CreateSecretsAsync",
            Variant = "type.Shared",
            Scope = "local",
            Case = denied ? "denied-authority" : "independent-effect"
        },
            "SecretKit.Infisical.InfisicalSecretClient.CreateSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(Fixture(),
            [new(Key: "TARGET", Value: "new", NewName: null, Comment: null, Metadata: null, TagIds: null, SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null, ClearReminderNote: false, ClearReminderRepeatDays: false, null,
                InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            denied ? SecretErrorCategory.Denied : null,
            denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, ExpectedAllApplied: true, ExpectedApprovalPending: false,
            [DispatchEvidence.Applied], [new("TARGET", denied ? SecretErrorCategory.Absent : null,
                denied ? null : "new", denied ? null : 1)], []);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.Passed).IsTrue();
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("type.Personal", "cancellation-boundary", true, "TARGET", "observer-unavailable")]
    [Arguments("type.Personal", "lost-response-no-replay", true, "TARGET", "observer-unavailable")]
    [Arguments("type.Personal", "cancellation-boundary", true, "", "missing-input")]
    [Arguments("type.Personal", "lost-response-no-replay", true, "", "missing-input")]
    [Arguments("type.Personal", "independent-effect", true, "TARGET", "observed")]
    [Arguments("type.Personal", "lost-response-no-replay", false, "TARGET", "contract-mismatch")]
    [Arguments("type.Shared", "cancellation-boundary", false, "TARGET", "cleanup-incomplete")]
    [Arguments("type.Shared", "lost-response-no-replay", false, "TARGET", "observed")]
    public async Task BulkCreatePersonalInterruptionRequiresAReachableSendBoundary(
        string variant, string boundary, bool personalItem, string key, string reason)
    {
        bool lost = boundary == "lost-response-no-replay";
        bool personalVariant = variant == "type.Personal";
        await using var backend = new OfflineBackend(lost ? "lost" : "good");
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        const string operation = "i.runtime.InfisicalClient.CreateSecretsAsync";
        JsonElement row = inventory.RootElement.GetProperty("operations").EnumerateArray().Single(o =>
            o.GetProperty("id").GetString() == operation &&
            o.GetProperty("variants").EnumerateArray().Any(v => v.GetString() == variant) &&
            o.GetProperty("requiredCases").EnumerateArray().Any(c => c.GetString() == boundary));
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = operation,
            Variant = variant,
            Scope = "local",
            Case = boundary
        },
            row.GetProperty("member").GetString()!);
        bool applied = lost && !personalVariant;
        var input = new NativeBulkEffects.BulkInput(Fixture(),
            [new(key, Value: "new", NewName: null, Comment: null, Metadata: null, TagIds: null, SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null, ClearReminderNote: false, ClearReminderRepeatDays: false, null,
                personalItem ? InfisicalSecretType.Personal : InfisicalSecretType.Shared)],
            InfisicalBulkUpdateMode.FailOnNotFound, personalVariant ? SecretErrorCategory.Invalid : null,
            personalVariant ? DispatchEvidence.NotDispatched : DispatchEvidence.PossiblyDispatched,
            ExpectedAllApplied: false, ExpectedApprovalPending: false, [], [new(key, applied ? null : SecretErrorCategory.Absent,
                applied ? "new" : null, applied ? 1 : null)], []);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));

        NativeCaseResult result = await RunAsync(env, definition);

        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(applied ? 1 : 0);
        bool uncertain = reason == "cleanup-incomplete";
        await Assert.That(result.EffectObserved).IsEqualTo(uncertain || reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(uncertain);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(uncertain ? 1 : 0);
        await Assert.That(backend.SetupFolderCreates).IsEqualTo(uncertain || reason == "observed" ? 1 : 0);
        await Assert.That(env.PrerequisiteResults([new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(reason == "observed");
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
    }

    public static IEnumerable<(string Method, string Mode)> BulkSettlementCases()
    {
        foreach (string method in new[] { "CreateSecretsAsync", "UpdateSecretsAsync", "DeleteSecretsAsync" })
        {
            foreach (string mode in new[] { "good", "denied", "approval", "bulk-partial", "cancel", "lost",
                "approval-lost", "unobserved-lost", "unchanged", "duplicate" })
                yield return (method, mode);
            yield return (method, method == "DeleteSecretsAsync" ? "unseeded" : "wrong-version");
            if (method == "UpdateSecretsAsync")
            {
                yield return (method, "upsert-lost");
                yield return (method, "all-new-lost");
            }
        }
    }

    [Test]
    [MethodDataSource(nameof(BulkSettlementCases))]
    public async Task BulkCleanupRequiresEveryOriginalItemToSettle(string method, string mode)
    {
        bool invalid = mode is "unchanged" or "duplicate" or "unseeded" or "wrong-version";
        await using var backend = new OfflineBackend(invalid ? "approval-lost" :
            mode is "unobserved-lost" or "upsert-lost" or "all-new-lost" ? "lost" : mode);
        string boundary = mode switch
        {
            "denied" => "denied-authority",
            "cancel" => "cancellation-boundary",
            "lost" or "approval-lost" or "unobserved-lost" or "upsert-lost" or "all-new-lost" => "lost-response-no-replay",
            _ when invalid => "lost-response-no-replay",
            _ => "independent-effect"
        };
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient." + method,
            Variant = mode == "approval" ? "result.approval-pending" :
                mode is "bulk-partial" or "unobserved-lost" ? "result.unobserved-items" :
                mode == "upsert-lost" ? "mode.Upsert" : "type.Shared",
            Scope = "local",
            Case = boundary
        }, BulkAuxiliaryContract.Member(method));
        var input = BulkSettlementInput(method, mode);
        using var env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        string reason = mode switch
        {
            _ when invalid => "missing-input",
            "approval" or "bulk-partial" or "unobserved-lost" => "observer-unavailable",
            "approval-lost" => method == "CreateSecretsAsync" ? "observer-unavailable" : "effect-mismatch",
            "cancel" => "cleanup-incomplete",
            _ => "observed"
        };
        bool retain = mode is "approval" or "bulk-partial" or "cancel" or "approval-lost" or "unobserved-lost";
        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        await Assert.That(row.CleanupIncomplete).IsEqualTo(retain);
        if (invalid) await Assert.That(backend.SetupFolderCreates).IsEqualTo(0);
        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(invalid || mode is "cancel" or "denied" ? 0 : 1);
        await Assert.That(backend.FolderDeletes.Count).IsEqualTo(retain || invalid ? 0 : 1);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(retain ? 1 : 0);
        int retainedVersions = mode is "bulk-partial" or "unobserved-lost"
            ? method == "DeleteSecretsAsync" ? 0 : method == "CreateSecretsAsync" ? 2 : 4
            : retain && method != "CreateSecretsAsync" ? 2 : 0;
        await Assert.That(backend.RetainedVersions).IsEqualTo(retainedVersions);
        await Assert.That(env.PrerequisiteResults([new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(reason == "observed");
    }

    private static NativeBulkEffects.BulkInput BulkSettlementInput(string method, string mode)
    {
        bool create = method == "CreateSecretsAsync";
        bool delete = method == "DeleteSecretsAsync";
        bool baseline = mode is "denied" or "cancel" or "approval" or "unchanged";
        string[] keys = ["FIRST", "SECOND"];
        var fixture = create || mode is "unseeded" or "all-new-lost" ? Fixture() :
            Fixture(keys.Select(key => new StaticSeed(key, Value: "old")).ToArray());
        var items = keys.Select(key => new NativeBulkEffects.BulkSecretInput(key, Value: delete ? null : "new",
            NewName: null, Comment: null, Metadata: null, TagIds: null, SelectedFolder: false,
            SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null, ClearReminderNote: false,
            ClearReminderRepeatDays: false, null, InfisicalSecretType.Shared)).ToArray();
        bool absent = baseline ? create : delete;
        var states = keys.Select(key => new StaticExpectedSecret(key, absent ? SecretErrorCategory.Absent : null,
            absent ? null : baseline ? "old" : "new", absent ? null : baseline || create || mode == "all-new-lost" ? 1 : 2)).ToArray();
        if (mode == "duplicate") states = [.. states, states[1]];
        if (mode == "wrong-version") states[1] = states[1] with { Version = 3 };
        if (mode == "upsert-lost")
        {
            fixture = Fixture(new StaticSeed(Key: "FIRST", Value: "old"));
            states[1] = states[1] with { Version = 1 };
        }
        DispatchEvidence envelope = mode switch
        {
            "approval" => DispatchEvidence.Pending,
            "denied" => DispatchEvidence.Rejected,
            "good" => DispatchEvidence.Applied,
            _ => DispatchEvidence.PossiblyDispatched
        };
        var updateMode = mode is "upsert-lost" or "all-new-lost" ? InfisicalBulkUpdateMode.Upsert : InfisicalBulkUpdateMode.FailOnNotFound;
        return new(fixture, items, updateMode,
            mode == "denied" ? SecretErrorCategory.Denied : null, envelope, ExpectedAllApplied: mode == "good",
            ExpectedApprovalPending: mode == "approval",
            mode == "bulk-partial" ? [DispatchEvidence.Applied, DispatchEvidence.PossiblyDispatched] : [envelope, envelope],
            states, []);
    }

    [Test]
    [Arguments("CreateSecretsAsync")]
    [Arguments("UpdateSecretsAsync")]
    [Arguments("DeleteSecretsAsync")]
    public async Task AppliedBulkResultRequiresARealTransition(string method)
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient." + method,
            Variant = "result.applied-items",
            Scope = "local",
            Case = "independent-effect"
        }, BulkAuxiliaryContract.Member(method));
        var input = BulkSettlementInput(method, mode: "good");
        if (method == "CreateSecretsAsync")
        {
            input.Items[1] = input.Items[1] with { Key = "first" };
            input = input with
            {
                ExpectedStatus = SecretErrorCategory.Invalid,
                ExpectedReceipt = DispatchEvidence.NotDispatched,
                ExpectedState = input.Items.Select(i => new StaticExpectedSecret(i.Key, SecretErrorCategory.Absent, Value: null, Version: null)).ToArray()
            };
        }
        else if (method == "UpdateSecretsAsync")
        {
            input.Items[1] = input.Items[1] with { Value = "old" };
            input.ExpectedState[1] = input.ExpectedState[1] with { Value = "old" };
        }
        else input = input with { Fixture = Fixture() };
        using var env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(backend.SetupFolderCreates).IsEqualTo(0);
        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(0);
    }

    [Test]
    [Arguments("UpdateSecretsAsync")]
    [Arguments("DeleteSecretsAsync")]
    public async Task BulkUpdateAndDeletionObserveDownstreamState(string method)
    {
        await using var backend = new OfflineBackend("good");
        bool delete = method == "DeleteSecretsAsync";
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient." + method,
            Variant = "type.Shared",
            Scope = "local",
            Case = "independent-effect"
        },
            "SecretKit.Infisical.InfisicalSecretClient." + method +
            "(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt," +
            (delete ? "" : "SecretKit.Infisical.InfisicalBulkUpdateMode,") + "System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(
            Fixture(new StaticSeed(Key: "TARGET", Value: "old")),
            [new(Key: "TARGET", Value: delete ? null : "new", NewName: null, Comment: null, Metadata: null, TagIds: null, SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null,
                ClearReminderNote: false, ClearReminderRepeatDays: false, null, InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            null, DispatchEvidence.Applied, ExpectedAllApplied: true, ExpectedApprovalPending: false, [DispatchEvidence.Applied],
            [new("TARGET", delete ? SecretErrorCategory.Absent : null, delete ? null : "new",
                delete ? null : 2)], []);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("good", "observed")]
    [Arguments("bulk-collateral-delete", "observer-unavailable")]
    public async Task BulkDeletionPreservesUnselectedSeed(string mode, string expectedReason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.DeleteSecretsAsync",
            Variant = "type.Shared",
            Scope = "local",
            Case = "independent-effect"
        },
            "SecretKit.Infisical.InfisicalSecretClient.DeleteSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(
            Fixture(new StaticSeed(Key: "TARGET", Value: "delete-me"), new StaticSeed(Key: "NEIGHBOR", Value: "keep-me")),
            [new(Key: "TARGET", Value: null, NewName: null, Comment: null, Metadata: null, TagIds: null, SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null,
                ClearReminderNote: false, ClearReminderRepeatDays: false, null, InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            null, DispatchEvidence.Applied, ExpectedAllApplied: true, ExpectedApprovalPending: false, [DispatchEvidence.Applied],
            [new("TARGET", SecretErrorCategory.Absent, Value: null, Version: null)], []);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(row.Passed).IsEqualTo(mode == "good");
        await Assert.That(row.CleanupIncomplete).IsFalse();
        await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(1);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    public async Task BulkMetadataCannotPassFromAcknowledgementAndMaterialOnly()
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.CreateSecretsAsync",
            Variant = "metadata.encrypted",
            Scope = "local",
            Case = "independent-effect"
        },
            "SecretKit.Infisical.InfisicalSecretClient.CreateSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        NativeBulkEffects.BulkMetadataInput[] metadata = [new(Key: "annotation", Value: "protected", Encrypted: true)];
        var input = new NativeBulkEffects.BulkInput(Fixture(),
            [new(Key: "TARGET", Value: "new", NewName: null, Comment: null, metadata, null, SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null, ClearReminderNote: false, ClearReminderRepeatDays: false, null,
                InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound, null,
            DispatchEvidence.Applied, ExpectedAllApplied: true, ExpectedApprovalPending: false, [DispatchEvidence.Applied],
            [new("TARGET", null, "new", 1)],
            [new(Key: "TARGET", null, metadata, [], [], SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.RuntimeMutationCount).IsEqualTo(1);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    public async Task StaticUpdateObservesNewMaterialRatherThanReturnedVersion()
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.UpdateValueAsync",
            Variant = "shared.raw.unversioned.Applied",
            Scope = "local",
            Case = "independent-effect"
        },
            "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(new StaticSeed(Key: "TARGET", Value: "old")),
            Key: "TARGET", Value: "new", null, DispatchEvidence.Applied, InfisicalChangeDisposition.Applied,
            [new("TARGET", null, "new", 2)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));
        await Assert.That((await RunAsync(env, definition)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "independent-effect")]
    [Arguments(true, "independent-effect")]
    [Arguments(false, "selected-contract")]
    [Arguments(true, "selected-contract")]
    [Arguments(false, "denied-authority")]
    [Arguments(true, "denied-authority")]
    [Arguments(false, "cancellation-boundary")]
    [Arguments(true, "cancellation-boundary")]
    public async Task InventoryRequiresFullIndependentStateAndDownstreamAccess(bool budget, string caseName)
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.InspectAsync",
            Variant = budget ? "direct-folder.metadata.item-budget" : "direct-folder.metadata.complete",
            Scope = "local",
            Case = caseName
        },
            "SecretKit.Infisical.InfisicalInventoryClient.InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticInventoryInput(
            Fixture(new(Key: "FIRST", Value: "one"), new(Key: "SECOND", Value: "two")),
            budget ? 1 : 2, caseName == "denied-authority" ? SecretErrorCategory.Denied : null,
            !budget, budget ? ["FIRST"] : ["FIRST", "SECOND"],
            [new("FIRST", null, "one", 1), new("SECOND", null, "two", 1)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));
        await Assert.That((await RunAsync(env, definition)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("good", "observed")]
    [Arguments("portable-list-runtime-version", "contract-mismatch")]
    [Arguments("portable-list-observer-version", "effect-mismatch")]
    public async Task PortableInventoryRequiresExpectedVersionsInBothLists(string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.InspectAsync",
            Variant = "direct-folder.metadata.complete",
            Scope = "local",
            Case = "independent-effect"
        },
            "SecretKit.Infisical.InfisicalInventoryClient.InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticInventoryInput(
            Fixture(new StaticSeed(Key: "TARGET", Value: "seed")), 1, null, ExpectedComplete: true, ["TARGET"],
            [new("TARGET", null, "seed", 1)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(mode == "good");
        await Assert.That(row.CleanupIncomplete).IsFalse();
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "selected-contract", "good", "observed")]
    [Arguments(true, "selected-contract", "good", "observed")]
    [Arguments(false, "denied-authority", "good", "observed")]
    [Arguments(true, "denied-authority", "good", "observed")]
    [Arguments(false, "cancellation-boundary", "good", "observed")]
    [Arguments(true, "cancellation-boundary", "good", "observed")]
    [Arguments(false, "independent-effect", "good", "observed")]
    [Arguments(true, "independent-effect", "good", "observed")]
    [Arguments(false, "independent-effect", "native-revision-split", "effect-mismatch")]
    [Arguments(false, "resource-recreation", "good", "observed")]
    [Arguments(true, "resource-recreation", "good", "observed")]
    [Arguments(false, "resource-recreation", "setup-delete-lost", "missing-prerequisite")]
    [Arguments(true, "resource-recreation", "setup-delete-lost", "missing-prerequisite")]
    [Arguments(false, "resource-recreation", "native-reused-id", "effect-mismatch")]
    [Arguments(false, "missing-provenance", "good", "missing-prerequisite")]
    [Arguments(false, "missing-provenance", "native-no-id", "observed")]
    [Arguments(true, "missing-provenance", "native-no-id", "observed")]
    public async Task NativeReadRequiresQualifiedRevisionAndIndependentExactScope(
        bool pinned, string caseName, string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.ReadNativeAsync",
            Variant = pinned ? "version.Raw.direct" : "latest.Raw.direct",
            Scope = "local",
            Case = caseName
        },
            "SecretKit.Infisical.InfisicalSecretClient.ReadNativeAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)");
        var input = new
        {
            fixture = Fixture(new StaticSeed(Key: "TARGET", Value: "seed")),
            key = "TARGET",
            latestValue = pinned ? "updated" : null
        };
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        bool uncertain = mode == "setup-delete-lost";
        if (uncertain)
        {
            await Assert.That(backend.SetupSecretWrites).IsEqualTo(pinned ? 3 : 2);
            await Assert.That(backend.RetainedVersions).IsEqualTo(0);
            await Assert.That(backend.FolderDeletes.Count).IsEqualTo(0);
        }
        await Assert.That(row.CleanupIncomplete).IsEqualTo(uncertain);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(uncertain ? 1 : 0);
    }

    [Test]
    [Arguments("direct-folder.value-free", "selected-contract", "good", "observed")]
    [Arguments("direct-folder.value-free", "denied-authority", "good", "observed")]
    [Arguments("direct-folder.value-free", "cancellation-boundary", "good", "observed")]
    [Arguments("direct-folder.value-free", "independent-effect", "good", "observed")]
    [Arguments("direct-folder.value-free", "independent-effect", "metadata-only", "observed")]
    [Arguments("direct-folder.value-free", "independent-effect", "native-list-split", "effect-mismatch")]
    [Arguments("recursive.returned-ancestry", "selected-contract", "good", "observed")]
    [Arguments("recursive.returned-ancestry", "denied-authority", "good", "observed")]
    [Arguments("recursive.returned-ancestry", "cancellation-boundary", "good", "observed")]
    [Arguments("recursive.returned-ancestry", "independent-effect", "good", "observed")]
    [Arguments("imports.unresolved-provenance", "selected-contract", "good", "observed")]
    [Arguments("imports.unresolved-provenance", "denied-authority", "good", "observed")]
    [Arguments("imports.unresolved-provenance", "cancellation-boundary", "good", "observed")]
    [Arguments("imports.unresolved-provenance", "independent-effect", "good", "observed")]
    [Arguments("aggregate-budgets.partial-coverage", "selected-contract", "good", "observed")]
    [Arguments("aggregate-budgets.partial-coverage", "denied-authority", "good", "observed")]
    [Arguments("aggregate-budgets.partial-coverage", "cancellation-boundary", "good", "observed")]
    [Arguments("aggregate-budgets.partial-coverage", "independent-effect", "good", "observed")]
    public async Task NativeInventoryRequiresIndependentRevisionsAndExpectedCoverage(
        string variant, string caseName, string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalClient.InspectNativeAsync",
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            "SecretKit.Infisical.InfisicalInventoryClient.InspectNativeAsync(SecretKit.Infisical.InfisicalInventorySelection,System.Threading.CancellationToken)");
        var input = new
        {
            fixture = Fixture(new(Key: "FIRST", Value: "one"), new(Key: "SECOND", Value: "two")),
            additionalSeed = variant is "recursive.returned-ancestry" or "imports.unresolved-provenance" ?
                new StaticSeed(Key: "OTHER", Value: "three") : null
        };
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("copy.independent-ownership", "selected-contract")]
    [Arguments("copy.independent-ownership", "denied-authority")]
    [Arguments("copy.independent-ownership", "cancellation-boundary")]
    [Arguments("copy.independent-ownership", "independent-effect")]
    [Arguments("expiry.supplied", "selected-contract")]
    [Arguments("expiry.supplied", "denied-authority")]
    [Arguments("expiry.supplied", "cancellation-boundary")]
    [Arguments("expiry.supplied", "independent-effect")]
    [Arguments("expiry.unobserved", "selected-contract")]
    [Arguments("expiry.unobserved", "denied-authority")]
    [Arguments("expiry.unobserved", "cancellation-boundary")]
    [Arguments("expiry.unobserved", "independent-effect")]
    [Arguments("source.disposed", "selected-contract")]
    [Arguments("source.disposed", "denied-authority")]
    [Arguments("source.disposed", "cancellation-boundary")]
    [Arguments("source.disposed", "independent-effect")]
    public async Task SuppliedTokenCopiesStayOwnedAndReachOnlyTheSelectedConsumer(string variant, string caseName)
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = "i.runtime.InfisicalSuppliedTokenSource.GetTokenAsync",
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            "SecretKit.Infisical.InfisicalSuppliedTokenSource.GetTokenAsync(System.Threading.CancellationToken)");
        var input = new { fixture = Fixture(new StaticSeed(Key: "TARGET", Value: "only-selected")), key = "TARGET" };
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalPeriodicTokenSession", definition, input));
        var registry = new NativeCaseRegistry();
        InfisicalNativeCases.Register(registry, env, [definition]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        NativeCaseResult row = (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();

        await Assert.That(row.ReasonCode).IsEqualTo("observed");
        await Assert.That(row.Passed).IsTrue();
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    private static async Task<NativeCaseResult> RunAsync(NativeEnvironment env, NativeCaseDefinition definition)
    {
        var registry = new NativeCaseRegistry();
        InfisicalStaticFamilies.Register(registry, env, [definition]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        return (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
    }

    // A stateful local wire fixture, never conformance evidence. Real public SDK clients
    // use five separately selected credentials against this per-test ephemeral listener.
    private sealed class OfflineBackend : IAsyncDisposable
    {
        private const string Timestamp = "2026-10-12T00:00:00Z";
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource shutdown = new();
        private readonly ConcurrentBag<Task> connections = [];
        private readonly Dictionary<string, (string Name, string Path)> folders = [];
        private readonly Dictionary<string, (string Parent, string Id)> folderCoordinates = [];
        internal List<string> FolderDeletes { get; } = [];
        internal string FolderCoordinate(string name) => $"{folderCoordinates[name].Parent}:{folderCoordinates[name].Id}";
        private readonly Dictionary<string, (string Destination, string Source)> imports = [];
        private (string Destination, string Source, string DestinationId)? trackedImport;
        internal List<string> ImportCleanupEvents { get; } = [];
        internal List<string> ImportedExactReadRoles { get; } = [];
        internal int ImportCount { get { lock (folders) return imports.Count; } }
        internal bool HasImportedSourceMaterial
        {
            get { lock (folders) return trackedImport is { } edge && secrets.ContainsKey((edge.Source, "TARGET")); }
        }
        private readonly Dictionary<(string Folder, string Key), SecretHistory> secrets = [];
        private readonly Task accept;
        private readonly string mode;
        private int mutationCount;
        internal int RuntimeMutationCount => mutationCount;
        internal int RuntimeMutationRequests { get; private set; }
        internal int SetupFolderCreates { get; private set; }
        internal int SetupSecretWrites { get; private set; }
        internal int RetainedVersions { get { lock (folders) return secrets.Values.Sum(s => s.Values.Count); } }
        internal int OwnedFolderCount { get { lock (folders) return folders.Count; } }
        internal Uri Origin { get; }

        internal OfflineBackend(string mode)
        {
            this.mode = mode;
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accept = AcceptAsync();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (!shutdown.IsCancellationRequested)
                {
                    TcpClient socket = await listener.AcceptTcpClientAsync(shutdown.Token);
                    connections.Add(ServeAsync(socket));
                }
            }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        }

        private async Task ServeAsync(TcpClient socket)
        {
            using (socket)
            {
                try
                {
                    NetworkStream stream = socket.GetStream();
                    var headers = new List<byte>();
                    byte[] one = new byte[1];
                    while (headers.Count < 32768)
                    {
                        if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                        headers.Add(one[0]);
                        if (headers.Count >= 4 && headers.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
                    }
                    string[] lines = Encoding.ASCII.GetString(headers.ToArray()).Split("\r\n");
                    string[] request = lines[0].Split(' ');
                    string role = lines.Single(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
                        .Split(' ').Last();
                    int length = int.Parse(lines.FirstOrDefault(l =>
                        l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?.Split(':')[1] ?? "0");
                    if (length is < 0 or > 1024 * 1024) throw new InvalidOperationException("fixture-input");
                    byte[] body = new byte[length];
                    await stream.ReadExactlyAsync(body, shutdown.Token);
                    using JsonDocument document = JsonDocument.Parse(length == 0 ? "{}"u8.ToArray() : body);
                    var uri = new Uri(Origin, request[1]);
                    (int status, object payload) result;
                    lock (folders) result = Handle(request[0], uri, role, document.RootElement);
                    if (role == "setup" && uri.AbsolutePath.StartsWith("/api/v4/secrets/", StringComparison.Ordinal) &&
                        (mode, request[0]) is ("setup-create-lost", "POST") or ("setup-update-lost", "PATCH")
                            or ("setup-delete-lost", "DELETE"))
                        return;
                    if (mode == "folder-lost" && request[0] == "POST" && uri.AbsolutePath == "/api/v2/folders")
                        return;
                    if (mode == "import-cleanup-lost-create" && request[0] == "POST" && uri.AbsolutePath == "/api/v2/secret-imports")
                        return;
                    byte[] response = JsonSerializer.SerializeToUtf8Bytes(result.payload);
                    byte[] responseHeaders = Encoding.ASCII.GetBytes($"HTTP/1.1 {result.status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(responseHeaders, shutdown.Token);
                    if (mode is "lost" or "approval-lost" && role == "runtime" && request[0] is "POST" or "PATCH" or "DELETE" &&
                        uri.AbsolutePath.StartsWith("/api/v4/secrets/", StringComparison.Ordinal))
                    {
                        // Headers are observable, but the body is withheld until fixture shutdown.
                        // Client cancellation is driven by the subscribed headers event, not time.
                        var released = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        await released.Task.WaitAsync(shutdown.Token);
                    }
                    await stream.WriteAsync(response, shutdown.Token);
                }
                catch (IOException) { /* The selected cancellation closes its real socket. */ }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            }
        }

        private (int, object) Handle(string method, Uri uri, string role, JsonElement body)
        {
            if (role == "denied" || mode == "rights" && role == "setup") return (403, new { });
            if (mode == "observer" && role == "observer" &&
                uri.AbsolutePath.StartsWith("/api/v4/secrets", StringComparison.Ordinal)) return (403, new { });
            string path = uri.AbsolutePath;
            if (path.StartsWith("/api/v2/folders", StringComparison.Ordinal))
            {
                if (method == "POST")
                {
                    if (role == "setup") SetupFolderCreates++;
                    string id = Guid.NewGuid().ToString();
                    string name = body.GetProperty("name").GetString()!;
                    string parent = body.GetProperty("path").GetString()!;
                    folders.Add(id, (name, parent + "/" + name));
                    if (mode.StartsWith("folder-", StringComparison.Ordinal))
                    {
                        folderCoordinates[name] = (parent, id);
                        if (mode == "folder-rejected" || mode == "folder-unsafe-child" && name == "child")
                            return (403, new { });
                    }
                    return (200, new { folder = Folder(id, operation: "POST") });
                }
                if (path == "/api/v2/folders")
                {
                    string parent = Query(uri, "path").TrimEnd('/');
                    if (trackedImport is { } dependency && role == "observer" && ImportCleanupEvents.Count == 2 &&
                        dependency.Destination.StartsWith(parent + "/", StringComparison.Ordinal))
                        ImportCleanupEvents.Add(folders.ContainsKey(dependency.DestinationId) ?
                            "destination-list-present" : "destination-list-absent");
                    return (200, new
                    {
                        folders = folders.Where(f => f.Value.Path == parent + "/" + f.Value.Name)
                            .Where(f => mode != "folder-unconfirmed" || f.Value.Name != "child")
                            .Select(f => Folder(id: f.Key, operation: "LIST")).Concat(
                                mode == "folder-id-retained" && parent.EndsWith("/root", StringComparison.Ordinal) &&
                                folderCoordinates.TryGetValue("child", out var removed) && !folders.ContainsKey(removed.Id)
                                    ? [new JsonObject { ["id"] = removed.Id, ["envId"] = EnvironmentId, ["name"] = "renamed",
                                        ["relativePath"] = parent + "/renamed", ["createdAt"] = Timestamp, ["updatedAt"] = Timestamp }]
                                    : Array.Empty<JsonObject>()).ToArray()
                    });
                }
                string selector = path.Split('/').Last();
                if (trackedImport is { } edge)
                {
                    if (selector == edge.DestinationId && method == "DELETE")
                    {
                        ImportCleanupEvents.Add("destination-delete");
                        if (mode is "import-cleanup-denied" or "import-cleanup-lost-create") return (403, new { });
                        if (mode == "import-cleanup-listed") return (200, new { folder = Folder(id: selector, operation: "DELETE") });
                    }
                    if (selector == edge.DestinationId && method == "GET" && role == "observer")
                    {
                        bool concealed = mode == "import-cleanup-listed" || !folders.ContainsKey(selector);
                        ImportCleanupEvents.Add(concealed ? "destination-exact-absent" : "destination-exact-present");
                        if (concealed) return (404, new { });
                    }
                    if (method == "DELETE" && folders.TryGetValue(selector, out var selected) && selected.Path == edge.Source)
                        ImportCleanupEvents.Add("source-delete");
                }
                if (method == "DELETE")
                    FolderDeletes.Add($"{body.GetProperty("path").GetString()}:{selector}");
                string? found = folders.Keys.FirstOrDefault(id => id == selector || folders[id].Name == selector);
                if (found is null) return (404, new { });
                if (method == "GET" && mode == "folder-bad-observer")
                    return (200, new { folder = BadObserverFolder(found) });
                object folder = Folder(id: found, operation: method);
                if (method == "DELETE")
                {
                    if (mode == "cleanup" || mode == "folder-delete-denied" && folders[found].Name == "child") return (403, new { });
                    if (mode == "folder-unconfirmed" && folders[found].Name == "child") return (200, new { folder });
                    string folderPath = folders[found].Path;
                    folders.Remove(found);
                    foreach (var key in secrets.Keys.Where(k => k.Folder == folderPath).ToArray()) secrets.Remove(key);
                    foreach (var import in imports.Where(i => i.Value.Destination == folderPath).ToArray()) imports.Remove(import.Key);
                    if (mode == "import-cleanup-invalid-delete-ack" && trackedImport?.DestinationId == found)
                        return (200, new { });
                }
                return (200, new { folder });
            }
            if (path == "/api/v2/secret-imports" && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                imports.Add(id, (body.GetProperty("path").GetString()!,
                    body.GetProperty("import").GetProperty("path").GetString()!));
                if (mode.StartsWith("import-cleanup-", StringComparison.Ordinal))
                {
                    var (destination, source) = imports[id];
                    trackedImport = (destination, source, folders.Single(f => f.Value.Path == destination).Key);
                }
                return (200, new { message = "created", secretImport = Import(id, get: false) });
            }
            if (path.StartsWith("/api/v2/secret-imports/", StringComparison.Ordinal) && method == "GET")
                return imports.ContainsKey(path.Split('/').Last())
                    ? (200, new { secretImport = Import(path.Split('/').Last(), get: true) }) : (404, new { });
            if (path.StartsWith("/api/v4/secrets", StringComparison.Ordinal))
            {
                if (role == "runtime" && method != "GET") RuntimeMutationRequests++;
                string key = Uri.UnescapeDataString(path.Split('/').Last());
                if (method == "GET")
                {
                    string folder = Query(uri, "secretPath");
                    if (path == "/api/v4/secrets")
                    {
                        var rows = SecretRows(folder, role);
                        if (role == "runtime" && mode == "scoped-hidden")
                            rows = [];
                        if (QueryOrNull(uri, "includeImports") != "true") return (200, new { secrets = rows.ToArray() });
                        return (200, new
                        {
                            secrets = rows.ToArray(),
                            imports = imports.Values.Where(i => i.Destination == folder).Select(i => new
                            {
                                environment = "env",
                                secretPath = i.Source,
                                secrets = SecretRows(folder: i.Source, role).ToArray()
                            }).ToArray()
                        });
                    }
                    if (role == "runtime" && mode == "metadata-only") return (403, new { });
                    if (!secrets.TryGetValue((folder, key), out var history))
                    {
                        if (QueryOrNull(uri, "includeImports") != "true" || trackedImport is not { } edge ||
                            !imports.ContainsValue((folder, edge.Source)) ||
                            !secrets.TryGetValue((edge.Source, key), out history))
                            return (404, new { });
                        ImportedExactReadRoles.Add(role);
                        folder = edge.Source;
                    }
                    int version = QueryOrNull(uri, "version") is { } pinned ? int.Parse(pinned) : history.Values.Count;
                    if (version <= 0 || version > history.Values.Count) return (404, new { });
                    var secret = Secret(key, value: history.Values[version - 1], version, folder, operation: "GET", history.Id);
                    if (QueryOrNull(uri, "expandSecretReferences") == "true" && history.Values[version - 1] == "${OTHER}")
                        secret["secretValue"] = secrets[(folder, "OTHER")].Values[^1];
                    if (role == "runtime" && mode == "stale-runtime-version" && version > 1)
                        secret["version"] = version - 1;
                    if (role == "runtime" && mode == "native-no-id") secret["id"] = "";
                    if (role == "runtime" && mode == "native-revision-split") secret["id"] = "different-resource";
                    return (200, new { secret });
                }
                string selectedFolder = body.GetProperty("secretPath").GetString()!;
                bool batch = path == "/api/v4/secrets/batch";
                if (method is not ("POST" or "PATCH" or "DELETE") ||
                    !batch && (method == "DELETE" || path == "/api/v4/secrets" || path.Split('/').Length != 5))
                    return (405, new { });
                if (role == "setup") SetupSecretWrites++;
                if (!batch && ((method == "POST") == secrets.ContainsKey((selectedFolder, key))))
                    return (method == "POST" ? 409 : 404, new { });
                if (role == "setup" && method == "PATCH" && mode == "setup-update-denied") return (403, new { });
                if (mode is "approval" or "approval-lost" && role == "runtime" ||
                    mode == "setup-update-pending" && role == "setup" && method == "PATCH")
                    return (200, new
                    {
                        approval = new
                        {
                            id = Guid.NewGuid(),
                            policyId = Guid.NewGuid(),
                            slug = "fixture-approval",
                            folderId = Guid.Parse(folders.Single(f => f.Value.Path == selectedFolder).Key),
                            hasMerged = false,
                            createdAt = Timestamp,
                            updatedAt = Timestamp
                        }
                    });
                JsonElement[] inputs = batch ?
                    body.GetProperty("secrets").EnumerateArray().ToArray() : [body];
                if (batch && method == "PATCH" &&
                    (!body.TryGetProperty("mode", out var updateMode) || updateMode.GetString() != "upsert") &&
                    inputs.Any(i => !secrets.ContainsKey((selectedFolder, i.GetProperty("secretKey").GetString()!))))
                    return (404, new { });
                var observed = new List<object>();
                foreach (JsonElement input in inputs)
                {
                    string selectedKey = batch ? input.GetProperty("secretKey").GetString()! : key;
                    var coordinate = (selectedFolder, selectedKey);
                    secrets.TryGetValue(coordinate, out var old);
                    int version = old is null ? 1 : old.Values.Count + 1;
                    string id = old?.Id ?? (mode == "native-reused-id" ? selectedFolder + "/" + selectedKey :
                        Guid.NewGuid().ToString("N"));
                    string? previous = old?.Values[^1];
                    if (method == "DELETE")
                    {
                        secrets.Remove(coordinate);
                        if (batch && role == "runtime" && mode == "bulk-collateral-delete")
                            secrets.Remove((selectedFolder, "NEIGHBOR"));
                    }
                    else
                    {
                        string value = mode == "bad-effect" && role == "runtime" ? "wrong" :
                            input.TryGetProperty("secretValue", out JsonElement material) ? material.GetString()! : previous!;
                        if (role != "runtime" || mode is not ("no-op-same" or "no-op-different"))
                        {
                            if (role == "runtime" && mode == "frozen-version") old!.Values[^1] = value;
                            else if (old is null) secrets.Add(coordinate, new(id, [value]));
                            else old.Values.Add(value);
                        }
                    }
                    if (role == "runtime") mutationCount++;
                    observed.Add(Secret(key: selectedKey,
                        value: method == "DELETE" ? previous ?? "" : secrets[coordinate].Values[^1],
                        version, folder: selectedFolder, operation: method, id));
                }
                if (batch && mode == "bulk-partial") observed.RemoveAt(1);
                return batch ?
                    (200, new { secrets = observed }) : (200, new { secret = observed.Single() });
            }
            return (404, new { });
        }

        private JsonObject BadObserverFolder(string id)
        {
            var folder = Folder(id, operation: "GET");
            folder["name"] = "substitute";
            return folder;
        }

        private JsonObject Folder(string id, string operation)
        {
            var folder = new JsonObject
            {
                ["id"] = id,
                ["envId"] = EnvironmentId,
                ["name"] = folders[id].Name,
                ["createdAt"] = Timestamp,
                ["updatedAt"] = Timestamp
            };
            if (operation is "GET" or "POST")
                folder["path"] = folders[id].Path;
            if (operation == "LIST") folder["relativePath"] = folders[id].Path;
            if (operation == "GET")
            {
                folder["projectId"] = "project";
                folder["environment"] = new JsonObject
                {
                    ["envId"] = EnvironmentId,
                    ["envName"] = "Environment",
                    ["envSlug"] = "env"
                };
            }
            return folder;
        }

        private JsonObject Import(string id, bool get)
        {
            var (destination, source) = imports[id];
            var result = new JsonObject
            {
                ["id"] = id,
                ["folderId"] = folders.Single(f => f.Value.Path == destination).Key,
                ["importPath"] = source,
                ["importEnv"] = new JsonObject { ["id"] = EnvironmentId, ["name"] = "Environment", ["slug"] = "env" },
                ["position"] = 1,
                ["isReplication"] = false,
                ["createdAt"] = Timestamp,
                ["updatedAt"] = Timestamp
            };
            if (get)
            {
                result["environment"] = new JsonObject { ["id"] = EnvironmentId, ["name"] = "Environment", ["slug"] = "env" };
                result["projectId"] = "project";
                result["secretPath"] = destination;
            }
            return result;
        }

        private IEnumerable<JsonObject> SecretRows(string folder, string role) =>
            secrets.Where(s => s.Key.Folder == folder).Select(s => Secret(s.Key.Key, value: s.Value.Values[^1],
                mode == "portable-list-" + role + "-version" ? s.Value.Values.Count + 1 : s.Value.Values.Count,
                folder, operation: "LIST",
                id: role == "runtime" && mode == "native-list-split" ? "foreign-" + s.Value.Id : s.Value.Id));

        private sealed record SecretHistory(string Id, List<string> Values);

        private static JsonObject Secret(string key, string value, int version, string folder, string operation, string id)
        {
            var secret = new JsonObject
            {
                ["id"] = id,
                ["_id"] = id,
                ["workspace"] = "project",
                ["environment"] = "env",
                ["version"] = version,
                ["type"] = "shared",
                ["secretKey"] = key,
                ["secretValue"] = value,
                ["secretComment"] = "",
                ["createdAt"] = Timestamp,
                ["updatedAt"] = Timestamp
            };
            if (operation != "POST")
                secret["secretValueHidden"] = false;
            if (operation is "GET" or "LIST")
                secret["secretPath"] = folder;
            return secret;
        }

        private static string Query(Uri uri, string key) => QueryOrNull(uri, key) ??
            throw new InvalidOperationException("fixture-query");

        private static string? QueryOrNull(Uri uri, string key) => uri.Query.TrimStart('?').Split('&')
            .Select(p => p.Split('=', 2)).Where(p => p.Length == 2 && p[0] == key)
            .Select(p => Uri.UnescapeDataString(p[1])).SingleOrDefault();

        public async ValueTask DisposeAsync()
        {
            await shutdown.CancelAsync();
            try { await accept; }
            finally { listener.Stop(); }
            await Task.WhenAll(connections);
            shutdown.Dispose();
        }
    }
}
