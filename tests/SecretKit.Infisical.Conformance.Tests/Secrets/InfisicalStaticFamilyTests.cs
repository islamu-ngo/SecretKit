using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalStaticFamilyTests
{
    private const string CreateMember = "SecretKit.Infisical.InfisicalSecretClient.CreateAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)";
    private const string ReadMember = "SecretKit.Infisical.InfisicalSecretClient.ReadAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)";
    private const string EnvironmentId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    [Test]
    public async Task MissingInputFailsEveryRegisteredAdmissionCase()
    {
        string root = Path.GetFullPath("../../../../../", AppContext.BaseDirectory);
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
                    new("Infisical", o.GetProperty("id").GetString()!, v.GetString()!, "local", c.GetString()!),
                    o.GetProperty("member").GetString()!)))).ToArray();
        using NativeEnvironment env = Environment(new Uri("http://127.0.0.1:1"), new { });
        var registry = new NativeCaseRegistry();
        InfisicalStaticFamilies.Register(registry, env, expected);
        IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, expected, CancellationToken.None);
        await Assert.That(results.Count).IsEqualTo(expected.Length);
        await Assert.That(results.Count).IsGreaterThan(0);
        await Assert.That(results.All(r => !r.Passed && r.ReasonCode == "missing-input")).IsTrue();
    }

    [Test]
    [Arguments("good", "observed")]
    [Arguments("denied", "observed")]
    [Arguments("bad-effect", "effect-mismatch")]
    [Arguments("cleanup", "cleanup-incomplete")]
    [Arguments("observer", "observer-unavailable")]
    [Arguments("rights", "missing-prerequisite")]
    [Arguments("lost", "observed")]
    [Arguments("cancel", "observed")]
    public async Task StaticMutationRequiresIndependentStateAndOwnedCleanup(string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        string caseName = mode == "denied" ? "denied-authority" :
            mode == "lost" ? "lost-response-no-replay" : mode == "cancel" ?
                "cancellation-boundary" : "independent-effect";
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.CreateAsync",
            "shared.raw.unversioned.Applied", "local", caseName), CreateMember);
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(), "TARGET", "new",
            mode == "denied" ? SecretStatus.Denied : SecretStatus.Success,
            mode == "denied" ? DispatchEvidence.Rejected : mode is "lost" or "cancel" ?
                DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied,
            InfisicalChangeDisposition.Applied,
            [new("TARGET", mode is "denied" or "cancel" ? SecretStatus.Absent : SecretStatus.Success,
                mode is "denied" or "cancel" ? null : "new", mode is "denied" or "cancel" ? null : 1)]);
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-InfisicalStaticChanges", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        if (mode != "cleanup") await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
        if (mode == "lost") await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(1);
        if (mode == "cancel") await Assert.That(backend.RuntimeMutationCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("create.shared.raw.unversioned", "selected-contract", "good", false)]
    [Arguments("update.shared.raw.unversioned", "independent-effect", "good", true)]
    [Arguments("pre-dispatch-recovery", "selected-contract", "good", false)]
    [Arguments("pre-dispatch-recovery", "denied-authority", "good", false)]
    [Arguments("dispatched-no-replay", "cancellation-boundary", "cancel", false)]
    [Arguments("dispatched-no-replay", "lost-response-no-replay", "lost", false)]
    public async Task PreparedMutationRetainsOriginalReceiptAndWitnessesOwnedState(
        string variant, string caseName, string mode, bool update)
    {
        await using var backend = new OfflineBackend(mode);
        bool denied = caseName == "denied-authority";
        bool absent = denied || mode == "cancel";
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalMutationOperation.ExecuteAsync",
            variant, "local", caseName),
            "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)");
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            update ? Fixture(new StaticSeed("TARGET", "old")) : Fixture(), "TARGET", "new",
            denied ? SecretStatus.Denied : SecretStatus.Success,
            denied ? DispatchEvidence.Rejected : mode is "cancel" or "lost" ?
                DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied,
            InfisicalChangeDisposition.Applied,
            [new("TARGET", absent ? SecretStatus.Absent : SecretStatus.Success, absent ? null : "new",
                absent ? null : update ? 2 : 1)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.RuntimeMutationCount).IsEqualTo(absent ? 0 : 1);
        if (mode == "lost") await Assert.That(backend.RuntimeMutationRequests).IsEqualTo(1);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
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
        var definition = new NativeCaseDefinition(new("Infisical", prepared ?
            "i.runtime.InfisicalMutationOperation.ExecuteAsync" : "i.runtime.InfisicalClient.UpdateValueAsync",
            prepared ? "update.shared.raw.unversioned" : "shared.raw.unversioned.Applied", "local", "independent-effect"),
            prepared ? "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)" :
                "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        string requested = mode == "no-op-same" ? "old" : "new";
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(new StaticSeed("TARGET", "old")), "TARGET", requested,
            SecretStatus.Success, DispatchEvidence.Applied, InfisicalChangeDisposition.Applied,
            [new("TARGET", SecretStatus.Success, requested, 2)]);
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(backend.RuntimeMutationCount).IsEqualTo(writes);
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("direct", "cancellation-boundary")]
    [Arguments("ReadAsync", "cancellation-boundary")]
    [Arguments("ReadAsync", "selected-contract")]
    [Arguments("ReadAsync", "denied-authority")]
    [Arguments("ReadAsync", "independent-effect")]
    [Arguments("GetSecretAsync", "selected-contract")]
    [Arguments("GetSecretAsync", "denied-authority")]
    [Arguments("GetSecretAsync", "cancellation-boundary")]
    [Arguments("GetSecretAsync", "independent-effect")]
    [Arguments("TryGetSecretAsync", "selected-contract")]
    [Arguments("TryGetSecretAsync", "denied-authority")]
    [Arguments("TryGetSecretAsync", "cancellation-boundary")]
    [Arguments("TryGetSecretAsync", "independent-effect")]
    [Arguments("absent", "selected-contract")]
    [Arguments("absent", "denied-authority")]
    [Arguments("absent", "cancellation-boundary")]
    [Arguments("absent", "independent-effect")]
    public async Task ReadStillRequiresIndependentStateAcrossDispatchBoundaries(string route, string caseName)
    {
        await using var backend = new OfflineBackend("good");
        bool absent = route == "absent";
        bool denied = caseName == "denied-authority";
        string method = absent ? "TryGetSecretAsync" : route;
        string variant = route switch
        {
            "direct" => "latest.Raw.direct",
            "ReadAsync" => "latest.Raw.direct.scoped-key",
            "GetSecretAsync" => "latest.Raw.direct.required-secret",
            "TryGetSecretAsync" => "latest.Raw.direct.optional-secret",
            "absent" => "latest.Raw.direct.absent",
            _ => throw new ArgumentOutOfRangeException(nameof(route))
        };
        var definition = new NativeCaseDefinition(new("Infisical",
            route == "direct" ? "i.runtime.InfisicalClient.ReadAsync" : "i.runtime.InfisicalSecretScope." + method,
            variant, "local", caseName),
            route == "direct" ? ReadMember :
                $"SecretKit.Infisical.InfisicalSecretScope.{method}(System.String,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticReadInput(
            absent ? Fixture() : Fixture(new StaticSeed("TARGET", "seed")),
            "TARGET", null, null, [], denied ? SecretStatus.Denied : absent ? SecretStatus.Unknown : SecretStatus.Success,
            absent ? [new("TARGET", SecretStatus.Absent, null, null)] : [new("TARGET", SecretStatus.Success, "seed", 1)]);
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalSecretScope.InspectAsync",
            incomplete ? "direct-folder.metadata.incomplete-missing-unknown" : "direct-folder.metadata.selected-key",
            "local", caseName),
            "SecretKit.Infisical.InfisicalSecretScope.InspectAsync(System.String,System.Threading.CancellationToken)");
        var fixture = !incomplete ? Fixture(new StaticSeed("TARGET", "seed")) :
            mode == "target-first" ? Fixture(new("TARGET", "seed"), new("FIRST", "unselected")) :
            Fixture(new("FIRST", "unselected"), new("TARGET", "seed"));
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-InfisicalClient", definition, new { Fixture = fixture, Key = "TARGET" }));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    public async Task WrongFullMemberFailsBeforeFixtureCreation()
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.ReadAsync",
            "latest.Raw.direct", "local", "selected-contract"), ReadMember + ".wrong");
        using NativeEnvironment env = Environment(backend.Origin, new { });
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.CreateSecretsAsync",
            "type.Shared", "local", denied ? "denied-authority" : "independent-effect"),
            "SecretKit.Infisical.InfisicalSecretClient.CreateSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(Fixture(),
            [new("TARGET", "new", null, null, null, null, false, null, null, null, false, false, null,
                InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            denied ? SecretStatus.Denied : SecretStatus.Success,
            denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, true, false,
            [DispatchEvidence.Applied], [new("TARGET", denied ? SecretStatus.Absent : SecretStatus.Success,
                denied ? null : "new", denied ? null : 1)], []);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-NativeBulk", definition, input));
        NativeCaseResult row = await RunAsync(env, definition);
        await Assert.That(row.Passed).IsTrue();
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("UpdateSecretsAsync")]
    [Arguments("DeleteSecretsAsync")]
    public async Task BulkUpdateAndDeletionObserveDownstreamState(string method)
    {
        await using var backend = new OfflineBackend("good");
        bool delete = method == "DeleteSecretsAsync";
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient." + method,
            "type.Shared", "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalSecretClient." + method +
            "(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt," +
            (delete ? "" : "SecretKit.Infisical.InfisicalBulkUpdateMode,") + "System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(
            Fixture(new StaticSeed("TARGET", "old")),
            [new("TARGET", delete ? null : "new", null, null, null, null, false, null, null, null,
                false, false, null, InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            SecretStatus.Success, DispatchEvidence.Applied, true, false, [DispatchEvidence.Applied],
            [new("TARGET", delete ? SecretStatus.Absent : SecretStatus.Success, delete ? null : "new",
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.DeleteSecretsAsync",
            "type.Shared", "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalSecretClient.DeleteSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        var input = new NativeBulkEffects.BulkInput(
            Fixture(new StaticSeed("TARGET", "delete-me"), new StaticSeed("NEIGHBOR", "keep-me")),
            [new("TARGET", null, null, null, null, null, false, null, null, null,
                false, false, null, InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound,
            SecretStatus.Success, DispatchEvidence.Applied, true, false, [DispatchEvidence.Applied],
            [new("TARGET", SecretStatus.Absent, null, null)], []);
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.CreateSecretsAsync",
            "metadata.encrypted", "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalSecretClient.CreateSecretsAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalBulkSecret>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Infisical.InfisicalBulkReceipt,System.Threading.CancellationToken)");
        NativeBulkEffects.BulkMetadataInput[] metadata = [new("annotation", "protected", true)];
        var input = new NativeBulkEffects.BulkInput(Fixture(),
            [new("TARGET", "new", null, null, metadata, null, false, null, null, null, false, false, null,
                InfisicalSecretType.Shared)], InfisicalBulkUpdateMode.FailOnNotFound, SecretStatus.Success,
            DispatchEvidence.Applied, true, false, [DispatchEvidence.Applied],
            [new("TARGET", SecretStatus.Success, "new", 1)],
            [new("TARGET", null, metadata, [], [], null, null, null)]);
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.UpdateValueAsync",
            "shared.raw.unversioned.Applied", "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)");
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(new StaticSeed("TARGET", "old")),
            "TARGET", "new", SecretStatus.Success, DispatchEvidence.Applied, InfisicalChangeDisposition.Applied,
            [new("TARGET", SecretStatus.Success, "new", 2)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));
        await Assert.That((await RunAsync(env, definition)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    public async Task PendingApprovalCannotPassFromDispositionAndAbsentMaterial()
    {
        await using var backend = new OfflineBackend("approval");
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.CreateAsync",
            "shared.raw.unversioned.SubmittedForApproval", "local", "independent-effect"), CreateMember);
        var input = new InfisicalStaticChangesEffects.StaticChangeInput(
            Fixture(), "TARGET", "new",
            SecretStatus.Success, DispatchEvidence.Pending, InfisicalChangeDisposition.SubmittedForApproval,
            [new("TARGET", SecretStatus.Absent, null, null)]);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-InfisicalStaticChanges", definition, input));
        await Assert.That((await RunAsync(env, definition)).ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task InventoryRequiresFullIndependentStateAndDownstreamAccess(bool budget)
    {
        await using var backend = new OfflineBackend("good");
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.InspectAsync",
            budget ? "direct-folder.metadata.item-budget" : "direct-folder.metadata.complete",
            "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalInventoryClient.InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticInventoryInput(
            Fixture(new("FIRST", "one"), new("SECOND", "two")),
            budget ? 1 : 2, SecretStatus.Success, !budget, budget ? ["FIRST"] : ["FIRST", "SECOND"],
            [new("FIRST", SecretStatus.Success, "one", 1), new("SECOND", SecretStatus.Success, "two", 1)]);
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.InspectAsync",
            "direct-folder.metadata.complete", "local", "independent-effect"),
            "SecretKit.Infisical.InfisicalInventoryClient.InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)");
        var input = new InfisicalClientEffects.StaticInventoryInput(
            Fixture(new StaticSeed("TARGET", "seed")), 1, SecretStatus.Success, true, ["TARGET"],
            [new("TARGET", SecretStatus.Success, "seed", 1)]);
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
    [Arguments(false, "resource-recreation", "native-reused-id", "effect-mismatch")]
    [Arguments(false, "missing-provenance", "good", "missing-prerequisite")]
    [Arguments(false, "missing-provenance", "native-no-id", "observed")]
    [Arguments(true, "missing-provenance", "native-no-id", "observed")]
    public async Task NativeReadRequiresQualifiedRevisionAndIndependentExactScope(
        bool pinned, string caseName, string mode, string reason)
    {
        await using var backend = new OfflineBackend(mode);
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.ReadNativeAsync",
            pinned ? "version.Raw.direct" : "latest.Raw.direct", "local", caseName),
            "SecretKit.Infisical.InfisicalSecretClient.ReadNativeAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)");
        var input = new
        {
            fixture = Fixture(new StaticSeed("TARGET", "seed")),
            key = "TARGET",
            latestValue = pinned ? "updated" : null
        };
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalClient", definition, input));

        NativeCaseResult row = await RunAsync(env, definition);

        await Assert.That(row.ReasonCode).IsEqualTo(reason);
        await Assert.That(row.Passed).IsEqualTo(reason == "observed");
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalClient.InspectNativeAsync",
            variant, "local", caseName),
            "SecretKit.Infisical.InfisicalInventoryClient.InspectNativeAsync(SecretKit.Infisical.InfisicalInventorySelection,System.Threading.CancellationToken)");
        var input = new
        {
            fixture = Fixture(new("FIRST", "one"), new("SECOND", "two")),
            additionalSeed = variant is "recursive.returned-ancestry" or "imports.unresolved-provenance" ?
                new StaticSeed("OTHER", "three") : null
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
        var definition = new NativeCaseDefinition(new("Infisical", "i.runtime.InfisicalSuppliedTokenSource.GetTokenAsync",
            variant, "local", caseName),
            "SecretKit.Infisical.InfisicalSuppliedTokenSource.GetTokenAsync(System.Threading.CancellationToken)");
        var input = new { fixture = Fixture(new StaticSeed("TARGET", "only-selected")), key = "TARGET" };
        using var env = Environment(backend.Origin, Family("C08-IR-InfisicalPeriodicTokenSession", definition, input));
        var registry = new NativeCaseRegistry();
        InfisicalNativeCases.Register(registry, env, [definition]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        NativeCaseResult row = (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();

        await Assert.That(row.ReasonCode).IsEqualTo("observed");
        await Assert.That(row.Passed).IsTrue();
        await Assert.That(backend.OwnedFolderCount).IsEqualTo(0);
    }

    private static StaticFixtureInput Fixture(params StaticSeed[] seeds) =>
        new("project", "env", EnvironmentId, "/owned", seeds, StaticApiRevision.SecretsV4FoldersV2);

    private static async Task<NativeCaseResult> RunAsync(NativeEnvironment env, NativeCaseDefinition definition)
    {
        var registry = new NativeCaseRegistry();
        InfisicalStaticFamilies.Register(registry, env, [definition]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        return (await NativeCaseRunner.RunAsync(registry, [definition], deadline.Token)).Single();
    }

    private static object Family<T>(string name, NativeCaseDefinition definition, T input) =>
        new Dictionary<string, object>
        {
            [name] = new
            {
                scopes = new Dictionary<string, object>
                {
                    [definition.Key.Scope] = new Dictionary<string, object>
                    {
                        [definition.Key.Operation] = new Dictionary<string, object>
                        {
                            [definition.Key.Variant] = new Dictionary<string, T> { [definition.Key.Case] = input }
                        }
                    }
                }
            }
        };

    private static NativeEnvironment Environment(Uri origin, object families)
    {
        JsonElement settings = JsonSerializer.SerializeToElement(new
        {
            origin = origin.AbsoluteUri,
            allowLoopbackDevelopmentHttp = true,
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families
        }, new JsonSerializerOptions(InfisicalStaticFamilies.Options) { IgnoreReadOnlyProperties = false });
        return NativeEnvironment.Create(settings);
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
        private readonly Dictionary<string, (string Destination, string Source)> imports = [];
        private readonly Dictionary<(string Folder, string Key), SecretHistory> secrets = [];
        private readonly Task accept;
        private readonly string mode;
        private int mutationCount;
        internal int RuntimeMutationCount => mutationCount;
        internal int RuntimeMutationRequests { get; private set; }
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
                    byte[] response = JsonSerializer.SerializeToUtf8Bytes(result.payload);
                    byte[] responseHeaders = Encoding.ASCII.GetBytes($"HTTP/1.1 {result.status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(responseHeaders, shutdown.Token);
                    if (mode == "lost" && role == "runtime" && request[0] == "POST" &&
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
                    string id = Guid.NewGuid().ToString();
                    string name = body.GetProperty("name").GetString()!;
                    folders.Add(id, (name, body.GetProperty("path").GetString() + "/" + name));
                    return (200, new { folder = Folder(id, "POST") });
                }
                if (path == "/api/v2/folders")
                {
                    string parent = Query(uri, "path").TrimEnd('/');
                    return (200, new
                    {
                        folders = folders.Where(f => f.Value.Path == parent + "/" + f.Value.Name)
                            .Select(f => Folder(f.Key, "LIST")).ToArray()
                    });
                }
                string selector = path.Split('/').Last();
                string? found = folders.Keys.FirstOrDefault(id => id == selector || folders[id].Name == selector);
                if (found is null) return (404, new { });
                object folder = Folder(found, method);
                if (method == "DELETE")
                {
                    if (mode == "cleanup") return (403, new { });
                    string folderPath = folders[found].Path;
                    folders.Remove(found);
                    foreach (var key in secrets.Keys.Where(k => k.Folder == folderPath).ToArray()) secrets.Remove(key);
                    foreach (var import in imports.Where(i => i.Value.Destination == folderPath).ToArray()) imports.Remove(import.Key);
                }
                return (200, new { folder });
            }
            if (path == "/api/v2/secret-imports" && method == "POST")
            {
                string id = Guid.NewGuid().ToString();
                imports.Add(id, (body.GetProperty("path").GetString()!,
                    body.GetProperty("import").GetProperty("path").GetString()!));
                return (200, new { message = "created", secretImport = Import(id, false) });
            }
            if (path.StartsWith("/api/v2/secret-imports/", StringComparison.Ordinal) && method == "GET")
                return imports.ContainsKey(path.Split('/').Last())
                    ? (200, new { secretImport = Import(path.Split('/').Last(), true) }) : (404, new { });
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
                                secrets = SecretRows(i.Source, role).ToArray()
                            }).ToArray()
                        });
                    }
                    if (role == "runtime" && mode == "metadata-only") return (403, new { });
                    if (!secrets.TryGetValue((folder, key), out var history)) return (404, new { });
                    int version = QueryOrNull(uri, "version") is { } pinned ? int.Parse(pinned) : history.Values.Count;
                    if (version <= 0 || version > history.Values.Count) return (404, new { });
                    var secret = Secret(key, history.Values[version - 1], version, folder, "GET", history.Id);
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
                if (!batch && ((method == "POST") == secrets.ContainsKey((selectedFolder, key))))
                    return (method == "POST" ? 409 : 404, new { });
                if (mode == "approval" && role == "runtime")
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
                    observed.Add(Secret(selectedKey,
                        method == "DELETE" ? previous ?? "" : secrets[coordinate].Values[^1],
                        version, selectedFolder, method, id));
                }
                return batch ?
                    (200, new { secrets = observed }) : (200, new { secret = observed.Single() });
            }
            return (404, new { });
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
            secrets.Where(s => s.Key.Folder == folder).Select(s => Secret(s.Key.Key, s.Value.Values[^1],
                mode == "portable-list-" + role + "-version" ? s.Value.Values.Count + 1 : s.Value.Values.Count,
                folder, "LIST",
                role == "runtime" && mode == "native-list-split" ? "foreign-" + s.Value.Id : s.Value.Id));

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
