using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecretKit.Core;
using SecretKit.TestFixtures;
using static SecretKit.Infisical.Conformance.Tests.ControlledStaticFixture;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalImportPolicyFamilyTests
{
    private const string ReplacementEnvironmentId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    private const string OrganizationId = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    private static readonly string[] OrganizationMethods = ["CreateEnvironmentAsync", "CreateFolderAsync",
        "CreateTagAsync", "DeleteEnvironmentAsync", "DeleteFolderAsync", "DeleteTagAsync",
        "GetEnvironmentAsync", "GetFolderAsync", "GetTagAsync", "ListFoldersAsync", "ListTagsAsync",
        "MoveFolderAsync", "RestoreEnvironmentAsync", "UpdateEnvironmentAsync", "UpdateFolderAsync",
        "UpdateFoldersAsync", "UpdateTagAsync"];
    private static readonly string[] ImportMethods = ["CreateImportAsync", "DeleteImportAsync",
        "GetImportAsync", "ListImportsAsync", "ReadImportedSecretsAsync", "UpdateImportAsync"];
    private static readonly string[] PolicyMethods = ["CreateValidationRuleAsync", "DeleteValidationRuleAsync",
        "GetValidationRuleAsync", "ListValidationRulesAsync", "UpdateValidationRuleAsync"];

    [Test]
    public async Task EveryCurrentMemberVariantAndCaseRemainsRegistered()
    {
        NativeCaseDefinition[] all = await DefinitionsAsync();
        await Assert.That(all.Length).IsEqualTo(622);
        await Assert.That(all.Select(d => d.Member).Distinct().Count()).IsEqualTo(29);
        foreach ((string[] methods, int variants, int cases) in new[]
        {
            (OrganizationMethods, 40, 190), (ImportMethods, 25, 111), (PolicyMethods, 62, 301),
            (new[] { "ObserveImportEffectsAsync" }, 5, 20)
        })
        {
            var rows = all.Where(d => methods.Any(m => d.Key.Operation == "i.runtime.InfisicalClient." + m)).ToArray();
            await Assert.That(rows.Length).IsEqualTo(cases);
            await Assert.That(rows.Select(d => (d.Key.Operation, d.Key.Variant)).Distinct().Count()).IsEqualTo(variants);
        }
        using NativeEnvironment env = Environment(new("http://127.0.0.1:1"), new JsonObject());
        var registry = new NativeCaseRegistry();
        InfisicalImportPolicyFamilies.Register(registry, env, all);
        var results = await NativeCaseRunner.RunAsync(registry, all, CancellationToken.None);
        await Assert.That(results.All(r => !r.Passed && r.ReasonCode == "missing-input")).IsTrue();
    }

    [Test]
    [Arguments("member")]
    [Arguments("variant")]
    [Arguments("case")]
    public async Task InvalidAdmissionFailsBeforeAnyProviderCall(string invalid)
    {
        NativeCaseDefinition original = (await DefinitionsAsync()).First();
        var d = invalid switch
        {
            "member" => original with { Member = original.Member + ".wrong" },
            "variant" => original with { Key = original.Key with { Variant = "invented" } },
            _ => original with { Key = original.Key with { Case = "invented" } }
        };
        await using var backend = new Backend();
        using NativeEnvironment env = Environment(backend.Origin, new JsonObject());
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("contract-mismatch");
        await Assert.That(backend.RequestCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("CreateEnvironmentAsync")]
    [Arguments("CreateFolderAsync")]
    [Arguments("CreateTagAsync")]
    [Arguments("DeleteEnvironmentAsync")]
    [Arguments("DeleteFolderAsync")]
    [Arguments("DeleteTagAsync")]
    [Arguments("GetEnvironmentAsync")]
    [Arguments("GetFolderAsync")]
    [Arguments("GetTagAsync")]
    [Arguments("ListFoldersAsync")]
    [Arguments("ListTagsAsync")]
    [Arguments("MoveFolderAsync")]
    [Arguments("RestoreEnvironmentAsync")]
    [Arguments("UpdateEnvironmentAsync")]
    [Arguments("UpdateFolderAsync")]
    [Arguments("UpdateFoldersAsync")]
    [Arguments("UpdateTagAsync")]
    public async Task OrganizationUsesPublicSdkAndIndependentOwnedState(string method)
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method, @case: "independent-effect");
        var input = OrganizationInput(true);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Organization", d, input));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
        await Assert.That(backend.Roles.Contains("observer")).IsTrue();
        await Assert.That(backend.Roles.Contains("runtime")).IsTrue();
    }

    [Test]
    [Arguments("rejected-visible", "GetTagAsync", "missing-prerequisite", true, false)]
    [Arguments("rejected-absent", "GetTagAsync", "missing-prerequisite", false, false)]
    [Arguments("unverified", "GetTagAsync", "observer-unavailable", true, false)]
    [Arguments("verified", "GetTagAsync", "observed", false, true)]
    [Arguments("verified", "CreateTagAsync", "observed", false, true)]
    [Arguments("verified", "UpdateTagAsync", "observed", false, true)]
    [Arguments("verified", "DeleteTagAsync", "observed", false, false)]
    [Arguments("renamed-retained", "UpdateTagAsync", "cleanup-incomplete", true, true)]
    public async Task TagCleanupRequiresAcknowledgedAndIndependentlyVerifiedIdentity(
        string mode, string method, string reason, bool incomplete, bool administrativeDelete)
    {
        await using var backend = new Backend { TagCleanupMode = mode };
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Organization", d, OrganizationInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(backend.AdministrativeTagDeletes.ToArray()).IsEquivalentTo(
            administrativeDelete ? new[] { backend.AcknowledgedTagId } : Array.Empty<string?>());
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(incomplete);
        await Assert.That(result.EffectObserved).IsEqualTo(reason is "observed" or "cleanup-incomplete");
        await Assert.That(backend.ResourceCount).IsEqualTo(incomplete ? 1 : 0);
    }

    [Test]
    [Arguments("DeleteEnvironmentAsync", false)]
    [Arguments("RestoreEnvironmentAsync", false)]
    [Arguments("DeleteEnvironmentAsync", true)]
    [Arguments("RestoreEnvironmentAsync", true)]
    public async Task EnvironmentObservationRequiresExactConcealmentAndDeletedMetadata(string method, bool invalidRead)
    {
        await using var backend = new Backend
        {
            WrongDeletedEnvironmentName = !invalidRead,
            InvalidSoftDeletedRead = invalidRead
        };
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-Organization", d, OrganizationInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(method == "RestoreEnvironmentAsync" ?
            "observer-unavailable" : "effect-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.ResourceCount).IsEqualTo(1);
        await Assert.That(backend.AdminEnvironmentDeletes.Count).IsEqualTo(0);
    }

    [Test]
    [Arguments("rejected-visible", "GetEnvironmentAsync", "missing-prerequisite", true, false)]
    [Arguments("rejected-absent", "GetEnvironmentAsync", "missing-prerequisite", false, false)]
    [Arguments("unverified", "GetEnvironmentAsync", "observer-unavailable", true, false)]
    [Arguments("fresh-wrong-position", "GetEnvironmentAsync", "cleanup-incomplete", true, false)]
    [Arguments("conflicting-live", "DeleteEnvironmentAsync", "effect-mismatch", true, false)]
    [Arguments("duplicate-deleted", "DeleteEnvironmentAsync", "effect-mismatch", true, false)]
    [Arguments("missing-deleted", "DeleteEnvironmentAsync", "effect-mismatch", true, false)]
    [Arguments("exact", "DeleteEnvironmentAsync", "observed", false, true)]
    [Arguments("exact", "RestoreEnvironmentAsync", "observed", false, true)]
    public async Task EnvironmentCleanupRequiresAcknowledgedAndCorroboratedIdentity(
        string mode, string method, string reason, bool incomplete, bool deleted)
    {
        await using var backend = new Backend { EnvironmentCleanupMode = mode };
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Organization", d, OrganizationInput(true)));
        var result = await RunAsync(env, d);
        await Assert.That(backend.AdminEnvironmentDeletes.ToArray()).IsEquivalentTo(
            deleted ? new[] { backend.SeededEnvironmentId } : Array.Empty<string?>());
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason is "observed" or "cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(incomplete);
        await Assert.That(backend.EnvironmentCount).IsEqualTo(incomplete ? 1 : 0);
        await Assert.That(backend.ResourceCount).IsEqualTo(backend.EnvironmentCount);
    }

    [Test]
    [Arguments(false, "observed")]
    [Arguments(true, "effect-mismatch")]
    public async Task FolderDeletionRequiresOriginalIdAndNameToBeAbsent(bool replace, string reason)
    {
        await using var backend = new Backend { ReplaceDeletedFolder = replace };
        var d = await DefinitionAsync(method: "DeleteFolderAsync", @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-Organization", d, OrganizationInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(!replace);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(replace);
        await Assert.That(backend.RuntimeMutations).IsEqualTo(1);
        await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(replace ? 0 : 1);
        await Assert.That(backend.FolderCount).IsEqualTo(replace ? 2 : 0);
    }

    [Test]
    [Arguments("CreateFolderAsync", "good", "observed", 1, 0)]
    [Arguments("DeleteFolderAsync", "good", "observed", 1, 0)]
    [Arguments("UpdateFoldersAsync", "good", "observed", 1, 0)]
    [Arguments("MoveFolderAsync", "good", "observed", 1, 0)]
    [Arguments("DeleteFolderAsync", "before-name", "observer-unavailable", 0, 2)]
    [Arguments("DeleteFolderAsync", "before-force", "observer-unavailable", 0, 3)]
    [Arguments("DeleteFolderAsync", "after-delete", "observer-unavailable", 1, 2)]
    [Arguments("DeleteFolderAsync", "wrong-ack", "contract-mismatch", 1, 1)]
    [Arguments("CreateFolderAsync", "nested", "observer-unavailable", 1, 3)]
    [Arguments("CreateFolderAsync", "lost", "cleanup-incomplete", 1, 2)]
    [Arguments("CreateFolderAsync", "cancel", "cleanup-incomplete", 0, 1)]
    [Arguments("UpdateFolderAsync", "cancel", "cleanup-incomplete", 0, 2)]
    [Arguments("UpdateFolderAsync", "lost", "observed", 1, 0)]
    [Arguments("UpdateFolderAsync", "wrong-path", "observer-unavailable", 1, 2)]
    [Arguments("UpdateFoldersAsync", "partial", "cleanup-incomplete", 1, 3)]
    [Arguments("UpdateFoldersAsync", "second-replaced", "observer-unavailable", 0, 3)]
    [Arguments("MoveFolderAsync", "source-sibling", "observer-unavailable", 1, 4)]
    [Arguments("MoveFolderAsync", "nested", "observer-unavailable", 1, 4)]
    [Arguments("CreateFolderAsync", "denied-inventory", "observer-unavailable", 1, 2)]
    [Arguments("GetFolderAsync", "seed-denied", "observer-unavailable", 0, 2)]
    [Arguments("CreateFolderAsync", "relocated", "observer-unavailable", 1, 4)]
    [Arguments("MoveFolderAsync", "relocated", "observer-unavailable", 1, 5)]
    [Arguments("CreateFolderAsync", "wrong-parent", "observer-unavailable", 1, 2)]
    [Arguments("CreateFolderAsync", "direct-only", "observer-unavailable", 1, 3)]
    public async Task FolderCleanupRequiresOwnedDescendants(
        string method, string fault, string reason, int mutations, int retained)
    {
        await using var backend = new Backend
        {
            FolderFault = fault,
            LoseResponse = fault == "lost",
            PartialBatch = fault == "partial"
        };
        var d = await DefinitionAsync(method, @case: fault switch
        {
            "lost" => "lost-response-no-replay",
            "cancel" => "cancellation-boundary",
            _ => "independent-effect"
        }, variant: fault switch
        {
            "before-name" or "wrong-ack" => "selector.name",
            "before-force" => "forceDelete.true",
            "partial" => "result.partial",
            _ => null
        });
        var input = OrganizationInput(fault != "cancel") with
        {
            Fixture = fault == "seed-denied" ? Fixture(new StaticSeed(Key: "SEED", Value: "value")) : Fixture(),
            ForceDelete = fault == "before-force",
            PartialBatch = fault == "partial",
            BatchApplied = fault == "partial" ? [true, false] : null
        };
        using var env = Environment(backend.Origin, Family("C08-IR-Organization", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(retained == 0);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retained != 0);
        await Assert.That(backend.RuntimeMutations).IsEqualTo(mutations);
        await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(retained != 0 ? 0 : method == "MoveFolderAsync" ? 2 : 1);
        await Assert.That(backend.FolderCount).IsEqualTo(retained);
        if (fault == "seed-denied") await Assert.That(backend.SecretCount).IsEqualTo(1);
        await Assert.That(env.PrerequisiteResults([new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")])
            .Single().Confirmed).IsEqualTo(retained == 0);
    }

    [Test]
    [Arguments("GetEnvironmentAsync")]
    [Arguments("DeleteEnvironmentAsync")]
    public async Task EnvironmentCleanupRejectsRetainedLiveOrDeletedInventory(string method)
    {
        await using var backend = new Backend { RetainEnvironmentOnHardDelete = true };
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-Organization", d, OrganizationInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(backend.ResourceCount).IsEqualTo(1);
    }

    [Test]
    public async Task RestoredPositionMustMatchIndependentRead()
    {
        await using var backend = new Backend { WrongRestorePosition = true };
        var d = await DefinitionAsync(method: "RestoreEnvironmentAsync", @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-Organization", d, OrganizationInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo("contract-mismatch");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("ListFoldersAsync", false)]
    [Arguments("ListFoldersAsync", true)]
    [Arguments("ListTagsAsync", false)]
    [Arguments("ListTagsAsync", true)]
    public async Task OrganizationInventoryRejectsDuplicatesAndIncompletePages(string method, bool bounded)
    {
        await using var backend = new Backend { DuplicateOrganizationInventory = true };
        var d = await DefinitionAsync(method, @case: "independent-effect");
        var input = OrganizationInput(true) with { MaximumItems = bounded ? 1 : 1000 };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Organization", d, input));
        var result = await RunAsync(env, d);
        await Assert.That(result.Passed).IsFalse();
        bool retain = method == "ListFoldersAsync";
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retain);
        await Assert.That(backend.ResourceCount).IsEqualTo(retain ? 2 : 0);
        if (retain) await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(0);
    }

    [Test]
    public async Task EveryOrganizationVariantAndCaseUsesItsTypedBranch()
    {
        var rows = (await DefinitionsAsync()).Where(d =>
            OrganizationMethods.Any(m => d.Key.Operation == "i.runtime.InfisicalClient." + m));
        foreach (var d in rows)
        {
            bool denied = d.Key.Case == "denied-authority";
            bool cancelled = d.Key.Case == "cancellation-boundary";
            bool lost = d.Key.Case == "lost-response-no-replay";
            bool mutation = d.Key.Operation.Contains(".Create", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Update", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Delete", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Move", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Restore", StringComparison.Ordinal);
            bool applied = !denied && (!cancelled || !mutation);
            string v = d.Key.Variant;
            var input = OrganizationInput(applied) with
            {
                Description = v == "description.value" ? "changed" : null,
                ClearDescription = v is "description.null" or "clearDescription.true",
                Position = v == "position.value" ? 2 : null,
                Name = v == "name.value" ? "changed" : null,
                RenameSlug = v == "slug.value",
                HardDelete = v == "hardDelete.true",
                ForceDelete = v == "forceDelete.true",
                Recursive = v == "recursive.true",
                LastSecretModified = v == "lastSecretModified.value" ? DateTimeOffset.UnixEpoch : null,
                PartialBatch = v == "result.partial",
                BatchApplied = v == "result.partial" ? [applied, false] : null
            };
            await using var backend = new Backend { LoseResponse = lost, PartialBatch = input.PartialBatch };
            using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Organization", d, input));
            var result = await RunAsync(env, d);
            if (mutation && d.Key.Operation.Contains("Folder", StringComparison.Ordinal) &&
                (cancelled || lost && d.Key.Operation.EndsWith(".CreateFolderAsync", StringComparison.Ordinal) ||
                    input.PartialBatch && !denied))
            {
                int retained = d.Key.Operation.Split('.')[^1] switch
                {
                    "CreateFolderAsync" => lost ? 2 : 1,
                    "UpdateFoldersAsync" or "MoveFolderAsync" => 3,
                    _ => 2
                };
                await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete").Because(d.Key.Operation + "/" + v + "/" + d.Key.Case);
                await Assert.That(result.Passed).IsFalse();
                await Assert.That(result.EffectObserved).IsTrue();
                await Assert.That(result.CleanupIncomplete).IsTrue();
                await Assert.That(backend.RuntimeMutations).IsEqualTo(cancelled ? 0 : 1);
                await Assert.That(backend.FolderCount).IsEqualTo(retained);
                await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(0);
                continue;
            }
            if (lost && d.Key.Operation == "i.runtime.InfisicalClient.CreateEnvironmentAsync" &&
                v is "position.omitted" or "position.value")
            {
                await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete").Because(v);
                await Assert.That(result.Passed).IsFalse();
                await Assert.That(result.EffectObserved).IsTrue();
                await Assert.That(result.CleanupIncomplete).IsTrue();
                await Assert.That(backend.EnvironmentCount).IsEqualTo(1);
                await Assert.That(backend.ResourceCount).IsEqualTo(1);
                await Assert.That(backend.AdminEnvironmentDeletes.Count).IsEqualTo(0);
                continue;
            }
            if (lost && d.Key.Operation == "i.runtime.InfisicalClient.CreateTagAsync" && v == "input.target-color")
            {
                await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch");
                await Assert.That(result.Passed).IsFalse();
                await Assert.That(result.EffectObserved).IsFalse();
                await Assert.That(result.CleanupIncomplete).IsTrue();
                await Assert.That(backend.TagCount).IsEqualTo(1);
                await Assert.That(backend.ResourceCount).IsEqualTo(1);
                await Assert.That(backend.AdministrativeTagDeletes.Count).IsEqualTo(0);
                continue;
            }
            await Assert.That(result.ReasonCode).IsEqualTo("observed").Because(d.Key.Operation + "/" + v + "/" + d.Key.Case);
            await Assert.That(backend.ResourceCount).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("CreateImportAsync")]
    [Arguments("DeleteImportAsync")]
    [Arguments("GetImportAsync")]
    [Arguments("ListImportsAsync")]
    [Arguments("ReadImportedSecretsAsync")]
    [Arguments("UpdateImportAsync")]
    public async Task ImportsRequireActualSourceAndIntendedDelivery(string method)
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, ImportInput(true)));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("none", "observed")]
    [Arguments("replacement-inventory", "effect-mismatch")]
    [Arguments("retained-exact-read", "effect-mismatch")]
    public async Task ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination(string fault, string reason)
    {
        await using var backend = new Backend
        {
            ReportReplacementAfterImportRemoval = fault == "replacement-inventory",
            ReportExactReadAfterImportRemoval = fault == "retained-exact-read"
        };
        var d = await DefinitionAsync(method: "DeleteImportAsync", @case: "independent-effect", variant: "input.target");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, ImportInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(fault == "none");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.RuntimeMutations).IsEqualTo(1);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    public async Task SelectedImportInventoryRejectsAConfigurationWithTheWrongImportId()
    {
        await using var backend = new Backend { SubstituteSelectedImportListId = true };
        var d = await DefinitionAsync(method: "ListImportsAsync", @case: "independent-effect", variant: "collection.bounded");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, ImportInput(true)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo("contract-mismatch");
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ImportedGroupOrderDistinguishesEnvironmentsSharingAPath(bool reverseObserver)
    {
        await using var backend = new Backend { ReverseObserverImportedGroups = reverseObserver };
        var d = await DefinitionAsync(method: "ReadImportedSecretsAsync", @case: "independent-effect", variant: "group-order.preserved");
        var defaults = ImportInput(true);
        var input = defaults with
        {
            TwoGroups = true,
            SupplySourceEnvironment = true,
            Replacement = defaults.Replacement with
            { Environment = "replacement-env", EnvironmentId = ReplacementEnvironmentId }
        };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(backend.RuntimeImportedGroups).IsEqualTo(2);
        await Assert.That(result.ReasonCode).IsEqualTo(reverseObserver ? "effect-mismatch" : "observed");
        await Assert.That(result.Passed).IsEqualTo(!reverseObserver);
        await Assert.That(result.EffectObserved).IsEqualTo(!reverseObserver);
        await Assert.That(backend.ObserverImportedGroups).IsEqualTo(2);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
        await Assert.That(backend.SecretCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("groups", false)]
    [Arguments("groups", true)]
    [Arguments("items", false)]
    [Arguments("items", true)]
    public async Task ImportedInventoryCannotReplaceMissingCoordinatesWithDuplicates(string kind, bool observerOnly)
    {
        await using var backend = new Backend { DuplicateImported = kind, DuplicateObserverOnly = observerOnly };
        var d = await DefinitionAsync(method: "ReadImportedSecretsAsync", @case: "independent-effect", variant: "group-order.preserved");
        var input = ImportInput(true) with
        {
            TwoGroups = true,
            Source = Fixture(new StaticSeed(Key: "TARGET", Value: "source-value"), new StaticSeed(Key: "SECOND", Value: "second-source")),
            Replacement = Fixture(new StaticSeed(Key: "TARGET", Value: "replacement-value"), new StaticSeed(Key: "SECOND", Value: "second-replacement"))
        };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, input));
        var result = await RunAsync(env, d);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    public async Task UnexpectedSuccessfulImportedReadErasesMaterialBeforeDenialAssertion()
    {
        await using var backend = new Backend();
        using NativeEnvironment env = Environment(backend.Origin, new JsonObject());
        var probe = new NativeCaseProbe();
        await using var fixture = new ImportsEffects.OwnedImports(env, ImportInput(false), probe, "local");
        await fixture.InitializeAsync(seedImport: true, CancellationToken.None);
        var result = await new InfisicalImportClient(fixture.Destination.Runtime).ReadImportedSecretsAsync(
            fixture.Target(fixture.Destination.Runtime));
        await Assert.That(result.IsSuccess).IsTrue();
        using var owned = result.Value;
        SecretMaterial held = owned.Items.Single().Material;
        await Assert.That(held.Reveal()).IsEqualTo("source-value");
        await Assert.That(() => InfisicalImportPolicyFamilies.Result(
            new StaticDispatch<InfisicalImportedSecrets>(result, Cancelled: false), null,
            SecretErrorCategory.Denied, default, probe)).Throws<NativeCaseFailureException>();
        await Assert.That(() => held.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments("sourceEnvironment.value")]
    [Arguments("sourcePath.omitted")]
    public async Task EnvironmentOnlyUpdatesPreservePathPositionAndOwnedDelivery(string variant)
    {
        foreach (string caseName in new[] { "selected-contract", "independent-effect", "denied-authority",
            "cancellation-boundary", "lost-response-no-replay" })
        {
            bool applied = caseName is not ("denied-authority" or "cancellation-boundary");
            await using var backend = new Backend
            {
                LoseResponse = caseName == "lost-response-no-replay",
                SelectedPath = "/api/v2/secret-imports"
            };
            var d = await DefinitionAsync(method: "UpdateImportAsync", @case: caseName, variant);
            var input = ImportInput(applied) with
            {
                SupplySourceEnvironment = true,
                SupplySourcePath = false,
                Replacement = Fixture(new StaticSeed(Key: "TARGET", Value: "replacement-value")) with
                { Environment = "replacement-env", EnvironmentId = ReplacementEnvironmentId }
            };
            using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, input));
            var result = await RunAsync(env, d);
            await Assert.That(result.ReasonCode).IsEqualTo("observed").Because(caseName + "/" + result.ReasonCode);
            await Assert.That(backend.ResourceCount).IsEqualTo(0);
            await Assert.That(backend.SecretCount).IsEqualTo(0);
            await Assert.That(backend.RuntimeMutations).IsEqualTo(applied ? 1 : 0);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task EnvironmentOnlyUpdateRejectsIgnoredSelectionAndOldDelivery(bool ignoredUpdate)
    {
        await using var backend = new Backend
        {
            IgnoreImportEnvironmentChange = ignoredUpdate,
            DeliverFromOldEnvironment = !ignoredUpdate
        };
        var d = await DefinitionAsync(method: "UpdateImportAsync", @case: "independent-effect", variant: "sourceEnvironment.value");
        var input = ImportInput(true) with
        {
            SupplySourceEnvironment = true,
            SupplySourcePath = false,
            Replacement = Fixture(new StaticSeed(Key: "TARGET", Value: "replacement-value")) with
            { Environment = "replacement-env", EnvironmentId = ReplacementEnvironmentId }
        };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, input));
        var result = await RunAsync(env, d);
        await Assert.That(result.ReasonCode).IsEqualTo(ignoredUpdate ? "contract-mismatch" : "effect-mismatch").Because(result.ReasonCode);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
        await Assert.That(backend.SecretCount).IsEqualTo(0);
    }

    [Test]
    public async Task EveryImportVariantAndCaseRetainsDeliveryAndReplicationBoundaries()
    {
        var rows = (await DefinitionsAsync()).Where(d =>
            ImportMethods.Any(m => d.Key.Operation == "i.runtime.InfisicalClient." + m));
        foreach (var d in rows)
        {
            bool denied = d.Key.Case == "denied-authority";
            bool cancelled = d.Key.Case == "cancellation-boundary";
            bool mutation = d.Key.Operation.Contains(".Create", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Update", StringComparison.Ordinal) ||
                d.Key.Operation.Contains(".Delete", StringComparison.Ordinal);
            bool applied = !denied && (!cancelled || !mutation);
            string v = d.Key.Variant;
            var input = ImportInput(applied) with
            {
                Replication = v == "replication.true",
                ExplicitSourceProject = v == "source.selected-other-project",
                SupplySourceEnvironment = v == "sourceEnvironment.value",
                SupplySourcePath = v == "sourcePath.value",
                Position = v == "position.value" ? 2 : null,
                TwoGroups = v == "group-order.preserved",
                MaximumItems = v == "collection.item-budget" ? 1 : 1000,
                Source = Fixture(new StaticSeed(Key: "TARGET", Value: "source-value"), new StaticSeed(Key: "SECOND", Value: "second-source")),
                Replacement = Fixture(new StaticSeed(Key: "TARGET", Value: "replacement-value"), new StaticSeed(Key: "SECOND", Value: "second-replacement")) with
                {
                    Environment = v == "sourceEnvironment.value" ? "replacement-env" : "env",
                    EnvironmentId = v == "sourceEnvironment.value" ? ReplacementEnvironmentId : EnvironmentId
                }
            };
            if (input.ExplicitSourceProject)
                input = input with
                {
                    Source = input.Source with { ProjectId = "other" },
                    Replacement = input.Replacement with { ProjectId = "other" }
                };
            await using var backend = new Backend { LoseResponse = d.Key.Case == "lost-response-no-replay" };
            using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, input));
            var result = await RunAsync(env, d);
            await Assert.That(result.ReasonCode).IsEqualTo(input.Replication ? "observer-unavailable" : "observed")
                .Because(d.Key.Operation + "/" + v + "/" + d.Key.Case);
            await Assert.That(backend.ResourceCount).IsEqualTo(0);
        }
    }

    [Test]
    [Arguments("CreateValidationRuleAsync")]
    [Arguments("DeleteValidationRuleAsync")]
    [Arguments("GetValidationRuleAsync")]
    [Arguments("ListValidationRulesAsync")]
    [Arguments("UpdateValidationRuleAsync")]
    public async Task ValidationRequiresAllowedAndViolatingOperations(string method)
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method, @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ValidationPolicies", d, PolicyInput(method)));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "duplicate", 1000, "observer-unavailable")]
    [Arguments(true, "duplicate", 1000, "observer-unavailable")]
    [Arguments(false, "conflicting-name", 1000, "observer-unavailable")]
    [Arguments(true, "conflicting-name", 1000, "observer-unavailable")]
    [Arguments(false, "unrelated", 1, "observer-unavailable")]
    [Arguments(true, "unrelated", 1, "observer-unavailable")]
    [Arguments(false, "unrelated", 1000, "observed")]
    [Arguments(true, "unrelated", 1000, "observed")]
    public async Task SelectedValidationInventoryRequiresCompleteAndDistinctRules(
        bool allKinds, string extraRow, int maximumItems, string reason)
    {
        await using var backend = new Backend { SelectedRuleExtraRow = extraRow };
        const string method = "ListValidationRulesAsync";
        var d = await DefinitionAsync(method, @case: "independent-effect",
            variant: allKinds ? "allKinds.true" : "allKinds.false");
        var input = PolicyInput(method) with { AllKinds = allKinds, MaximumItems = maximumItems };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ValidationPolicies", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.AdministrativeRuleDeletes.Single()).IsEqualTo(backend.AcknowledgedRuleId);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, "observed")]
    [Arguments(true, "effect-mismatch")]
    public async Task ValidationDeletionRejectsASameNameReplacement(bool reportReplacement, string reason)
    {
        await using var backend = new Backend { ReportReplacementRuleAfterRemoval = reportReplacement };
        const string method = "DeleteValidationRuleAsync";
        var d = await DefinitionAsync(method, @case: "independent-effect", variant: "kind.StaticSecrets");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-ValidationPolicies", d, PolicyInput(method)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(!reportReplacement);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(reportReplacement);
        await Assert.That(backend.RuleDeletionCount).IsEqualTo(1);
        await Assert.That(backend.FolderCount).IsEqualTo(reportReplacement ? 1 : 0);
        await Assert.That(backend.ResourceCount).IsEqualTo(reportReplacement ? 1 : 0);
    }

    [Test]
    [Arguments("uncertain", "contract-mismatch", true, false)]
    [Arguments("uncertain-removed", "contract-mismatch", false, false)]
    [Arguments("acknowledged-only", "effect-mismatch", true, false)]
    [Arguments("conflict", "contract-mismatch", true, false)]
    [Arguments("rejected", "contract-mismatch", false, true)]
    public async Task ValidationCleanupNeverReplaysAnUnsettledRuleDeletion(
        string fault, string reason, bool retain, bool administrativeDelete)
    {
        await using var backend = new Backend { RuleDeletionFault = fault };
        const string method = "DeleteValidationRuleAsync";
        var d = await DefinitionAsync(method, @case: "independent-effect", variant: "kind.StaticSecrets");
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-ValidationPolicies", d, PolicyInput(method)));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(backend.RuleDeletionCount).IsEqualTo(administrativeDelete ? 2 : 1);
        await Assert.That(backend.AdministrativeRuleDeletes.Count).IsEqualTo(administrativeDelete ? 1 : 0);
        if (administrativeDelete)
            await Assert.That(backend.AdministrativeRuleDeletes.Single()).IsEqualTo(backend.AcknowledgedRuleId);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retain);
        await Assert.That(backend.RuleCount).IsEqualTo(retain ? 1 : 0);
        await Assert.That(backend.FolderCount).IsEqualTo(retain ? 1 : 0);
        await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(retain ? 0 : 1);
    }

    [Test]
    [Arguments("wrong-folder", "observer-unavailable", false, false)]
    [Arguments("foreign-name", "observer-unavailable", false, false)]
    [Arguments("duplicate-id", "observer-unavailable", false, false)]
    [Arguments("hidden-from-list", "effect-mismatch", false, false)]
    [Arguments("wrong-constraint", "effect-mismatch", true, true)]
    [Arguments("unconfirmed-absence", "effect-mismatch", true, false)]
    [Arguments("authorized-rename-and-clear", "observed", true, true)]
    public async Task ValidationCleanupRequiresUnambiguousExactOwnedIdentity(string fault, string reason,
        bool deletes, bool confirmed)
    {
        await using var backend = new Backend { RuleCleanupFault = fault };
        string method = fault switch
        {
            "wrong-folder" or "foreign-name" => "GetValidationRuleAsync",
            "authorized-rename-and-clear" => "UpdateValidationRuleAsync",
            _ => "CreateValidationRuleAsync"
        };
        var d = await DefinitionAsync(method, @case: "independent-effect", variant: "kind.StaticSecrets");
        var input = PolicyInput(method);
        if (fault == "authorized-rename-and-clear")
            input = input with
            {
                Change = input.Change with
                { Name = "selected-rename", SupplyEnvironment = false, ClearEnvironment = true }
            };
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ValidationPolicies", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(backend.AdministrativeRuleDeletes.Count).IsEqualTo(deletes ? 1 : 0);
        if (deletes)
            await Assert.That(backend.AdministrativeRuleDeletes.Single()).IsEqualTo(backend.AcknowledgedRuleId);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!confirmed);
        await Assert.That(backend.FolderCount).IsEqualTo(confirmed ? 0 : 1);
        await Assert.That(backend.RuleCount).IsEqualTo(deletes ? 0 : 1);
    }

    [Test]
    [Arguments("description.null")]
    [Arguments("environment.null")]
    [Arguments("keyConstraints.null")]
    [Arguments("valueConstraints.null")]
    [Arguments("isActive.false")]
    public async Task ValidationClearsAndDisableProveTheChangedEnforcement(string variant)
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method: "UpdateValidationRuleAsync", @case: "independent-effect", variant);
        var input = PolicyInput("UpdateValidationRuleAsync");
        var change = input.Change with
        {
            Description = null,
            ClearDescription = variant == "description.null",
            SupplyEnvironment = variant != "environment.null",
            ClearEnvironment = variant == "environment.null",
            KeyConstraints = null,
            ClearKeyConstraints = variant == "keyConstraints.null",
            ValueConstraints = variant == "valueConstraints.null" ? null : input.Change.ValueConstraints,
            ClearValueConstraints = variant == "valueConstraints.null",
            IsActive = variant != "isActive.false"
        };
        if (variant is "valueConstraints.null" or "isActive.false")
            input = input with { After = input.After.Select(t => t with { ExpectedStatus = null }).ToArray() };
        using NativeEnvironment env = Environment(backend.Origin,
            Family("C08-IR-ValidationPolicies", d, input with { Change = change }));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    public async Task NonStaticPolicyKindsFailClosedWithoutOwnedBackendInputs()
    {
        foreach (string method in PolicyMethods)
            foreach (var kind in new[] { InfisicalValidationKind.DynamicSecrets, InfisicalValidationKind.SecretRotations })
            {
                var d = await DefinitionAsync(method, @case: "independent-effect", variant: "kind." + kind);
                var rule = Rule("^good") with
                {
                    ValueConstraints = null,
                    PasswordConstraints = new(null, MaximumLength: 2048, RegexPattern: "^good", RequiredPrefix: null, RequiredSuffix: null, UniqueAcrossLastVersions: null, UniqueWithinScope: null),
                    Providers = [kind == InfisicalValidationKind.DynamicSecrets ?
                    InfisicalValidationProvider.SqlDatabase : InfisicalValidationProvider.PostgresCredentials]
                };
                var input = PolicyInput(method) with { Kind = kind, Seed = rule, Change = rule };
                await using var backend = new Backend();
                using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ValidationPolicies", d, input));
                await Assert.That((await RunAsync(env, d)).ReasonCode)
                    .IsEqualTo("missing-input");
                await Assert.That(backend.Roles.Count).IsEqualTo(0);
                await Assert.That(backend.ResourceCount).IsEqualTo(0);
            }
    }

    [Test]
    [Arguments("CreateFolderAsync", "C08-IR-Organization")]
    [Arguments("CreateImportAsync", "C08-IR-Imports")]
    [Arguments("CreateValidationRuleAsync", "C08-IR-ValidationPolicies")]
    public async Task DeniedAuthorityCannotMutateOwnedState(string method, string family)
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method, @case: "denied-authority");
        JsonNode input = family == "C08-IR-Organization" ? Node(OrganizationInput(false)) :
            family == "C08-IR-Imports" ? Node(ImportInput(false)) : Node(PolicyInput(method, applied: false));
        using NativeEnvironment env = Environment(backend.Origin, Family(family, d, input));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("observed");
        await Assert.That(backend.RuntimeMutations).IsEqualTo(method.Contains("Validation", StringComparison.Ordinal) ? 6 : 0);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("CreateFolderAsync", "C08-IR-Organization", false)]
    [Arguments("CreateFolderAsync", "C08-IR-Organization", true)]
    [Arguments("CreateImportAsync", "C08-IR-Imports", false)]
    [Arguments("CreateImportAsync", "C08-IR-Imports", true)]
    [Arguments("CreateValidationRuleAsync", "C08-IR-ValidationPolicies", false)]
    [Arguments("CreateValidationRuleAsync", "C08-IR-ValidationPolicies", true)]
    public async Task ExactEventBarriersRetainReceiptsAndNeverReplay(string method, string family, bool lost)
    {
        await using var backend = new Backend
        {
            LoseResponse = lost,
            SelectedPath = method.Contains("Folder", StringComparison.Ordinal) ? "/api/v2/folders" :
                method.Contains("Import", StringComparison.Ordinal) ? "/api/v2/secret-imports" :
                "/api/v1/secret-validation-rules/static-secrets"
        };
        var d = await DefinitionAsync(method, @case: lost ? "lost-response-no-replay" : "cancellation-boundary");
        JsonNode input = family == "C08-IR-Organization" ? Node(OrganizationInput(lost)) :
            family == "C08-IR-Imports" ? Node(ImportInput(lost)) : Node(PolicyInput(method, applied: lost));
        using NativeEnvironment env = Environment(backend.Origin, Family(family, d, input));
        var result = await RunAsync(env, d);
        // RequestHeadersStart is after the SDK's handoff, even if the fake receives nothing.
        bool retain = method is "CreateValidationRuleAsync" or "CreateFolderAsync";
        await Assert.That(backend.SelectedMutations).IsEqualTo(lost ? 1 : 0);
        if (method == "CreateFolderAsync")
        {
            await Assert.That(backend.AdministrativeFolderDeletes).IsEqualTo(0);
            await Assert.That(backend.FolderCount).IsEqualTo(lost ? 2 : 1);
        }
        if (method == "CreateValidationRuleAsync")
        {
            await Assert.That(backend.RuleDeletionCount).IsEqualTo(0);
            await Assert.That(backend.FolderCount).IsEqualTo(retain ? 1 : 0);
        }
        await Assert.That(result.ReasonCode).IsEqualTo(retain ? "cleanup-incomplete" : "observed");
        await Assert.That(result.CleanupIncomplete).IsEqualTo(retain);
        await Assert.That(backend.ResourceCount > 0).IsEqualTo(retain);
    }

    [Test]
    [Arguments("import-material")]
    [Arguments("validation-metadata")]
    [Arguments("cleanup")]
    public async Task AcknowledgementsAndMetadataCannotReplaceEffects(string failure)
    {
        await using var backend = new Backend
        {
            WrongImportedValue = failure == "import-material",
            IgnoreValidation = failure == "validation-metadata",
            DenyCleanup = failure == "cleanup"
        };
        string method = failure == "validation-metadata" ? "CreateValidationRuleAsync" : "CreateImportAsync";
        var d = await DefinitionAsync(method, @case: "independent-effect");
        JsonNode input = failure == "validation-metadata" ? Node(PolicyInput(method)) : Node(ImportInput(true));
        using NativeEnvironment env = Environment(backend.Origin,
            Family(failure == "validation-metadata" ? "C08-IR-ValidationPolicies" : "C08-IR-Imports", d, input));
        var result = await RunAsync(env, d);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(failure == "cleanup" ? "cleanup-incomplete" :
            failure == "validation-metadata" ? "contract-mismatch" : "effect-mismatch");
    }

    [Test]
    [Arguments("selector.exact", null, "observer-unavailable")]
    [Arguments("import-visible.delivery-success", null, "observer-unavailable")]
    [Arguments("import-visible.delivery-denied", null, "observer-unavailable")]
    [Arguments("import-absent", null, "observer-unavailable")]
    [Arguments("destination-state.Unknown", null, "observer-unavailable")]
    [Arguments("import-visible.delivery-success", "wrong-version", "effect-mismatch")]
    [Arguments("import-absent", "visibility-unknown", "contract-mismatch")]
    [Arguments("import-absent", "delivery-unknown", "contract-mismatch")]
    public async Task DestinationContractGapStaysUnavailableAfterActualSdkObservation(string variant, string? fault, string reason)
    {
        await using var backend = new Backend
        {
            UseDistinctDestinationVersion = true,
            SelectedImportContradiction = fault
        };
        var d = await DefinitionAsync(method: "ObserveImportEffectsAsync", @case: "independent-effect", variant);
        var input = new ImportEffectObservationEffects.EffectInput(ImportInput(true),
            RemoveImport: variant == "import-absent", DeliveryDenied: variant == "import-visible.delivery-denied");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ImportEffectObservation", d, input));
        var result = await RunAsync(env, d);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("wrong-source-project")]
    [Arguments("duplicate-scope")]
    [Arguments("missing-seed")]
    public async Task ImportEffectObservationRequiresExactIndependentSeedInventory(string fault)
    {
        await using var backend = new Backend { ObserverImportInventoryFault = fault };
        var d = await DefinitionAsync(method: "ObserveImportEffectsAsync", @case: "independent-effect", variant: "import-visible.delivery-success");
        var input = new ImportEffectObservationEffects.EffectInput(ImportInput(true), RemoveImport: false, DeliveryDenied: false);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ImportEffectObservation", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.SelectedImportReadCount).IsEqualTo(0);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    public async Task ImportEffectObservationRejectsAReplacementInThePostRemovalInventory()
    {
        await using var backend = new Backend { ReportReplacementAfterImportRemoval = true };
        var d = await DefinitionAsync(method: "ObserveImportEffectsAsync", @case: "independent-effect", variant: "import-absent");
        var input = new ImportEffectObservationEffects.EffectInput(ImportInput(true), RemoveImport: true, DeliveryDenied: false);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ImportEffectObservation", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.ReasonCode).IsEqualTo("observer-unavailable");
        await Assert.That(backend.SelectedImportReadCount).IsEqualTo(0);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup(bool deletionCommitted, bool observerStillListsDestination)
    {
        await using var backend = new Backend
        {
            RetainImportAndRejectDestinationCleanup = !deletionCommitted,
            DropSetupImportDeletionReply = deletionCommitted,
            ObserverStillListsDeletedImportDestination = observerStillListsDestination
        };
        var d = await DefinitionAsync(method: "ObserveImportEffectsAsync", @case: "independent-effect", variant: "import-absent");
        var input = new ImportEffectObservationEffects.EffectInput(ImportInput(true), RemoveImport: true, DeliveryDenied: false);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ImportEffectObservation", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.Passed).IsFalse();
        bool cleanupConfirmed = deletionCommitted && !observerStillListsDestination;
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!cleanupConfirmed);
        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(backend.SelectedImportReadCount).IsEqualTo(0);
        await Assert.That(backend.SetupImportDeletionCount).IsEqualTo(1);
        await Assert.That(backend.ImportCount).IsEqualTo(deletionCommitted ? 0 : 1);
        await Assert.That(backend.FolderCount).IsEqualTo(cleanupConfirmed ? 0 : deletionCommitted ? 2 : 3);
        await Assert.That(backend.SecretCount).IsEqualTo(cleanupConfirmed ? 0 : 2);
    }

    [Test]
    [Arguments("source-path")]
    [Arguments("source-environment")]
    [Arguments("replication")]
    [Arguments("seed-replication")]
    public async Task SelectedImportObservationRejectsContradictoryConfiguration(string contradiction)
    {
        await using var backend = new Backend { SelectedImportContradiction = contradiction };
        var d = await DefinitionAsync(method: "ObserveImportEffectsAsync", @case: "independent-effect", variant: "import-visible.delivery-success");
        var input = new ImportEffectObservationEffects.EffectInput(ImportInput(true), RemoveImport: false, DeliveryDenied: false);
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ImportEffectObservation", d, input));

        var result = await RunAsync(env, d);

        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(contradiction == "seed-replication"
            ? "observer-unavailable" : "contract-mismatch");
        if (contradiction == "seed-replication")
            await Assert.That(backend.SelectedImportReadCount).IsEqualTo(0);
        await Assert.That(backend.ResourceCount).IsEqualTo(0);
    }

    [Test]
    public async Task EntitlementIsRequiredBeforeAnyValidationWrite()
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method: "CreateValidationRuleAsync", @case: "selected-contract");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-ValidationPolicies",
            d, PolicyInput("CreateValidationRuleAsync") with { Entitled = false }));
        await Assert.That((await RunAsync(env, d)).ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(backend.RequestCount).IsEqualTo(0);
    }

    [Test]
    public async Task SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision()
    {
        await using var backend = new Backend();
        var d = await DefinitionAsync(method: "CreateImportAsync", @case: "independent-effect");
        using NativeEnvironment env = Environment(backend.Origin, Family("C08-IR-Imports", d, ImportInput(true)));
        await Assert.That((await RunAsync(env, d)).Passed).IsTrue();
        var prerequisites = env.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "selected-runtime-identity"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "separate-observer-identity"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "owned-origin-api-revision")]);
        await Assert.That(prerequisites.Where(p => p.Confirmed).Select(p => p.Prerequisite).ToArray()).IsEmpty();
    }

    private static OrganizationEffects.OrganizationInput OrganizationInput(bool applied) =>
        new(Fixture(), null, ClearDescription: false, Position: null, Name: null, RenameSlug: false, ForceDelete: false, HardDelete: false, Recursive: false, null, 1000, ExpectedApplied: applied, PartialBatch: false,
            OrganizationId: OrganizationId);
    private static ImportsEffects.ImportInput ImportInput(bool applied) =>
        new(Destination: Fixture(), Source: Fixture(new StaticSeed(Key: "TARGET", Value: "source-value")), Replacement: Fixture(new StaticSeed(Key: "TARGET", Value: "replacement-value")),
            Replication: false, ExplicitSourceProject: false, SupplySourceEnvironment: false, SupplySourcePath: false, null, 1000, ExpectedApplied: applied, TwoGroups: false);
    private static ValidationPoliciesEffects.PolicyInput PolicyInput(string method, bool applied = true)
    {
        var seed = Rule("^good");
        var change = method == "UpdateValidationRuleAsync" ? Rule("^new") : seed;
        bool create = method == "CreateValidationRuleAsync";
        bool absent = create && !applied || method == "DeleteValidationRuleAsync" && applied;
        string allowed = method == "UpdateValidationRuleAsync" && applied ? "new-value" : "good-value";
        ValidationPoliciesEffects.Trial[] before = create ? [] :
            [new(Key: "BEFORE_OK", BaselineValue: "baseline", Value: "good-value", Update: false, null),
                new(Key: "BEFORE_BAD", BaselineValue: "baseline", Value: "bad", Update: false, SecretErrorCategory.Invalid)];
        return new(Fixture(), InfisicalValidationKind.StaticSecrets, seed, change, before,
            After: [new(Key: "AFTER_OK", BaselineValue: "baseline", Value: allowed, Update: false, null),
                new(Key: "AFTER_BAD", BaselineValue: "baseline", Value: "bad", Update: false, absent ? null : SecretErrorCategory.Invalid)],
            1000, AllKinds: false, ExpectedApplied: applied, Entitled: true);
    }
    private static ValidationPoliciesEffects.RuleInput Rule(string regex) =>
        new(Name: null, Description: null, IsActive: true, null, ValueConstraints: new(MinimumLength: null, MaximumLength: null, RegexPattern: regex, RequiredPrefix: null, RequiredSuffix: null, UniqueAcrossLastVersions: null, UniqueWithinScope: null), PasswordConstraints: null, Providers: null,
            SupplyEnvironment: true, SupplySecretPath: true, ClearDescription: false, ClearEnvironment: false, ClearKeyConstraints: false, ClearValueConstraints: false);
    private static async Task<NativeCaseResult> RunAsync(NativeEnvironment env, NativeCaseDefinition d)
    {
        var registry = new NativeCaseRegistry();
        InfisicalImportPolicyFamilies.Register(registry, env, [d]);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        return (await NativeCaseRunner.RunAsync(registry, [d], deadline.Token)).Single();
    }
    private static async Task<NativeCaseDefinition> DefinitionAsync(string method, string @case, string? variant = null) =>
        (await DefinitionsAsync()).First(d => d.Key.Operation == "i.runtime.InfisicalClient." + method &&
            d.Key.Case == @case && (variant is null || d.Key.Variant == variant));
    private static async Task<NativeCaseDefinition[]> DefinitionsAsync()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        string[] methods = [.. OrganizationMethods, .. ImportMethods, .. PolicyMethods, "ObserveImportEffectsAsync"];
        return inventory.RootElement.GetProperty("operations").EnumerateArray()
            .Where(o => methods.Any(m => o.GetProperty("id").GetString() == "i.runtime.InfisicalClient." + m))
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
    }

    // This stateful loopback server is offline characterization only. All requests
    // come through the real public SDK with separately selected role credentials.
    private sealed class Backend : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource shutdown = new();
        private readonly ConcurrentBag<Task> connections = [];
        private readonly Dictionary<string, JsonObject> folders = [];
        private readonly Dictionary<string, JsonObject> environments = [];
        private readonly Dictionary<string, JsonObject> tags = [];
        private readonly Dictionary<string, JsonObject> imports = [];
        private readonly Dictionary<string, JsonObject> rules = [];
        private readonly Dictionary<(string Project, string Environment, string Folder, string Key), (string Value, int Version, string Id)> secrets = [];
        private readonly Task accept;
        private int requestCount, runtimeMutations, selectedMutations;
        internal int RequestCount => requestCount;
        internal int RuntimeMutations => runtimeMutations;
        internal int SelectedMutations => selectedMutations;
        internal int FolderCount { get { lock (folders) return folders.Count; } }
        internal int SecretCount { get { lock (folders) return secrets.Count; } }
        internal int ImportCount { get { lock (folders) return imports.Count; } }
        internal int TagCount { get { lock (folders) return tags.Count; } }
        internal int EnvironmentCount { get { lock (folders) return environments.Count; } }
        internal string? EnvironmentCleanupMode { get; init; }
        internal string? SeededEnvironmentId { get; private set; }
        internal List<string> AdminEnvironmentDeletes { get; } = [];
        private int observerLiveEnvironmentReads;
        internal HashSet<string> Roles { get; } = [];
        internal int ResourceCount
        {
            get
            {
                lock (folders) return folders.Count + environments.Count +
            tags.Count + imports.Count + rules.Count;
            }
        }
        internal bool LoseResponse { get; init; }
        internal string? SelectedPath { get; init; }
        internal bool WrongImportedValue { get; init; }
        internal bool UseDistinctDestinationVersion { get; init; }
        private bool selectedDeliverySubstituted;
        internal string? SelectedImportContradiction { get; init; }
        internal bool SubstituteSelectedImportListId { get; init; }
        internal string? ObserverImportInventoryFault { get; init; }
        internal bool ReportReplacementAfterImportRemoval { get; init; }
        internal bool RetainImportAndRejectDestinationCleanup { get; init; }
        internal bool DropSetupImportDeletionReply { get; init; }
        internal bool ObserverStillListsDeletedImportDestination { get; init; }
        private string? setupDeletedImportDestination;
        private JsonObject? deletedImportDestination;
        internal int SetupImportDeletionCount { get; private set; }
        internal bool ReportExactReadAfterImportRemoval { get; init; }
        private JsonObject? removedImport;
        internal bool ReportReplacementRuleAfterRemoval { get; init; }
        internal string? RuleDeletionFault { get; init; }
        internal int RuleDeletionCount { get; private set; }
        internal string? RuleCleanupFault { get; init; }
        internal string? SelectedRuleExtraRow { get; init; }
        internal string? AcknowledgedRuleId { get; private set; }
        internal List<string> AdministrativeRuleDeletes { get; } = [];
        internal int RuleCount { get { lock (folders) return rules.Count; } }
        private JsonObject? replacementRule;
        internal int SelectedImportReadCount { get; private set; }
        internal bool IgnoreImportEnvironmentChange { get; init; }
        internal bool DeliverFromOldEnvironment { get; init; }
        internal bool ReverseObserverImportedGroups { get; init; }
        internal int RuntimeImportedGroups { get; private set; }
        internal int ObserverImportedGroups { get; private set; }
        internal string? DuplicateImported { get; init; }
        internal bool DuplicateObserverOnly { get; init; }
        internal bool DuplicateOrganizationInventory { get; init; }
        internal bool IgnoreValidation { get; init; }
        internal bool DenyCleanup { get; init; }
        internal string? TagCleanupMode { get; init; }
        internal string? AcknowledgedTagId { get; private set; }
        internal List<string> AdministrativeTagDeletes { get; } = [];
        internal bool WrongDeletedEnvironmentName { get; init; }
        internal bool InvalidSoftDeletedRead { get; init; }
        internal bool RetainEnvironmentOnHardDelete { get; init; }
        internal bool WrongRestorePosition { get; init; }
        internal bool ReplaceDeletedFolder { get; init; }
        internal string? FolderFault { get; init; }
        internal int AdministrativeFolderDeletes { get; private set; }
        internal bool PartialBatch { get; init; }
        internal Uri Origin { get; }

        internal Backend()
        {
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accept = AcceptAsync();
        }
        private async Task AcceptAsync()
        {
            try
            {
                while (!shutdown.IsCancellationRequested)
                    connections.Add(ServeAsync(await listener.AcceptTcpClientAsync(shutdown.Token)));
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
                    var header = new List<byte>();
                    byte[] one = new byte[1];
                    while (header.Count < 32768)
                    {
                        if (await stream.ReadAsync(one, shutdown.Token) == 0) return;
                        header.Add(one[0]);
                        if (header.Count >= 4 && header.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
                    }
                    string[] lines = Encoding.ASCII.GetString(header.ToArray()).Split("\r\n");
                    string[] first = lines[0].Split(' ');
                    string role = lines.Single(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
                        .Split(' ').Last();
                    int length = int.Parse(lines.FirstOrDefault(l =>
                        l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?.Split(':')[1] ?? "0");
                    if (length is < 0 or > 1024 * 1024) throw new InvalidOperationException("fixture-input");
                    byte[] body = new byte[length];
                    await stream.ReadExactlyAsync(body, shutdown.Token);
                    JsonObject input = JsonNode.Parse(length == 0 ? "{}"u8.ToArray() : body)!.AsObject();
                    var uri = new Uri(Origin, first[1]);
                    (int Code, JsonObject Body) response;
                    lock (folders)
                    {
                        requestCount++;
                        Roles.Add(role);
                        response = Handle(first[0], uri, role, input);
                        if (DuplicateOrganizationInventory && role == "runtime" && first[0] == "GET")
                            foreach (string key in new[] { "folders", "tags" })
                                if (response.Body[key] is JsonArray { Count: > 0 } items)
                                    items.Add(items[0]!.DeepClone());
                    }
                    if (DropSetupImportDeletionReply && role == "setup" && first[0] == "DELETE" &&
                        uri.AbsolutePath.StartsWith("/api/v2/secret-imports/", StringComparison.Ordinal))
                        return;
                    byte[] output = JsonSerializer.SerializeToUtf8Bytes(response.Body);
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {response.Code} Fixture\r\n" +
                        $"Content-Type: application/json\r\nContent-Length: {output.Length}\r\nConnection: close\r\n\r\n"), shutdown.Token);
                    if (LoseResponse && role == "runtime" && (SelectedPath is null || uri.AbsolutePath == SelectedPath ||
                        uri.AbsolutePath.StartsWith(SelectedPath + "/", StringComparison.Ordinal)) &&
                        first[0] != "GET")
                    {
                        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        await release.Task.WaitAsync(shutdown.Token);
                    }
                    await stream.WriteAsync(output, shutdown.Token);
                }
                catch (IOException) { }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
            }
        }
        private (int, JsonObject) Handle(string method, Uri uri, string role, JsonObject b)
        {
            string path = uri.AbsolutePath;
            if (role == "denied") return (403, new());
            if (DenyCleanup && role == "administrative" && method == "DELETE") return (403, new());
            if (role == "runtime" && method != "GET")
            {
                runtimeMutations++;
                if (path == SelectedPath) selectedMutations++;
            }
            if (path.StartsWith("/api/v2/folders", StringComparison.Ordinal)) return Folder(method, uri, role, b);
            if (method == "GET" && path == "/api/v1/projects/project")
            {
                if (role != "observer") return (403, new());
                JsonObject project = Stamp();
                project["id"] = "project"; project["orgId"] = OrganizationId;
                project["name"] = "Project"; project["slug"] = "project"; project["type"] = "secret-manager";
                project["environments"] = new JsonArray(environments.Values
                    .Where(e => e["softDeletedAt"] is null).Select(e => (JsonNode)new JsonObject
                    {
                        ["id"] = e["id"]!.DeepClone(),
                        ["name"] = e["name"]!.DeepClone(),
                        ["slug"] = e["slug"]!.DeepClone()
                    }).ToArray());
                project["deletedEnvironments"] = new JsonArray(environments.Values
                    .Where(e => e["softDeletedAt"] is not null).Select(e => (JsonNode)new JsonObject
                    {
                        ["id"] = e["id"]!.DeepClone(),
                        ["slug"] = e["slug"]!.DeepClone(),
                        ["name"] = WrongDeletedEnvironmentName ? JsonValue.Create("wrong") : e["name"]!.DeepClone(),
                        ["softDeletedAt"] = e["softDeletedAt"]!.DeepClone(),
                        ["deleteAfter"] = e["deleteAfter"]!.DeepClone(),
                        ["deletedBy"] = null
                    }).ToArray());
                if (EnvironmentCleanupMode == "conflicting-live" && project["deletedEnvironments"] is JsonArray { Count: 1 } deleted)
                    project["environments"]!.AsArray().Add(new JsonObject
                    {
                        ["id"] = deleted[0]!["id"]!.DeepClone(),
                        ["name"] = deleted[0]!["name"]!.DeepClone(),
                        ["slug"] = deleted[0]!["slug"]!.DeepClone()
                    });
                if (EnvironmentCleanupMode == "duplicate-deleted" && project["deletedEnvironments"] is JsonArray { Count: 1 } duplicate)
                    duplicate.Add(duplicate[0]!.DeepClone());
                if (EnvironmentCleanupMode == "missing-deleted") project.Remove("deletedEnvironments");
                return (200, Response("project", project));
            }
            if (path.Contains("/environments", StringComparison.Ordinal))
                return EnvironmentState(method, path, b, uri.Query.Contains("hardDelete=true", StringComparison.Ordinal), role);
            if (path.Contains("/tags", StringComparison.Ordinal)) return TagState(method, path, role, b);
            if (path.StartsWith("/api/v2/secret-imports", StringComparison.Ordinal)) return ImportState(method, uri, b, role);
            if (path.StartsWith("/api/v1/secret-validation-rules", StringComparison.Ordinal)) return RuleState(method, uri, b, role);
            if (FolderFault == "seed-denied" && role == "observer" && method == "GET" &&
                path.StartsWith("/api/v4/secrets/", StringComparison.Ordinal)) return (403, new());
            if (path.StartsWith("/api/v4/secrets", StringComparison.Ordinal)) return SecretState(method, uri, b, role);
            return (404, new());
        }
        private static JsonObject Stamp() => new()
        {
            ["id"] = Guid.NewGuid().ToString(),
            ["createdAt"] = "2026-10-12T00:00:00Z",
            ["updatedAt"] = "2026-10-12T00:00:00Z"
        };
        private static string Text(JsonObject b, string key) => b[key]!.GetValue<string>();
        private static JsonObject Response(string key, JsonNode value) => new() { [key] = value.DeepClone() };
        private static JsonObject List(string key, IEnumerable<JsonObject> values) =>
            new() { [key] = new JsonArray(values.Select(v => v.DeepClone()).ToArray()) };
        private static string Query(Uri uri, string key) => uri.Query.TrimStart('?').Split('&')
            .Select(v => v.Split('=', 2)).Where(v => v.Length == 2 && v[0] == key)
            .Select(v => Uri.UnescapeDataString(v[1])).Single();

        private (int, JsonObject) Folder(string method, Uri uri, string role, JsonObject b)
        {
            void InsertForeign(JsonObject original, string path, bool replace = false)
            {
                var foreign = (JsonObject)original.DeepClone();
                if (replace) folders.Remove(Text(original, "id"));
                foreign["id"] = Guid.NewGuid().ToString();
                foreign["path"] = path;
                foreign["name"] = path[(path.LastIndexOf('/') + 1)..];
                folders.Add(Text(foreign, "id"), foreign);
            }

            void RelocateParent(string parent)
            {
                var original = folders.Values.Single(f => Text(f, "path") == parent);
                original["path"] = "/relocated" + parent;
                InsertForeign(original, Text(original, "path") + "/foreign");
                InsertForeign(original, parent);
            }

            string path = uri.AbsolutePath;
            if (method == "POST" && !path.EndsWith("/move", StringComparison.Ordinal))
            {
                JsonObject f = Stamp();
                f["name"] = Text(b, "name"); f["path"] = Text(b, "path") + "/" + Text(b, "name");
                f["envId"] = Text(b, "environment") == "env" ? EnvironmentId : ReplacementEnvironmentId;
                f["projectId"] = Text(b, "projectId");
                f["environment"] = new JsonObject
                {
                    ["envId"] = f["envId"]!.DeepClone(),
                    ["envName"] = Text(b, "environment"),
                    ["envSlug"] = Text(b, "environment")
                };
                f["description"] = b["description"]?.DeepClone();
                folders.Add(Text(f, "id"), f);
                if (role == "setup" && FolderFault == "seed-denied") InsertForeign(f, Text(f, "path") + "/foreign");
                if (role == "runtime" && FolderFault == "relocated") RelocateParent(Text(b, "path"));
                if (role == "runtime" && FolderFault == "wrong-parent") f["parentId"] = Guid.NewGuid().ToString();
                if (role == "runtime" && FolderFault == "direct-only") InsertForeign(f, Text(b, "path") + "/foreign");
                if (FolderFault == "nested" && role == "runtime")
                    InsertForeign(f, Text(f, "path") + "/foreign");
                if (FolderFault == "second-replaced" && folders.Count == 3)
                    InsertForeign(f, Text(f, "path"), replace: true);
                return (200, Response("folder", FolderProjection(f, "change")));
            }
            if (path.EndsWith("/batch", StringComparison.Ordinal))
            {
                var results = new List<JsonObject>();
                foreach (JsonObject change in b["folders"]!.AsArray().Cast<JsonObject>())
                {
                    if (PartialBatch && results.Count == 1) break;
                    if (!folders.TryGetValue(Text(change, "id"), out var f)) return (404, new());
                    f["name"] = change["name"]!.DeepClone();
                    f["path"] = Text(change, "path") + "/" + Text(change, "name");
                    if (change.ContainsKey("description")) f["description"] = change["description"]?.DeepClone();
                    results.Add(FolderProjection(f, "metadata"));
                }
                return (200, List("folders", results));
            }
            if (path.EndsWith("/move", StringComparison.Ordinal))
            {
                JsonObject f = folders[Text(b, "folderId")];
                string oldPath = Text(f, "path");
                f["path"] = Text(b, "destinationPath") + "/" + Text(f, "name");
                if (FolderFault == "relocated") RelocateParent(Text(b, "destinationPath"));
                if (FolderFault == "source-sibling") InsertForeign(f, oldPath + "-foreign");
                if (FolderFault == "nested") InsertForeign(f, Text(f, "path") + "/foreign");
                return (200, new()
                {
                    ["folderId"] = Text(f, "id"),
                    ["sourceEnvironment"] = "env",
                    ["sourcePath"] = oldPath,
                    ["destinationEnvironment"] = Text(b, "destinationEnvironment"),
                    ["destinationPath"] = Text(b, "destinationPath")
                });
            }
            if (path == "/api/v2/folders")
            {
                string parent = Query(uri, "path");
                bool recursive = uri.Query.Contains("recursive=true", StringComparison.Ordinal);
                if (role == "observer" && recursive && runtimeMutations > 0 && FolderFault == "denied-inventory")
                    return (403, new());
                IEnumerable<JsonObject> observed = folders.Values;
                if (recursive && FolderFault == "direct-only") observed = observed.Where(f => Text(f, "name") != "foreign");
                if (role == "observer" && deletedImportDestination is { } deleted)
                    observed = observed.Append(deleted);
                return (200, List("folders", observed.Where(f =>
                    Text(f, "projectId") == Query(uri, "projectId") &&
                    Text(f["environment"]!.AsObject(), "envSlug") == Query(uri, "environment")).Where(f => recursive ?
                    Text(f, "path").StartsWith(parent + "/", StringComparison.Ordinal) :
                    Text(f, "path")[..Text(f, "path").LastIndexOf('/')] == parent)
                    .Select(f => FolderProjection(f, "list"))));
            }
            string selector = path.Split('/').Last();
            JsonObject? found = folders.Values.Where(f => method == "GET" ? Text(f, "id") == selector :
                Text(f, "id") == selector ||
                Text(f["environment"]!.AsObject(), "envSlug") == Text(b, "environment")).SingleOrDefault(f => Text(f, "id") == selector ||
                Text(f, "name") == selector && (method == "GET" ||
                    Text(f, "path") == Text(b, "path") + "/" + selector));
            if (found is null) return (404, new());
            if (method == "PATCH")
            {
                found["name"] = b["name"]!.DeepClone();
                found["path"] = Text(b, "path") + "/" + Text(b, "name");
                if (b.ContainsKey("description")) found["description"] = b["description"]?.DeepClone();
            }
            JsonObject result = Response("folder",
                FolderProjection(found, method == "GET" ? "get" : method == "DELETE" ? "metadata" : "change"));
            if (role == "observer" && method == "GET" && folders.Count == 2 && found["description"] is not null)
            {
                if (FolderFault == "before-name") InsertForeign(found, Text(found, "path"), replace: true);
                if (FolderFault == "before-force") InsertForeign(found, Text(found, "path") + "/foreign");
            }
            if (role == "runtime" && method == "PATCH" && FolderFault == "wrong-path")
                found["path"] = Text(b, "path") + "/foreign";
            if (method == "DELETE")
            {
                if (role == "administrative") AdministrativeFolderDeletes++;
                string ownedPath = Text(found, "path");
                if (RetainImportAndRejectDestinationCleanup && role == "administrative" &&
                    imports.Values.Any(item => Text(item, "secretPath") == ownedPath))
                    return (403, new());
                string environment = Text(found["environment"]!.AsObject(), "envSlug");
                string project = Text(found, "projectId");
                if (role == "administrative" && ObserverStillListsDeletedImportDestination &&
                    ownedPath == setupDeletedImportDestination)
                    deletedImportDestination = found;
                foreach (var f in folders.Values.Where(f => Text(f, "projectId") == project &&
                    Text(f["environment"]!.AsObject(), "envSlug") == environment &&
                    (Text(f, "path") == ownedPath ||
                    Text(f, "path").StartsWith(ownedPath + "/", StringComparison.Ordinal))).ToArray())
                    folders.Remove(Text(f, "id"));
                foreach (var key in secrets.Keys.Where(k => k.Project == project && k.Environment == environment &&
                    (k.Folder == ownedPath || k.Folder.StartsWith(ownedPath + "/", StringComparison.Ordinal))).ToArray()) secrets.Remove(key);
                foreach (var item in imports.Values.Where(item => Text(item, "secretPath") == ownedPath).ToArray())
                    imports.Remove(Text(item, "id"));
                if (role == "runtime")
                {
                    if (ReplaceDeletedFolder) InsertForeign(found, ownedPath);
                    if (FolderFault == "after-delete") InsertForeign(found, ownedPath + "-foreign");
                    if (FolderFault == "wrong-ack") result["folder"]!["id"] = Guid.NewGuid().ToString();
                }
            }
            return (200, result);
        }
        private static JsonObject FolderProjection(JsonObject stored, string shape)
        {
            var result = (JsonObject)stored.DeepClone();
            if (shape == "get") return result;
            result.Remove("projectId");
            result.Remove("environment");
            if (shape == "list") result["relativePath"] = result["path"]!.DeepClone();
            if (shape is "list" or "metadata") result.Remove("path");
            return result;
        }

        private static JsonObject EnvironmentResponse(JsonObject environment, bool mutation)
        {
            var result = Response("environment", environment);
            if (mutation)
            {
                result["message"] = "Synthetic acknowledgement.";
                result["projectId"] = environment["projectId"]!.DeepClone();
            }
            return result;
        }
        private (int, JsonObject) EnvironmentState(string method, string path, JsonObject b, bool hardDelete, string role)
        {
            bool restore = path.EndsWith("/restore", StringComparison.Ordinal);
            string selector = path.Split('/')[restore ? ^2 : ^1];
            if (method == "POST" && !restore)
            {
                JsonObject e = Stamp();
                e["projectId"] = "project"; e["name"] = b["name"]!.DeepClone();
                e["slug"] = b["slug"]!.DeepClone(); e["position"] = b["position"]?.DeepClone() ?? JsonValue.Create(1);
                if (EnvironmentCleanupMode == "rejected-absent") return (403, new());
                environments.Add(Text(e, "id"), e);
                if (EnvironmentCleanupMode == "rejected-visible") return (403, new());
                if (role == "setup") SeededEnvironmentId = Text(e, "id");
                return (200, EnvironmentResponse(e, mutation: true));
            }
            if (method == "DELETE" && hardDelete && role == "administrative")
            {
                AdminEnvironmentDeletes.Add(selector);
                if (EnvironmentCleanupMode is "rejected-visible" or "unverified") return (403, new());
            }
            JsonObject? found = environments.Values.SingleOrDefault(e => Text(e, "id") == selector || Text(e, "slug") == selector);
            if (found is null) return (404, new());
            if (method == "GET" && found["softDeletedAt"] is not null)
                return (InvalidSoftDeletedRead ? 200 : 404, new());
            foreach (string field in new[] { "name", "slug", "position" })
                if (b.ContainsKey(field)) found[field] = b[field]!.DeepClone();
            if (restore)
            {
                found["softDeletedAt"] = null;
                found["deleteAfter"] = null;
                found["position"] = 5;
            }
            JsonObject result;
            if (method == "DELETE")
            {
                if (!hardDelete)
                {
                    found["softDeletedAt"] = "2026-10-12T00:00:00Z";
                    found["deleteAfter"] = "2026-11-12T00:00:00Z";
                }
                result = EnvironmentResponse(found, mutation: true);
                if (hardDelete && !RetainEnvironmentOnHardDelete) environments.Remove(Text(found, "id"));
            }
            else result = EnvironmentResponse(found, mutation: method != "GET");
            if (method == "GET" && role == "observer")
            {
                if (EnvironmentCleanupMode == "unverified") result["environment"]!["name"] = "foreign";
                if (EnvironmentCleanupMode == "fresh-wrong-position" && ++observerLiveEnvironmentReads == 3)
                    result["environment"]!["position"] = 99;
            }
            if (restore && WrongRestorePosition) result["environment"]!["position"] = 6;
            return (200, result);
        }
        private (int, JsonObject) TagState(string method, string path, string role, JsonObject b)
        {
            if (method == "GET" && path.EndsWith("/tags", StringComparison.Ordinal)) return (200, List("tags", tags.Values));
            if (method == "POST")
            {
                JsonObject tag = Stamp(); tag["projectId"] = "project"; tag["slug"] = b["slug"]!.DeepClone();
                tag["color"] = b["color"]!.DeepClone();
                if (TagCleanupMode == "rejected-absent") return (403, new());
                tags.Add(Text(tag, "id"), tag);
                if (TagCleanupMode == "rejected-visible") return (403, new());
                AcknowledgedTagId = Text(tag, "id");
                return (200, Response("tag", tag));
            }
            string selector = path.Split('/').Last();
            if (method == "DELETE" && role == "administrative")
            {
                AdministrativeTagDeletes.Add(selector);
                if (TagCleanupMode is "rejected-visible" or "unverified") return (403, new());
            }
            JsonObject? found = tags.Values.SingleOrDefault(t => Text(t, "id") == selector || Text(t, "slug") == selector);
            if (found is null) return (404, new());
            if (method == "PATCH") { found["slug"] = b["slug"]!.DeepClone(); found["color"] = b["color"]!.DeepClone(); }
            var result = Response("tag", found);
            if (method == "GET")
            {
                result["tag"]!["name"] = found["slug"]!.DeepClone();
                if (TagCleanupMode == "unverified" && role == "observer") result["tag"]!["color"] = "#000000";
            }
            if (method == "DELETE")
            {
                tags.Remove(Text(found, "id"));
                if (TagCleanupMode == "renamed-retained")
                {
                    var replacement = (JsonObject)found.DeepClone();
                    replacement["id"] = Guid.NewGuid().ToString();
                    tags.Add(Text(replacement, "id"), replacement);
                }
            }
            return (200, result);
        }
        private (int, JsonObject) ImportState(string method, Uri uri, JsonObject b, string role)
        {
            string path = uri.AbsolutePath;
            if (path.EndsWith("/secrets", StringComparison.Ordinal))
            {
                string destination = Query(uri, "path");
                var groups = new List<JsonObject>();
                foreach (JsonObject import in imports.Values.Where(i => Text(i, "secretPath") == destination))
                {
                    string source = Text(import, "importPath");
                    string environment = Text(import["importEnv"]!.AsObject(), "slug");
                    string project = Text(import["importEnv"]!.AsObject(), "projectId");
                    string folderId = Text(folders.Values.Single(f => Text(f, "path") == source &&
                        Text(f, "projectId") == project &&
                        Text(f["environment"]!.AsObject(), "envSlug") == environment), "id");
                    JsonObject[] values = secrets.Where(s => s.Key.Project == project &&
                        s.Key.Environment == environment && s.Key.Folder == source).Select(s =>
                        {
                            JsonObject value = Secret(s.Key,
                                (WrongImportedValue ? "wrong" : s.Value.Value, s.Value.Version, s.Value.Id));
                            value.Remove("secretPath");
                            value.Remove("secretValueHidden");
                            return value;
                        }).ToArray();
                    var sourceEnvironment = (JsonObject)import["importEnv"]!.DeepClone();
                    sourceEnvironment.Remove("projectId");
                    groups.Add(new()
                    {
                        ["environment"] = environment,
                        ["secretPath"] = source,
                        ["folderId"] = folderId,
                        ["environmentInfo"] = sourceEnvironment,
                        ["secrets"] = new JsonArray(values.Select(v => (JsonNode)v).ToArray())
                    });
                }
                if (!DuplicateObserverOnly || role == "observer")
                {
                    if (DuplicateImported == "groups" && groups.Count > 1)
                        groups[1] = groups[0].DeepClone().AsObject();
                    if (DuplicateImported == "items")
                        foreach (var group in groups)
                        {
                            var items = group["secrets"]!.AsArray();
                            if (items.Count > 1) items[1] = items[0]!.DeepClone();
                        }
                }
                if (role == "runtime") RuntimeImportedGroups = groups.Count;
                if (role == "observer")
                {
                    ObserverImportedGroups = groups.Count;
                    if (ReverseObserverImportedGroups) groups.Reverse();
                }
                return (200, List("secrets", groups));
            }
            if (method == "GET" && path == "/api/v2/secret-imports")
            {
                var list = List("secretImports", imports.Values
                    .Where(i => Text(i, "secretPath") == Query(uri, "path")).Select(i => ImportProjection(i, "list")));
                if (role == "runtime" && SubstituteSelectedImportListId)
                    list["secretImports"]!.AsArray().Single()!["id"] = Guid.NewGuid().ToString();
                if (role == "observer" && ReportReplacementAfterImportRemoval && removedImport is { } removed &&
                    Text(removed, "secretPath") == Query(uri, "path"))
                {
                    var replacement = ImportProjection(removed, "list");
                    replacement["id"] = Guid.NewGuid().ToString();
                    list["secretImports"]!.AsArray().Add(replacement);
                }
                if (role == "observer" && ObserverImportInventoryFault is not null)
                {
                    var rows = list["secretImports"]!.AsArray();
                    var seed = rows.Single()!;
                    switch (ObserverImportInventoryFault)
                    {
                        case "wrong-source-project": seed["importEnv"]!["projectId"] = "other-project"; break;
                        case "duplicate-scope": rows.Add(seed.DeepClone()); break;
                        case "missing-seed": rows.Clear(); break;
                    }
                }
                list["message"] = "Synthetic acknowledgement.";
                return (200, list);
            }
            if (method == "POST")
            {
                JsonObject item = Stamp();
                string destination = Text(b, "path");
                item["folderId"] = Text(folders.Values.Single(f => Text(f, "path") == destination), "id");
                item["projectId"] = "project"; item["secretPath"] = destination;
                item["environment"] = new JsonObject { ["id"] = EnvironmentId, ["name"] = "Env", ["slug"] = "env" };
                JsonObject source = b["import"]!.AsObject();
                item["importPath"] = source["path"]!.DeepClone();
                item["importEnv"] = new JsonObject
                {
                    ["id"] = EnvironmentId,
                    ["name"] = "Env",
                    ["slug"] = Text(source, "environment"),
                    ["projectId"] = source["sourceProjectId"]?.DeepClone() ?? JsonValue.Create("project")
                };
                item["position"] = imports.Count + 1; item["isReplication"] = b["isReplication"]!.DeepClone();
                imports.Add(Text(item, "id"), item);
                var created = Response("secretImport", ImportProjection(item, "change"));
                created["message"] = "Synthetic acknowledgement.";
                return (200, created);
            }
            string id = path.Split('/').Last();
            if (method == "GET" && role == "runtime")
            {
                SelectedImportReadCount++;
                if (SelectedImportReadCount == 1 && SelectedImportContradiction == "visibility-unknown")
                    return (418, new());
            }
            if (method == "GET" && role == "observer" && ReportExactReadAfterImportRemoval &&
                removedImport is { } retained && Text(retained, "id") == id)
                return (200, Response("secretImport", ImportProjection(retained, "get")));
            if (method == "DELETE" && role == "setup") SetupImportDeletionCount++;
            if (!imports.TryGetValue(id, out JsonObject? found)) return (404, new());
            if (method == "PATCH")
            {
                JsonObject change = b["import"]!.AsObject();
                if (change.ContainsKey("path")) found["importPath"] = change["path"]!.DeepClone();
                if (change.ContainsKey("environment") && !(IgnoreImportEnvironmentChange && role == "runtime"))
                    found["importEnv"]!["slug"] = change["environment"]!.DeepClone();
                if (change.ContainsKey("position")) found["position"] = change["position"]!.DeepClone();
            }
            var projection = ImportProjection(found, method == "GET" ? "get" : "change");
            if (method == "GET" && role == "observer" && SelectedImportContradiction == "seed-replication")
                projection["isReplication"] = !found["isReplication"]!.GetValue<bool>();
            if (method == "GET" && role == "runtime")
            {
                switch (SelectedImportContradiction)
                {
                    case "source-path": projection["importPath"] = "/other-source"; break;
                    case "source-environment": projection["importEnv"]!["slug"] = "other-environment"; break;
                    case "replication": projection["isReplication"] = !found["isReplication"]!.GetValue<bool>(); break;
                }
            }
            var result = Response("secretImport", projection);
            if (method != "GET") result["message"] = "Synthetic acknowledgement.";
            if (method == "DELETE")
            {
                if (RetainImportAndRejectDestinationCleanup && role == "setup") return (500, new());
                if (role == "setup" && ObserverStillListsDeletedImportDestination)
                    setupDeletedImportDestination = Text(found, "secretPath");
                if (ReportReplacementAfterImportRemoval || ReportExactReadAfterImportRemoval) removedImport = found;
                imports.Remove(id);
            }
            return (200, result);
        }
        private static JsonObject ImportProjection(JsonObject stored, string shape)
        {
            var result = (JsonObject)stored.DeepClone();
            if (shape != "get")
            {
                result.Remove("environment");
                result.Remove("projectId");
                result.Remove("secretPath");
            }
            if (shape != "list") result["importEnv"]!.AsObject().Remove("projectId");
            return result;
        }
        private (int, JsonObject) RuleState(string method, Uri uri, JsonObject b, string role)
        {
            string path = uri.AbsolutePath;
            if (method == "GET" && uri.Query.Length != 0)
            {
                var observed = List("secretValidationRules", role == "observer" && RuleCleanupFault == "hidden-from-list"
                    ? [] : rules.Values);
                if (role == "runtime" && SelectedRuleExtraRow is { } extraRow)
                {
                    var extra = rules.Values.Single().DeepClone();
                    if (extraRow != "duplicate") extra["name"] = "other-rule";
                    if (extraRow == "unrelated") extra["id"] = Guid.NewGuid().ToString();
                    observed["secretValidationRules"]!.AsArray().Add(extra);
                }
                if (role == "observer" && RuleCleanupFault == "duplicate-id" && rules.Count != 0)
                    observed["secretValidationRules"]!.AsArray().Add(rules.Values.Single().DeepClone());
                if (role == "observer" && replacementRule is { } replacement)
                    observed["secretValidationRules"]!.AsArray().Add(replacement.DeepClone());
                return (200, observed);
            }
            if (method == "POST")
            {
                JsonObject rule = Stamp();
                rule["type"] = path.Split('/').Last(); rule["projectId"] = "project";
                foreach (var field in b) rule[field.Key] = field.Value?.DeepClone();
                rule["environment"] = b["environment"] is null ? null :
                    new JsonObject { ["id"] = EnvironmentId, ["name"] = "Env", ["slug"] = Text(b, "environment") };
                string createdId = Text(rule, "id");
                AcknowledgedRuleId = createdId;
                var ack = Response("secretValidationRule", rule);
                if (RuleCleanupFault == "wrong-folder") rule["secretPath"] = "/outside-fixture";
                if (RuleCleanupFault == "foreign-name") rule["name"] = "foreign-rule";
                if (RuleCleanupFault is "wrong-constraint" or "unconfirmed-absence")
                    rule["valueConstraints"]!["regexPattern"] = "^different";
                rules.Add(createdId, rule);
                return (201, ack);
            }
            string id = path.Split('/').Last();
            if (method == "DELETE")
            {
                RuleDeletionCount++;
                if (role == "administrative") AdministrativeRuleDeletes.Add(id);
            }
            if (role == "observer" && method == "GET" && RuleCleanupFault == "unconfirmed-absence" &&
                AdministrativeRuleDeletes.Contains(id))
                return (403, new());
            if (!rules.TryGetValue(id, out JsonObject? found)) return (404, new());
            if (method == "PATCH")
                foreach (var field in b)
                {
                    if (field.Key == "environment") found[field.Key] = field.Value is null ? null :
                        new JsonObject { ["id"] = EnvironmentId, ["name"] = "Env", ["slug"] = field.Value.DeepClone() };
                    else if (field.Value is null && field.Key.EndsWith("Constraints", StringComparison.Ordinal)) found.Remove(field.Key);
                    else found[field.Key] = field.Value?.DeepClone();
                }
            var result = Response("secretValidationRule", found);
            if (method == "DELETE")
            {
                if (role == "runtime" && RuleDeletionFault == "uncertain") return (503, new());
                if (role == "runtime" && RuleDeletionFault == "conflict") return (409, new());
                if (role == "runtime" && RuleDeletionFault == "rejected") return (403, new());
                if (role == "runtime" && RuleDeletionFault == "acknowledged-only") return (200, result);
                if (role == "runtime" && ReportReplacementRuleAfterRemoval)
                {
                    replacementRule = found.DeepClone().AsObject();
                    replacementRule["id"] = Guid.NewGuid().ToString();
                }
                rules.Remove(id);
                if (role == "runtime" && RuleDeletionFault == "uncertain-removed") return (503, new());
            }
            return (200, result);
        }
        private static JsonObject Secret((string Project, string Environment, string Folder, string Key) coordinate,
            (string Value, int Version, string Id) value) => new()
            {
                ["id"] = value.Id,
                ["_id"] = value.Id,
                ["secretKey"] = coordinate.Key,
                ["secretValue"] = value.Value,
                ["secretComment"] = "",
                ["secretValueHidden"] = false,
                ["workspace"] = coordinate.Project,
                ["environment"] = coordinate.Environment,
                ["secretPath"] = coordinate.Folder,
                ["createdAt"] = "2026-10-12T00:00:00Z",
                ["updatedAt"] = "2026-10-12T00:00:00Z",
                ["type"] = "shared",
                ["version"] = value.Version
            };
        private (int, JsonObject) SecretState(string method, Uri uri, JsonObject b, string role)
        {
            string key = Uri.UnescapeDataString(uri.AbsolutePath.Split('/').Last());
            if (method == "GET")
            {
                string folder = Query(uri, "secretPath");
                string project = Query(uri, "projectId"), environment = Query(uri, "environment");
                if (uri.AbsolutePath == "/api/v4/secrets")
                {
                    JsonArray Rows(string selectedProject, string selectedEnvironment, string selectedPath) =>
                        new(secrets.Where(s => s.Key.Project == selectedProject &&
                            s.Key.Environment == selectedEnvironment && s.Key.Folder == selectedPath)
                            .Select(s => (JsonNode)new JsonObject
                            {
                                ["id"] = s.Value.Id,
                                ["secretKey"] = s.Key.Key,
                                ["version"] = s.Value.Version,
                                ["workspace"] = selectedProject,
                                ["environment"] = selectedEnvironment,
                                ["secretPath"] = selectedPath,
                                ["type"] = "shared"
                            }).ToArray());
                    var groups = new JsonArray();
                    if (Query(uri, "includeImports") == "true")
                        foreach (JsonObject import in imports.Values.Where(i => Text(i, "secretPath") == folder))
                        {
                            JsonObject source = import["importEnv"]!.AsObject();
                            string sourceEnvironment = Text(source, "slug"), sourcePath = Text(import, "importPath");
                            groups.Add(new JsonObject
                            {
                                ["environment"] = sourceEnvironment,
                                ["secretPath"] = sourcePath,
                                ["secrets"] = Rows(selectedProject: Text(source, "projectId"), selectedEnvironment: sourceEnvironment, selectedPath: sourcePath)
                            });
                        }
                    return (200, new JsonObject { ["secrets"] = Rows(selectedProject: project, selectedEnvironment: environment, selectedPath: folder), ["imports"] = groups });
                }
                if (secrets.TryGetValue((project, environment, folder, key), out var value))
                    return (200, Response("secret", Secret((project, environment, folder, key), value)));
                foreach (JsonObject import in imports.Values.Where(i => Text(i, "secretPath") == folder))
                    if (secrets.TryGetValue((Text(import["importEnv"]!.AsObject(), "projectId"),
                        DeliverFromOldEnvironment ? "env" : Text(import["importEnv"]!.AsObject(), "slug"),
                        Text(import, "importPath"), key), out value))
                    {
                        bool substitute = SelectedImportContradiction == "wrong-version" && !selectedDeliverySubstituted &&
                            SelectedImportReadCount == 1 && role == "runtime";
                        selectedDeliverySubstituted |= substitute;
                        // The wrong selected response carries the source version, not the destination version.
                        int projectedVersion = UseDistinctDestinationVersion && !substitute
                            ? value.Version + 1
                            : value.Version;
                        return (200, Response("secret", Secret((project, environment, folder, key),
                            (WrongImportedValue ? "wrong" : value.Value, projectedVersion, value.Id))));
                    }
                if (SelectedImportContradiction == "delivery-unknown" && !selectedDeliverySubstituted &&
                    SelectedImportReadCount == 1 && role == "runtime")
                {
                    selectedDeliverySubstituted = true;
                    return (418, new());
                }
                return (404, new());
            }
            string selectedFolder = Text(b, "secretPath");
            if (uri.AbsolutePath.EndsWith("/batch", StringComparison.Ordinal))
            {
                foreach (JsonObject item in b["secrets"]!.AsArray().Cast<JsonObject>())
                    secrets.Remove((Text(b, "projectId"), Text(b, "environment"), selectedFolder, Text(item, "secretKey")));
                return (200, List("secrets", b["secrets"]!.AsArray().Cast<JsonObject>().Select(item =>
                    new JsonObject
                    {
                        ["secretKey"] = Text(item, "secretKey"),
                        ["workspace"] = Text(b, "projectId"),
                        ["environment"] = Text(b, "environment"),
                        ["version"] = 1,
                        ["type"] = "shared"
                    })));
            }
            string material = Text(b, "secretValue");
            if (!IgnoreValidation)
                foreach (JsonObject rule in rules.Values.Where(r => Text(r, "secretPath") == selectedFolder &&
                    r["isActive"]?.GetValue<bool>() != false))
                {
                    string? regex = rule["valueConstraints"]?["regexPattern"]?.GetValue<string>();
                    if (regex is not null && !Regex.IsMatch(input: material, pattern: regex)) return (400, new());
                }
            var coordinate = (Text(b, "projectId"), Text(b, "environment"), selectedFolder, key);
            int version = secrets.TryGetValue(coordinate, out var old) ? old.Version + 1 : 1;
            secrets[coordinate] = (material, version, old.Id ?? Guid.NewGuid().ToString());
            return (200, Response("secret", Secret(coordinate, secrets[coordinate])));
        }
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
