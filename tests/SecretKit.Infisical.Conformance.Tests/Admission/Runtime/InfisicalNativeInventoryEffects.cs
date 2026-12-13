using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalNativeInventoryEffects
{
    private const string Operation = "i.runtime.InfisicalClient.InspectNativeAsync";
    private const string Member = "SecretKit.Infisical.InfisicalInventoryClient.InspectNativeAsync(SecretKit.Infisical.InfisicalInventorySelection,System.Threading.CancellationToken)";

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        foreach (var definition in expected.Where(d => d.Key.Provider == "Infisical" && d.Key.Operation == Operation))
            registry.Add(new(definition, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, definition, probe, bounded))));
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        string variant = definition.Key.Variant;
        bool recursive = variant == "recursive.returned-ancestry";
        bool imports = variant == "imports.unresolved-provenance";
        bool limited = variant == "aggregate-budgets.partial-coverage";
        bool denied = definition.Key.Case == "denied-authority";
        probe.Contract(definition.Member == Member && (recursive || imports || limited || variant == "direct-folder.value-free") &&
            InfisicalStaticFamilies.Case(definition.Key.Case, false), NativeFailure.ContractMismatch);

        var input = InfisicalStaticFamilies.Input<InventoryInput>(env, "C08-IR-InfisicalClient", definition);
        var additional = input.AdditionalSeed;
        probe.Contract(input.Fixture is { Seeds: { Length: > 0 } } &&
            input.Fixture.Seeds.All(seed => seed is { Value: not null }) &&
            (!limited || input.Fixture.Seeds.Length > 1) &&
            (recursive || imports ? additional is { Value: not null } &&
                !string.IsNullOrWhiteSpace(additional.Key) : additional is null), NativeFailure.MissingInput);

        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, definition.Key.Scope);
        await fixture.InitializeAsync(token, observerOnly: true);
        string? additionalFolder = null;
        if (additional is { Value: { } additionalValue })
        {
            (additionalFolder, _) = await fixture.AddFolderAsync(token, childOfRoot: recursive);
            await fixture.SeedAsync(additional.Key, additionalValue, additionalFolder, token, observerOnly: true);
            if (imports) await EstablishImportAsync(fixture, additionalFolder, probe, token);
        }

        var client = denied ? fixture.Denied : fixture.Runtime;
        var selection = Selection(client, limited ? 1 : 256);
        var dispatch = await InfisicalStaticFamilies.DispatchAsync(env, definition, probe,
            ct => new InfisicalInventoryClient(client).InspectNativeAsync(selection, ct), token);
        InfisicalInventory? selected = null;
        if (!dispatch.Cancelled)
        {
            var outcome = dispatch.Outcome!;
            probe.Contract(outcome.Error?.Category == (denied ? SecretErrorCategory.Denied : null), NativeFailure.ContractMismatch);
            if (outcome.IsSuccess)
            {
                selected = outcome.Value;
                probe.Contract(ReferenceEquals(selected.Selection, selection) &&
                    (limited ? selected.IncompleteReasons.SequenceEqual([InfisicalInventoryIncompleteReason.ItemLimit]) &&
                        selected.Entries.Count == 1 : selected.IsComplete), NativeFailure.ContractMismatch);
            }
        }

        var expected = new Dictionary<(string Folder, string Key), InfisicalSecretRevision>();
        foreach (var seed in input.Fixture.Seeds)
            expected.Add((fixture.Folder, seed.Key), await ObserveReadAsync(fixture, fixture.Folder, seed, probe, token));
        if (additionalFolder is not null && additional is not null)
        {
            var revision = await ObserveReadAsync(fixture, additionalFolder, additional, probe, token);
            if (recursive) expected.Add((additionalFolder, additional.Key), revision);
        }

        var observerSelection = Selection(fixture.Observer, 256);
        var observed = await new InfisicalInventoryClient(fixture.Observer).InspectNativeAsync(observerSelection, token);
        if (!observed.IsSuccess || !observed.Value.IsComplete) probe.Effect(NativeObservation.Unavailable);
        if (!Matches(observed.Value, fixture.Observer, partial: false) ||
            selected is not null && !Matches(selected, client, partial: limited))
            probe.Effect(NativeObservation.Mismatched);
        probe.Effect(NativeObservation.Matched);

        InfisicalInventorySelection Selection(InfisicalConnection owner, int maximumItems) =>
            new(owner.Authority, fixture.Input.ProjectId, fixture.Input.Environment, fixture.Folder,
                recursive ? InfisicalInventoryTraversal.Recursive : InfisicalInventoryTraversal.Direct,
                recursive ? fixture.Input.EnvironmentId : null, imports, maximumItems);

        bool Matches(InfisicalInventory inventory, InfisicalConnection owner, bool partial)
        {
            var direct = inventory.Entries.Where(e => e.Origin == InfisicalInventoryOrigin.Direct).ToArray();
            if (direct.Length != (partial ? 1 : expected.Count) ||
                direct.Select(e => (e.Folder, e.Key)).Distinct().Count() != direct.Length ||
                !direct.All(e => expected.TryGetValue((e.Folder, e.Key), out var revision) &&
                    e.Revision == revision && e.Version == "1" && e.Reference is { } reference &&
                    reference.BelongsTo(owner.Authority) && reference.Address is InfisicalSecretAddress address &&
                    address.ProjectId == fixture.Input.ProjectId && address.Environment == fixture.Input.Environment &&
                    address.Folder == e.Folder && address.Key == e.Key && address.Version is null &&
                    address.Resolution == InfisicalResolution.Raw && !address.IncludeImports)) return false;
            if (!imports) return inventory.ImportGroups.Count == 0 && inventory.Entries.Count == direct.Length;
            return inventory.Entries.Count == direct.Length + 1 &&
                inventory.ImportGroups is [{ Order: 0, IsProvenanceEstablished: true } group] &&
                group.DestinationPath == fixture.Folder && group.SourceEnvironment == fixture.Input.Environment &&
                group.SourcePath == additionalFolder &&
                group.Entries is [{ Origin: InfisicalInventoryOrigin.Imported, Reference: null, Revision: null } candidate] &&
                candidate.Key == additional!.Key && candidate.Version == "1" && candidate.Folder == fixture.Folder &&
                candidate.SourceEnvironment == group.SourceEnvironment && candidate.SourcePath == group.SourcePath &&
                inventory.Entries.Contains(candidate);
        }
    }

    private static async ValueTask<InfisicalSecretRevision> ObserveReadAsync(StaticOwnedFixture fixture,
        string folder, StaticSeed seed, NativeCaseProbe probe, CancellationToken token)
    {
        var target = fixture.Secret(fixture.Observer, seed.Key, folder);
        var outcome = await new InfisicalSecretClient(fixture.Observer).ReadNativeAsync(target, token);
        if (!outcome.IsSuccess) probe.Effect(NativeObservation.Unavailable);
        using var read = outcome.Value;
        if (!ReferenceEquals(read.Observation.Reference, target) ||
            read.Revision.Version != 1 || read.Material.Reveal() != seed.Value) probe.Effect(NativeObservation.Mismatched);
        return read.Revision;
    }

    private static async ValueTask EstablishImportAsync(StaticOwnedFixture fixture,
        string sourceFolder, NativeCaseProbe probe, CancellationToken token)
    {
        var target = new SecretReference(fixture.Setup.Authority, new InfisicalImportAddress(
            fixture.Input.ProjectId, fixture.Input.Environment, fixture.Folder, fixture.FolderId));
        var receipt = fixture.Setup.CreateReceipt(target);
        fixture.RequireDestinationRemovalBeforeSource(sourceFolder);
        var created = await new InfisicalImportClient(fixture.Setup).CreateImportAsync(target,
            new(fixture.Input.Environment, sourceFolder), false,
            fixture.Authority(fixture.Setup, NativeIdentityRole.Setup), receipt, token);
        probe.Contract(created.IsSuccess && receipt.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
        var observerTarget = new SecretReference(fixture.Observer.Authority, new InfisicalImportAddress(
            fixture.Input.ProjectId, fixture.Input.Environment, fixture.Folder, fixture.FolderId, created.Value.Id));
        var observed = await new InfisicalImportClient(fixture.Observer).GetImportAsync(observerTarget, token);
        probe.Contract(observed.IsSuccess && observed.Value.Id == created.Value.Id &&
            observed.Value.FolderId == fixture.FolderId && observed.Value.SourcePath == sourceFolder &&
            observed.Value.SourceEnvironment == fixture.Input.Environment, NativeFailure.ObserverUnavailable);
    }

    private sealed record InventoryInput(StaticFixtureInput Fixture, StaticSeed? AdditionalSeed)
    {
        public override string ToString() => "[InventoryInput]";
    }
}
