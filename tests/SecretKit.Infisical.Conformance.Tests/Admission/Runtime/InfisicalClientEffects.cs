using System.Globalization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalClientEffects
{
    private const string Read = "i.runtime.InfisicalClient.ReadAsync";
    private const string ScopedRead = "i.runtime.InfisicalSecretScope.ReadAsync";
    private const string ScopedGet = "i.runtime.InfisicalSecretScope.GetSecretAsync";
    private const string ScopedTryGet = "i.runtime.InfisicalSecretScope.TryGetSecretAsync";
    private const string Inspect = "i.runtime.InfisicalClient.InspectAsync";
    private const string ScopedInspect = "i.runtime.InfisicalSecretScope.InspectAsync";
    private const string ReadMember = "SecretKit.Infisical.InfisicalSecretClient.ReadAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)";
    private const string ScopedReadMember = "SecretKit.Infisical.InfisicalSecretScope.ReadAsync(System.String,System.Threading.CancellationToken)";
    private const string ScopedGetMember = "SecretKit.Infisical.InfisicalSecretScope.GetSecretAsync(System.String,System.Threading.CancellationToken)";
    private const string ScopedTryGetMember = "SecretKit.Infisical.InfisicalSecretScope.TryGetSecretAsync(System.String,System.Threading.CancellationToken)";
    private const string InspectMember = "SecretKit.Infisical.InfisicalInventoryClient.InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)";
    private const string ScopedInspectMember = "SecretKit.Infisical.InfisicalSecretScope.InspectAsync(System.String,System.Threading.CancellationToken)";

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        foreach (NativeCaseDefinition definition in expected.Where(d =>
            d.Key.Provider == "Infisical" &&
            d.Key.Operation is Read or ScopedRead or ScopedGet or ScopedTryGet or Inspect or ScopedInspect))
            registry.Add(new(definition, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, definition, probe, bounded))));
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        string member = definition.Key.Operation switch
        {
            ScopedRead => ScopedReadMember,
            ScopedGet => ScopedGetMember,
            ScopedTryGet => ScopedTryGetMember,
            Inspect => InspectMember,
            ScopedInspect => ScopedInspectMember,
            _ => ReadMember
        };
        probe.Contract(definition.Member == member &&
            InfisicalStaticFamilies.Case(definition.Key.Case, false), NativeFailure.ContractMismatch);
        if (definition.Key.Operation == Inspect) await InspectAsync(env, definition, probe, token);
        else if (definition.Key.Operation == ScopedInspect) await InspectScopedAsync(env, definition, probe, token);
        else await ReadAsync(env, definition, probe, token);
    }

    private static async ValueTask ReadAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        string operation = definition.Key.Operation;
        bool absent = (operation, definition.Key.Variant) == (ScopedTryGet, "latest.Raw.direct.absent");
        (bool pinned, InfisicalResolution resolution, bool imports) = (operation, definition.Key.Variant) switch
        {
            (ScopedRead, "latest.Raw.direct.scoped-key") or (ScopedGet, "latest.Raw.direct.required-secret") or
            (ScopedTryGet, "latest.Raw.direct.optional-secret" or "latest.Raw.direct.absent") or
            (Read, "latest.Raw.direct") => (false, InfisicalResolution.Raw, false),
            (Read, "latest.Raw.imports") => (false, InfisicalResolution.Raw, true),
            (Read, "latest.ExpandedReferences.direct") => (false, InfisicalResolution.ExpandedReferences, false),
            (Read, "latest.ExpandedReferences.imports") => (false, InfisicalResolution.ExpandedReferences, true),
            (Read, "version.Raw.direct") => (true, InfisicalResolution.Raw, false),
            (Read, "version.Raw.imports") => (true, InfisicalResolution.Raw, true),
            (Read, "version.ExpandedReferences.direct") => (true, InfisicalResolution.ExpandedReferences, false),
            (Read, "version.ExpandedReferences.imports") => (true, InfisicalResolution.ExpandedReferences, true),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        StaticReadInput input = InfisicalStaticFamilies.Input<StaticReadInput>(
            env, "C08-IR-InfisicalClient", definition);
        bool denied = definition.Key.Case == "denied-authority";
        probe.Contract(input.ExpectedState is { Length: 1 } && input.ExpectedState[0].Key == input.Key &&
            (absent ? input.ExpectedState[0] is { Status: SecretStatus.Absent, Value: null, Version: null } :
                input.ExpectedState[0].Status == SecretStatus.Success) &&
            input.ExpectedStatus == (denied ? SecretStatus.Denied : absent ? SecretStatus.Unknown : SecretStatus.Success) &&
            (pinned ? input.Version == 1 && input.LatestValue is not null : input.Version is null) &&
            (imports ? input.ImportSeeds.Any(s => s.Key == input.Key) &&
                !input.Fixture.Seeds.Any(s => s.Key == input.Key) :
                input.ImportSeeds.Length == 0 && input.Fixture.Seeds.Any(s => s.Key == input.Key) != absent),
            NativeFailure.MissingInput);
        if (pinned || resolution == InfisicalResolution.ExpandedReferences)
        {
            StaticSeed[] seeds = imports ? input.ImportSeeds : input.Fixture.Seeds;
            StaticSeed selected = seeds.Single(s => s.Key == input.Key);
            probe.Contract(!pinned || selected.Value != input.LatestValue, NativeFailure.MissingInput);
            if (resolution == InfisicalResolution.ExpandedReferences)
                probe.Contract(selected.Value != input.ExpectedState[0].Value && seeds.Length >= 2, NativeFailure.MissingInput);
        }

        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, definition.Key.Scope);
        await fixture.InitializeAsync(token);
        string sourceFolder = fixture.Folder;
        if (imports)
        {
            (sourceFolder, _) = await fixture.AddFolderAsync(token);
            foreach (StaticSeed seed in input.ImportSeeds)
                await fixture.SeedAsync(seed.Key, seed.Value, sourceFolder, token);
        }
        if (pinned)
        {
            SecretReference updateTarget = fixture.Secret(fixture.Setup, input.Key, sourceFolder);
            var receipt = fixture.Setup.CreateReceipt(updateTarget);
            using SecretMaterial material = SecretMaterial.FromText(input.LatestValue!);
            SecretOutcome<InfisicalStaticChange> updated = await new InfisicalSecretClient(fixture.Setup).UpdateValueAsync(
                updateTarget, material, receipt, token);
            probe.Contract(updated.IsSuccess && updated.Value.Disposition == InfisicalChangeDisposition.Applied,
                NativeFailure.MissingPrerequisite);
            await fixture.ObserveAsync([new(input.Key, SecretStatus.Success, input.LatestValue, 2)], token,
                sourceFolder, recordEffect: false);
        }
        if (imports)
        {
            var target = new SecretReference(fixture.Setup.Authority, new InfisicalImportAddress(
                input.Fixture.ProjectId, input.Fixture.Environment, fixture.Folder, fixture.FolderId));
            var receipt = fixture.Setup.CreateReceipt(target);
            fixture.RequireDestinationRemovalBeforeSource(sourceFolder);
            SecretOutcome<InfisicalImport> created = await new InfisicalImportClient(fixture.Setup).CreateImportAsync(target,
                new(input.Fixture.Environment, sourceFolder), false,
                fixture.Authority(fixture.Setup, NativeIdentityRole.Setup), receipt, token);
            probe.Contract(created.IsSuccess && receipt.Evidence == DispatchEvidence.Applied,
                NativeFailure.MissingPrerequisite);
            var observedTarget = new SecretReference(fixture.Observer.Authority, new InfisicalImportAddress(
                input.Fixture.ProjectId, input.Fixture.Environment, fixture.Folder, fixture.FolderId, created.Value.Id));
            SecretOutcome<InfisicalImport> observed = await new InfisicalImportClient(fixture.Observer).GetImportAsync(observedTarget, token);
            probe.Contract(observed.IsSuccess && observed.Value.SourcePath == sourceFolder &&
                observed.Value.SourceEnvironment == input.Fixture.Environment &&
                observed.Value.FolderId == fixture.FolderId, NativeFailure.ObserverUnavailable);
        }
        InfisicalConnection client = denied ? fixture.Denied : fixture.Runtime;
        var reader = new InfisicalSecretClient(client);
        StaticDispatch<SecretRead> dispatch = await InfisicalStaticFamilies.DispatchAsync<SecretRead>(
            env, definition, probe, Dispatch, token);
        if (!dispatch.Cancelled)
        {
            SecretOutcome<SecretRead> result = dispatch.Outcome!;
            if (result.IsSuccess)
            {
                using SecretRead read = result.Value;
                probe.Contract(input.ExpectedStatus == SecretStatus.Success &&
                    read.Material.Reveal() == input.ExpectedState[0].Value &&
                    (!pinned || read.Observation.Version == input.Version!.Value.ToString(CultureInfo.InvariantCulture)),
                    NativeFailure.ContractMismatch);
            }
            else probe.Contract(result.Status == input.ExpectedStatus &&
                (!absent || denied || AbsenceWitness.Concealed(result)), NativeFailure.ContractMismatch);
        }
        // Independent source and destination reads distinguish import delivery from a local shadow.
        await fixture.ObserveAsync(input.ExpectedState, token, sourceFolder, input.Version, resolution);
        await fixture.ObserveAsync(input.ExpectedState, token, version: input.Version,
            resolution: resolution, imports: imports, denied: denied);

        async ValueTask<SecretOutcome<SecretRead>> Dispatch(CancellationToken ct)
        {
            if (operation == Read)
                return await reader.ReadAsync(fixture.Secret(client, input.Key, version: input.Version,
                    resolution: resolution, imports: imports), ct);
            var scope = new InfisicalSecretScope(reader, new InfisicalInventoryClient(client),
                input.Fixture.ProjectId, input.Fixture.Environment, fixture.Folder);
            if (operation == ScopedRead) return await scope.ReadAsync(input.Key, ct);
            try
            {
                SecretRead? result = operation == ScopedGet ? await scope.GetSecretAsync(input.Key, ct) :
                    await scope.TryGetSecretAsync(input.Key, ct);
                return result is null ? SecretOutcome<SecretRead>.Failure(SecretStatus.Absent) :
                    SecretOutcome<SecretRead>.Success(result);
            }
            catch (SecretUnavailableException error)
            {
                return SecretOutcome<SecretRead>.Failure(error.Status, error.RetryAfter, error.FailureReason);
            }
        }
    }

    private static async ValueTask InspectScopedAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        bool incomplete = definition.Key.Variant switch
        {
            "direct-folder.metadata.selected-key" => false,
            "direct-folder.metadata.incomplete-missing-unknown" => true,
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        var input = InfisicalStaticFamilies.Input<ScopedInspectionInput>(env, "C08-IR-InfisicalClient", definition);
        probe.Contract(input.Fixture.Seeds.Length == (incomplete ? 2 : 1) &&
            input.Fixture.Seeds.Count(seed => seed.Key == input.Key) == 1, NativeFailure.MissingInput);
        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, definition.Key.Scope);
        await fixture.InitializeAsync(token);
        bool denied = definition.Key.Case == "denied-authority";
        var client = denied ? fixture.Denied : fixture.Runtime;
        var inventory = new ScopedInventoryWitness(new InfisicalInventoryClient(client), incomplete);
        var scope = new InfisicalSecretScope(new InfisicalSecretClient(client), inventory,
            input.Fixture.ProjectId, input.Fixture.Environment, fixture.Folder);
        var dispatch = await InfisicalStaticFamilies.DispatchAsync(env, definition, probe,
            ct => scope.InspectAsync(input.Key, ct), token);
        if (!dispatch.Cancelled)
        {
            var selected = dispatch.Outcome!;
            if (!denied && incomplete && inventory.Observed is { IsComplete: false } partial &&
                partial.Items.Any(item => Matches(item, client, fixture, input.Key)))
            {
                probe.Contract(selected.IsSuccess && Matches(selected.Value, client, fixture, input.Key),
                    NativeFailure.ContractMismatch);
                probe.Contract(false, NativeFailure.MissingPrerequisite);
            }
            probe.Contract(denied
                ? selected.Status == SecretStatus.Denied
                : incomplete
                    ? AbsenceWitness.Concealed(selected) && inventory.Observed is { IsComplete: false }
                    : selected.IsSuccess && inventory.Observed is { IsComplete: true } &&
                        Matches(selected.Value, client, fixture, input.Key), NativeFailure.ContractMismatch);
        }

        var observer = fixture.Observer;
        var observerScope = new InfisicalInventoryScope(observer.Authority, input.Fixture.ProjectId,
            input.Fixture.Environment, fixture.Folder);
        var observed = await new InfisicalInventoryClient(observer).InspectAsync(observerScope, token);
        if (!observed.IsSuccess || !observed.Value.IsComplete) probe.Effect(NativeObservation.Unavailable);
        probe.Effect(observed.Value.Items.Count == input.Fixture.Seeds.Length &&
            input.Fixture.Seeds.All(seed => observed.Value.Items.Count(item => Matches(item, observer, fixture, seed.Key)) == 1)
                ? NativeObservation.Matched : NativeObservation.Mismatched);

        static bool Matches(SecretObservation item, InfisicalConnection owner, StaticOwnedFixture fixture, string key) =>
            item.Reference.BelongsTo(owner.Authority) && item.Reference.Address is InfisicalSecretAddress address &&
            address.ProjectId == fixture.Input.ProjectId && address.Environment == fixture.Input.Environment &&
            address.Folder == fixture.Folder && address.Key == key && item.Version == "1";
    }

    private sealed class ScopedInventoryWitness(InfisicalInventoryClient inventory, bool incomplete) : ISecretInventory
    {
        internal SecretInventory? Observed { get; private set; }

        public async ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
            SecretInventoryScope scope, CancellationToken cancellationToken = default)
        {
            if (scope is not InfisicalInventoryScope selection || !selection.BelongsTo(inventory.Authority))
                return SecretOutcome<SecretInventory>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
            var result = await inventory.InspectAsync(incomplete
                ? new InfisicalInventoryScope(inventory.Authority, selection.ProjectId, selection.Environment, selection.Folder, 1)
                : selection, cancellationToken);
            if (result.IsSuccess) Observed = result.Value;
            return result;
        }
    }

    private sealed record ScopedInspectionInput(StaticFixtureInput Fixture, string Key)
    {
        public override string ToString() => "[ScopedInspectionInput]";
    }

    private static async ValueTask InspectAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        bool budget = definition.Key.Variant switch
        {
            "direct-folder.metadata.complete" => false,
            "direct-folder.metadata.item-budget" => true,
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        StaticInventoryInput input = InfisicalStaticFamilies.Input<StaticInventoryInput>(
            env, "C08-IR-InfisicalClient", definition);
        bool denied = definition.Key.Case == "denied-authority";
        probe.Contract(input.ExpectedState is { Length: > 0 } &&
            input.Fixture.Seeds.Length == input.ExpectedState.Length &&
            input.Fixture.Seeds.Select(s => s.Key).Order(StringComparer.Ordinal).SequenceEqual(
                input.ExpectedState.Select(s => s.Key).Order(StringComparer.Ordinal)) &&
            input.ExpectedState.All(s => s.Status == SecretStatus.Success) &&
            input.ExpectedStatus == (denied ? SecretStatus.Denied : SecretStatus.Success) &&
            input.ExpectedComplete == !budget && input.MaximumItems is > 0 and <= 10000 &&
            (budget ? input.MaximumItems < input.ExpectedState.Length : input.MaximumItems >= input.ExpectedState.Length) &&
            input.ExpectedKeys.Length == (budget ? input.MaximumItems : input.ExpectedState.Length),
            NativeFailure.MissingInput);
        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, definition.Key.Scope);
        await fixture.InitializeAsync(token);
        var expected = input.ExpectedState.ToDictionary(state => state.Key, StringComparer.Ordinal);
        InfisicalConnection client = denied ? fixture.Denied : fixture.Runtime;
        var scope = new InfisicalInventoryScope(client.Authority, input.Fixture.ProjectId,
            input.Fixture.Environment, fixture.Folder, input.MaximumItems);
        StaticDispatch<SecretInventory> dispatch = await InfisicalStaticFamilies.DispatchAsync(env,
            definition, probe, ct => new InfisicalInventoryClient(client).InspectAsync(scope, ct), token);
        if (!dispatch.Cancelled)
        {
            SecretOutcome<SecretInventory> result = dispatch.Outcome!;
            probe.Contract(result.Status == input.ExpectedStatus, NativeFailure.ContractMismatch);
            if (result.IsSuccess)
                probe.Contract(result.Value.IsComplete == input.ExpectedComplete &&
                    Keys(result.Value).SequenceEqual(input.ExpectedKeys.Order(StringComparer.Ordinal)) &&
                    result.Value.Items.All(s => Matches(s, client)), NativeFailure.ContractMismatch);
        }
        var observerScope = new InfisicalInventoryScope(fixture.Observer.Authority, input.Fixture.ProjectId,
            input.Fixture.Environment, fixture.Folder);
        SecretOutcome<SecretInventory> observed = await new InfisicalInventoryClient(fixture.Observer).InspectAsync(observerScope, token);
        if (!observed.IsSuccess) probe.Effect(NativeObservation.Unavailable);
        probe.Effect(observed.Value.IsComplete && observed.Value.Items.All(s => Matches(s, fixture.Observer)) &&
            Keys(observed.Value).SequenceEqual(
            input.ExpectedState.Select(s => s.Key).Order(StringComparer.Ordinal)) ?
            NativeObservation.Matched : NativeObservation.Mismatched);
        await fixture.ObserveAsync(input.ExpectedState, token, denied: denied);

        bool Matches(SecretObservation observation, InfisicalConnection owner) =>
            observation.Reference.BelongsTo(owner.Authority) &&
            observation.Reference.Address is InfisicalSecretAddress address &&
            address.ProjectId == input.Fixture.ProjectId && address.Environment == input.Fixture.Environment &&
            address.Folder == fixture.Folder && expected.TryGetValue(address.Key, out var state) &&
            (state.Version is null || observation.Version == state.Version.Value.ToString(CultureInfo.InvariantCulture));
    }

    private static IEnumerable<string> Keys(SecretInventory inventory) => inventory.Items
        .Select(s => s.Reference.Address is InfisicalSecretAddress address ? address.Key : "")
        .Order(StringComparer.Ordinal);

    internal sealed record StaticReadInput(StaticFixtureInput Fixture, string Key, int? Version,
        string? LatestValue, StaticSeed[] ImportSeeds, SecretStatus ExpectedStatus,
        StaticExpectedSecret[] ExpectedState)
    {
        public override string ToString() => "[StaticReadInput]";
    }

    internal sealed record StaticInventoryInput(StaticFixtureInput Fixture, int MaximumItems,
        SecretStatus ExpectedStatus, bool ExpectedComplete, string[] ExpectedKeys,
        StaticExpectedSecret[] ExpectedState)
    {
        public override string ToString() => "[StaticInventoryInput]";
    }
}
