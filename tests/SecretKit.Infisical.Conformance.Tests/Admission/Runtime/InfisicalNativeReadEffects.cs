using System.Globalization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalNativeReadEffects
{
    private const string Operation = "i.runtime.InfisicalClient.ReadNativeAsync";
    private const string Member = "SecretKit.Infisical.InfisicalSecretClient.ReadNativeAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)";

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
        var key = definition.Key;
        bool pinned = key.Variant == "version.Raw.direct";
        bool denied = key.Case == "denied-authority";
        bool missing = key.Case == "missing-provenance";
        bool recreate = key.Case == "resource-recreation";
        probe.Contract(definition.Member == Member && (pinned || key.Variant == "latest.Raw.direct") &&
            (recreate || missing || InfisicalStaticFamilies.Case(key.Case, false)), NativeFailure.ContractMismatch);

        var input = InfisicalStaticFamilies.Input<NativeReadInput>(env, "C08-IR-InfisicalClient", definition);
        var seeds = input.Fixture.Seeds?.Where(s => s.Key == input.Key).ToArray();
        if (seeds is not [{ Value: { } originalValue }])
            throw new NativeCaseFailureException("missing-input");
        probe.Contract(pinned ? input.LatestValue is not null && input.LatestValue != originalValue : input.LatestValue is null,
            NativeFailure.MissingInput);
        int? version = pinned ? 1 : null;
        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, key.Scope);
        await fixture.InitializeAsync(token);
        if (pinned) await AdvanceVersionAsync(fixture, input, probe, token);

        var client = denied ? fixture.Denied : fixture.Runtime;
        var reader = new InfisicalSecretClient(client);
        var target = fixture.Secret(client, input.Key, version: version);
        var dispatch = await InfisicalStaticFamilies.DispatchAsync(env, definition, probe,
            ct => reader.ReadNativeAsync(target, ct), token);
        var selected = dispatch.Outcome;
        using var read = selected is { IsSuccess: true } ? selected.Value : null;
        if (!dispatch.Cancelled)
        {
            if (denied) probe.Contract(selected?.Status == SecretStatus.Denied, NativeFailure.ContractMismatch);
            else if (missing)
            {
                if (read is not null)
                    probe.Contract(false, Matches(read, target, originalValue, 1)
                        ? NativeFailure.MissingPrerequisite : NativeFailure.ContractMismatch);
                probe.Contract(selected is { Status: SecretStatus.Unknown, Reason: SecretFailureReason.InvalidResponse },
                    NativeFailure.ContractMismatch);
                // Differentiates revision refusal from a generally unreadable payload or wrong selected scope.
                var contrast = await reader.ReadAsync(target, token);
                using var ordinary = contrast.IsSuccess ? contrast.Value : null;
                probe.Contract(ordinary is not null && ReferenceEquals(ordinary.Observation.Reference, target) &&
                    ordinary.Observation.Version == "1" && ordinary.Material.Reveal() == originalValue,
                    NativeFailure.MissingPrerequisite);
            }
            else probe.Contract(read is not null && Matches(read, target, originalValue, 1), NativeFailure.ContractMismatch);
        }

        var original = await ObserveRevisionAsync(fixture, input.Key, version, originalValue, probe, token);
        if (read is not null) probe.Effect(read.Revision == original ? NativeObservation.Matched : NativeObservation.Mismatched);
        if (recreate)
        {
            await RecreateAsync(fixture, input.Key, originalValue, probe, token);
            var replacement = await reader.ReadNativeAsync(target, token);
            using var fresh = replacement.IsSuccess ? replacement.Value : null;
            probe.Contract(fresh is not null && Matches(fresh, target, originalValue, 1), NativeFailure.ContractMismatch);
            var witnessed = await ObserveRevisionAsync(fixture, input.Key, version, originalValue, probe, token);
            // Same coordinates, value and version; only a new resource identity distinguishes these revisions.
            probe.Effect(fresh!.Revision == witnessed && witnessed != original ?
                NativeObservation.Matched : NativeObservation.Mismatched);
        }

        probe.Effect(NativeObservation.Matched);
    }

    private static bool Matches(InfisicalSecretRead read, SecretReference requested, string value, int version) =>
        ReferenceEquals(read.Observation.Reference, requested) &&
        read.Observation.Version == version.ToString(CultureInfo.InvariantCulture) &&
        read.Revision.Version == version && read.Material.Reveal() == value;

    private static async ValueTask<InfisicalSecretRevision> ObserveRevisionAsync(StaticOwnedFixture fixture,
        string key, int? version, string value, NativeCaseProbe probe, CancellationToken token, int expectedVersion = 1)
    {
        var target = fixture.Secret(fixture.Observer, key, version: version);
        var observed = await new InfisicalSecretClient(fixture.Observer).ReadNativeAsync(target, token);
        if (!observed.IsSuccess) probe.Effect(NativeObservation.Unavailable);
        using var read = observed.Value;
        if (!Matches(read, target, value, expectedVersion)) probe.Effect(NativeObservation.Mismatched);
        return read.Revision;
    }

    private static async ValueTask AdvanceVersionAsync(StaticOwnedFixture fixture, NativeReadInput input,
        NativeCaseProbe probe, CancellationToken token)
    {
        var target = fixture.Secret(fixture.Setup, input.Key);
        var receipt = fixture.Setup.CreateReceipt(target);
        using var material = SecretMaterial.FromText(input.LatestValue!);
        var updated = await new InfisicalSecretClient(fixture.Setup).UpdateValueAsync(target, material, receipt, token);
        probe.Contract(updated.IsSuccess && updated.Value.Disposition == InfisicalChangeDisposition.Applied &&
            receipt.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
        await ObserveRevisionAsync(fixture, input.Key, null, input.LatestValue!, probe, token, expectedVersion: 2);
    }

    private static async ValueTask RecreateAsync(StaticOwnedFixture fixture, string key, string value,
        NativeCaseProbe probe, CancellationToken token)
    {
        var setup = fixture.Setup;
        var bulk = new SecretReference(setup.Authority, new InfisicalBulkAddress(
            fixture.Input.ProjectId, fixture.Input.Environment, fixture.Folder, fixture.FolderId));
        InfisicalBulkSecret[] items = [new(key)];
        var receipt = new InfisicalBulkReceipt(setup, bulk, items, InfisicalBulkOperation.Delete);
        var deleted = await new InfisicalSecretClient(setup).DeleteSecretsAsync(bulk, items,
            fixture.Authority(setup, NativeIdentityRole.Setup), receipt, token);
        probe.Contract(deleted.IsSuccess && deleted.Value.AllApplied && receipt.Evidence == DispatchEvidence.Applied,
            NativeFailure.MissingPrerequisite);
        await fixture.ObserveAsync([new(key, SecretStatus.Absent, null, null)], token, recordEffect: false);
        await fixture.SeedAsync(key, value, fixture.Folder, token);
    }

    private sealed record NativeReadInput(StaticFixtureInput Fixture, string Key, string? LatestValue)
    {
        public override string ToString() => "[NativeReadInput]";
    }
}
