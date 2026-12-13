using System.Globalization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class ImportEffectObservationEffects
{
    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected) =>
        InfisicalImportPolicyFamilies.Add(registry, env, expected,
            "i.runtime.InfisicalClient.ObserveImportEffectsAsync",
            "SecretKit.Infisical.InfisicalImportClient.ObserveImportEffectsAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalSecretClient,SecretKit.Core.SecretReference,System.Threading.CancellationToken)",
            ["selector.exact", "import-visible.delivery-success", "import-visible.delivery-denied",
                "import-absent", "destination-state.Unknown"], false,
            (d, p, t) => ExecuteAsync(env, d, p, t));

    internal sealed record EffectInput(ImportsEffects.ImportInput Fixture, bool RemoveImport, bool DeliveryDenied)
    {
        public override string ToString() => "[EffectInput]";
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition d,
        NativeCaseProbe p, CancellationToken token)
    {
        var i = InfisicalStaticFamilies.Input<EffectInput>(env, "C08-IR-ImportEffectObservation", d);
        if (i.Fixture is null || i.Fixture.Source is null || i.Fixture.Destination is null ||
            i.Fixture.Replacement is null || i.Fixture.Source.Seeds is null || i.Fixture.Destination.Seeds is null)
            throw new NativeCaseFailureException("missing-input");
        p.Contract(i.Fixture.Source.Seeds is { Length: > 0 } && i.Fixture.Destination.Seeds.Length == 0 &&
            !i.Fixture.TwoGroups && i.Fixture.Source.ProjectId == i.Fixture.Destination.ProjectId &&
            i.Fixture.Replacement.ProjectId == i.Fixture.Source.ProjectId, NativeFailure.MissingInput);
        p.Contract(d.Key.Variant != "import-absent" || i.RemoveImport, NativeFailure.MissingInput);
        p.Contract(d.Key.Variant != "import-visible.delivery-denied" || i.DeliveryDenied && !i.RemoveImport,
            NativeFailure.MissingInput);
        p.Contract(d.Key.Variant != "import-visible.delivery-success" || !i.DeliveryDenied && !i.RemoveImport,
            NativeFailure.MissingInput);
        await using var f = new ImportsEffects.OwnedImports(env, i.Fixture, p, d.Key.Scope);
        await f.InitializeAsync(true, token);
        var inventory = await new InfisicalImportClient(f.Destination.Observer).ListImportsAsync(
            f.Target(f.Destination.Observer), maximumItems: 1, cancellationToken: token);
        p.Contract(inventory.IsSuccess && inventory.Value.IsComplete && inventory.Value.Items.Count == 1 &&
            inventory.Value.Items[0].Id == f.ImportId &&
            ImportsEffects.MatchesInventoryConfiguration(inventory.Value.Items[0], f.Source, i.Fixture.Replication),
            NativeFailure.ObserverUnavailable);
        if (i.RemoveImport)
        {
            var target = f.Target(f.Destination.Setup, f.ImportId);
            var receipt = f.Destination.Setup.CreateReceipt(target);
            var removed = await new InfisicalImportClient(f.Destination.Setup).DeleteImportAsync(target,
                f.Destination.Authority(f.Destination.Setup, NativeIdentityRole.Setup), receipt, token);
            p.Contract(removed.IsSuccess && receipt.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
            var absence = await new InfisicalImportClient(f.Destination.Observer).GetImportAsync(f.Target(f.Destination.Observer, f.ImportId), token);
            var remaining = await new InfisicalImportClient(f.Destination.Observer).ListImportsAsync(f.Target(f.Destination.Observer),
                maximumItems: 1, cancellationToken: token);
            // The owned folder contained only the deleted seed; another row is not evidence of an empty destination.
            p.Contract(AbsenceWitness.HoldsForEmptyInventory(absence, remaining), NativeFailure.ObserverUnavailable);
        }
        InfisicalConnection c = InfisicalImportPolicyFamilies.Denied(d) ? f.Destination.Denied : f.Destination.Runtime;
        InfisicalConnection intended = i.DeliveryDenied ? f.Destination.Denied : f.Destination.Runtime;
        var selected = f.Target(c, f.ImportId);
        var seed = i.Fixture.Source.Seeds[0];
        var intendedSecret = f.Destination.Secret(intended, seed.Key, imports: true);
        var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p,
            "/api/v2/secret-imports/" + f.ImportId, "GET",
            ct => new InfisicalImportClient(c).ObserveImportEffectsAsync(selected, new InfisicalSecretClient(intended), intendedSecret, ct), token);
        int? deliveredVersion = null;
        if (!dispatch.Cancelled)
        {
            p.Contract(dispatch.Outcome!.IsSuccess, NativeFailure.ContractMismatch);
            var observed = dispatch.Outcome.Value;
            // Only the observer can prove absence. Unrelated uncertainty cannot stand in for a concealed 404.
            static bool MatchesSelection(SecretError? error, SecretErrorCategory? expected) =>
                expected == SecretErrorCategory.Unknown
                    ? error?.Code == SecretErrorCode.NotFoundOrInaccessible
                    : error?.Category == expected;
            SecretErrorCategory? visibility = InfisicalImportPolicyFamilies.Denied(d) ? SecretErrorCategory.Denied :
                i.RemoveImport ? SecretErrorCategory.Unknown : null;
            SecretErrorCategory? delivery = i.DeliveryDenied ? SecretErrorCategory.Denied :
                i.RemoveImport ? SecretErrorCategory.Unknown : null;
            p.Contract(MatchesSelection(observed.VisibilityError, visibility) && MatchesSelection(observed.DeliveryError, delivery) &&
                observed.ImportCreated == (visibility == null ?
                    InfisicalEffectEvidence.Observed : InfisicalEffectEvidence.Unknown) &&
                observed.FreshIntendedReadSucceeded == (delivery == null) &&
                (delivery == null ? observed.DeliveredAt is not null && observed.DeliveredVersion is not null :
                    observed.DeliveredAt is null && observed.DeliveredVersion is null), NativeFailure.ContractMismatch);
            if (visibility == null)
                p.Contract(observed.Import is { } import && ImportsEffects.MatchesConfiguration(import, f.Source, i.Fixture.Replication),
                    NativeFailure.ContractMismatch);
            if (delivery == null)
            {
                p.Contract(int.TryParse(observed.DeliveredVersion, NumberStyles.None, CultureInfo.InvariantCulture,
                    out int version) && version > 0, NativeFailure.ContractMismatch);
                deliveredVersion = version;
            }
        }
        await f.Source.ObserveAsync([new(seed.Key, null, seed.Value, null)], token);
        // Compare the selected delivery with fresh destination reads, not a historical read or the source version.
        await f.Destination.ObserveAsync([new(seed.Key, i.RemoveImport ? SecretErrorCategory.Absent : null,
            i.RemoveImport ? null : seed.Value, deliveredVersion)], token, imports: true, denied: i.DeliveryDenied);
        // Actual source and fresh delivery are measured above. They cannot establish
        // destination approval, application or replication causality. G01 remains open.
        env.ConfirmPrerequisite(d.Key.Scope, "destination-approval-primary-contract", NativeObservation.Unavailable);
        p.Effect(NativeObservation.Unavailable);
    }
}
