using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalStaticChangesEffects
{
    private const string Create = "i.runtime.InfisicalClient.CreateAsync";
    private const string Update = "i.runtime.InfisicalClient.UpdateValueAsync";
    private const string Prepared = "i.runtime.InfisicalMutationOperation.ExecuteAsync";
    private const string CreateMember = "SecretKit.Infisical.InfisicalSecretClient.CreateAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)";
    private const string UpdateMember = "SecretKit.Infisical.InfisicalSecretClient.UpdateValueAsync(SecretKit.Core.SecretReference,SecretKit.Core.SecretMaterial,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)";
    private const string PreparedMember = "SecretKit.Infisical.InfisicalMutationOperation.ExecuteAsync(System.Threading.CancellationToken)";

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        foreach (NativeCaseDefinition definition in expected.Where(d =>
            d.Key.Provider == "Infisical" && d.Key.Operation is Create or Update or Prepared))
        {
            registry.Add(new(definition, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, definition, probe, bounded))));
        }
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token)
    {
        bool prepared = definition.Key.Operation == Prepared;
        string variant = definition.Key.Variant;
        bool update = definition.Key.Operation == Update || prepared && variant == "update.shared.raw.unversioned";
        probe.Contract(definition.Member == (prepared ? PreparedMember : update ? UpdateMember : CreateMember) &&
            (prepared
                ? variant is "create.shared.raw.unversioned" or "update.shared.raw.unversioned" or
                    "pre-dispatch-recovery" or "dispatched-no-replay"
                : variant is "shared.raw.unversioned.Applied" or "shared.raw.unversioned.SubmittedForApproval") &&
            InfisicalStaticFamilies.Case(definition.Key.Case, true), NativeFailure.ContractMismatch);
        StaticChangeInput input = InfisicalStaticFamilies.Input<StaticChangeInput>(
            env, "C08-IR-InfisicalStaticChanges", definition);
        bool denied = definition.Key.Case == "denied-authority";
        bool cancelled = definition.Key.Case == "cancellation-boundary";
        bool lost = definition.Key.Case == "lost-response-no-replay";
        bool approval = definition.Key.Variant.EndsWith(".SubmittedForApproval", StringComparison.Ordinal);
        bool appliedUpdate = update && !denied && !cancelled && !approval;
        probe.Contract(!string.IsNullOrWhiteSpace(input.Key) && input.ExpectedState is { Length: > 0 } &&
            input.ExpectedState.Count(s => s.Key == input.Key) == 1 &&
            (update ? input.Fixture.Seeds.Any(s => s.Key == input.Key) :
                !input.Fixture.Seeds.Any(s => s.Key == input.Key)) &&
            input.ExpectedStatus == (denied ? SecretErrorCategory.Denied : null) &&
            input.ExpectedReceipt == (denied ? DispatchEvidence.Rejected : cancelled || lost ?
                DispatchEvidence.PossiblyDispatched : approval ? DispatchEvidence.Pending : DispatchEvidence.Applied) &&
            input.ExpectedDisposition == (approval ? InfisicalChangeDisposition.SubmittedForApproval :
                InfisicalChangeDisposition.Applied), NativeFailure.MissingInput);
        if (denied || approval || cancelled)
            probe.Contract(InfisicalStaticFamilies.Unchanged(input.ExpectedState, input.Fixture.Seeds),
                NativeFailure.MissingInput);
        else
            probe.Contract(input.ExpectedState.Single(s => s.Key == input.Key) is
            { Status: null } state && state.Value == input.Value && (!lost || state.Version == (update ? 2 : 1)),
                NativeFailure.MissingInput);
        StaticSeed? baseline = null;
        if (appliedUpdate)
        {
            var seeds = input.Fixture.Seeds.Where(s => s.Key == input.Key).ToArray();
            probe.Contract(seeds is [{ Value: not null }] && seeds[0].Value != input.Value &&
                input.ExpectedState.Single(s => s.Key == input.Key).Version == 2, NativeFailure.MissingInput);
            baseline = seeds[0];
        }

        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, definition.Key.Scope);
        await fixture.InitializeAsync(token);
        if (baseline is not null)
            await fixture.ObserveAsync([new(input.Key, null, baseline.Value, 1)], token,
                recordEffect: false);
        InfisicalConnection client = denied ? fixture.Denied : fixture.Runtime;
        SecretReference target = fixture.Secret(client, input.Key);
        using SecretMaterial material = SecretMaterial.FromText(input.Value);
        var secrets = new InfisicalSecretClient(client);
        InfisicalMutationOperation? operation = prepared
            ? update ? secrets.PrepareUpdateValue(target, material) : secrets.PrepareCreate(target, material)
            : null;
        var receipt = operation?.Receipt ?? client.CreateReceipt(target);
        Guid originalReceipt = receipt.LocalId;
        if (operation is not null && variant == "pre-dispatch-recovery")
        {
            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            bool canceledBeforeDispatch = false;
            try { await operation.ExecuteAsync(canceled.Token); }
            catch (OperationCanceledException) when (canceled.IsCancellationRequested) { canceledBeforeDispatch = true; }
            probe.Contract(canceledBeforeDispatch && operation.Receipt.LocalId == originalReceipt &&
                receipt.Evidence == DispatchEvidence.NotDispatched, NativeFailure.ContractMismatch);
            await fixture.ObserveAsync([new(input.Key, SecretErrorCategory.Absent, null, null)],
                token, denied: denied, recordEffect: false);
        }

        bool witnessedApplication = false;
        try
        {
            var dispatch = await InfisicalStaticFamilies.DispatchAsync(env, definition, probe,
                ct => operation is not null ? operation.ExecuteAsync(ct) :
                    update ? secrets.UpdateValueAsync(target, material, receipt, ct) :
                        secrets.CreateAsync(target, material, receipt, ct), token);
            probe.Contract(receipt.Evidence == input.ExpectedReceipt, NativeFailure.ContractMismatch);
            if (!dispatch.Cancelled)
            {
                SecretOutcome<InfisicalStaticChange> result = dispatch.Outcome!;
                probe.Contract(result.Error?.Category == input.ExpectedStatus &&
                    (!result.IsSuccess || result.Value.Disposition == input.ExpectedDisposition),
                    NativeFailure.ContractMismatch);
            }
            if (operation is not null)
            {
                probe.Contract(operation.Receipt.LocalId == originalReceipt &&
                    receipt.Evidence != DispatchEvidence.NotDispatched, NativeFailure.ContractMismatch);
                bool replayRefused = false;
                // Exercise the replay guard without allowing a second send if the guard fails.
                try { await operation.ExecuteAsync(new CancellationToken(canceled: true)); }
                catch (InvalidOperationException) { replayRefused = true; }
                catch (OperationCanceledException) { }
                probe.Contract(replayRefused && operation.Receipt.LocalId == originalReceipt &&
                    receipt.Evidence == input.ExpectedReceipt, NativeFailure.ContractMismatch);
            }
            await fixture.ObserveAsync(input.ExpectedState, token, denied: denied);
            // Read absence/old material does not independently establish a pending approval.
            // The SDK intentionally has no established approval administration/status contract.
            if (approval && !denied) probe.Effect(NativeObservation.Unavailable);
            witnessedApplication = lost && !approval;
        }
        finally
        {
            // Cancellation at request headers cannot establish that the provider never received the write.
            if (receipt.Evidence == DispatchEvidence.Pending ||
                receipt.Evidence == DispatchEvidence.PossiblyDispatched && !witnessedApplication)
                fixture.RetainForRecovery();
        }
    }

    internal sealed record StaticChangeInput(StaticFixtureInput Fixture, string Key, string Value,
        SecretErrorCategory? ExpectedStatus, DispatchEvidence ExpectedReceipt,
        InfisicalChangeDisposition ExpectedDisposition, StaticExpectedSecret[] ExpectedState)
    {
        public override string ToString() => "[StaticChangeInput]";
    }
}
