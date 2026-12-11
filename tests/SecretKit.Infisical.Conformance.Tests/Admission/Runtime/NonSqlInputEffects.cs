using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class NonSqlInputEffects
{
    internal static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition row,
        NativeCaseProbe probe, InfisicalDynamicClientEffects.DynamicInput input,
        InfisicalDynamicProvider provider, InfisicalDynamicProfileInput? selected,
        InfisicalDynamicAlternativeProfileInput? alternative, string alternativeVariant,
        IInfisicalNonSqlInputObserver? source, CancellationToken token, HttpMessageHandler? observerTransport = null)
    {
        var settings = input.NonSqlInputWitness ?? throw new NativeCaseFailureException("missing-input");
        if (source is null && settings.SourceProfile != "controlled-fixture")
            probe.Contract(env.DeclaresScope(row.Key.Scope, settings.DeploymentId, NativeEnvironment.AdmittedRuntimeRelease),
                NativeFailure.MissingInput);
        var metadata = input.Metadata ?? throw new NativeCaseFailureException("missing-input");
        string method = row.Key.Operation["i.runtime.InfisicalDynamicClient.".Length..];
        string variant = row.Key.Variant;
        probe.Contract(settings.CaseTimeoutSeconds is >= 1 and <= 900 &&
            input.DefaultSeconds > 0 && input.MaximumSeconds > input.DefaultSeconds &&
            input.Metadata is not null, NativeFailure.MissingInput);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(settings.CaseTimeoutSeconds));
        token = deadline.Token;
        var folder = new LifecycleOwnedFolder(env, input.Sandbox, probe, row.Key.Scope);
        NonSqlInputTrial opened;
        try
        {
            opened = await NonSqlInputTrial.OpenAsync(env, row, input, provider, selected,
                alternative, alternativeVariant, folder.Path, source, probe, token, observerTransport);
        }
        catch { await folder.DisposeAsync(); throw; }
        // Close source last: all save-validation material/resources, including
        // noncommitted attempts, must settle after native definitions and folder,
        // without ever masking a primary failure.
        bool trialDisposed = false;

        async ValueTask DisposeTrialAsync()
        {
            if (trialDisposed) return;
            trialDisposed = true;
            try { await opened.DisposeAsync(); }
            catch (Exception) { probe.MarkCleanupIncomplete(); }
        }

        try
        {
            var trial = opened;
            await folder.InitializeAsync(token);
            var scope = new InfisicalDynamicScope(input.Sandbox.ProjectSlug, input.Sandbox.Environment,
                folder.Path, folder.FolderId);
            using var transport = new LifecycleTransport(row.Key.Case);
            var identities = new LifecycleSelectedTokens(env, NativeIdentityRole.Setup);
            await using var clientConnection = new InfisicalConnection(env.Origin, identities, new()
            {
                AllowLoopbackDevelopmentHttp = env.AllowLoopbackDevelopmentHttp,
                Transport = InfisicalTransportOptions.HostControlled(transport)
            });
            await using var client = new InfisicalDynamicClient(clientConnection, scope);
            await using var observerConnection = new InfisicalConnection(env.Origin, env.Tokens(NativeIdentityRole.Observer), new() { AllowLoopbackDevelopmentHttp = env.AllowLoopbackDevelopmentHttp });
            await using var observer = new InfisicalDynamicClient(observerConnection, scope);
            string name = "definition-" + Guid.NewGuid().ToString("N");
            string controlName = method == "CreateDefinitionAsync" ? "control-" + Guid.NewGuid().ToString("N") : name;
            string? renamed = method == "UpdateDefinitionAsync" && variant == "newName.value" ?
                "definition-" + Guid.NewGuid().ToString("N") : null;
            string[] ownedNames = renamed is null ? [controlName, name] : [controlName, name, renamed];
            var cleanupIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
            bool cleanupComplete = true;
            bool requiresReconciliation = false;
            NonSqlInputFence? settledBoundary = null;
            InfisicalDynamicMutationReceipt? seedReceipt = null;
            bool seedAttemptSettled = false;
            InfisicalDynamicMutationReceipt? selectedReceipt = null;
            bool selectedAttemptSettled = false;
            try
            {
                await trial.ArmAsync(controlName, null, "CreateDefinitionAsync", "seed",
                    "selected-contract", NonSqlInputConfiguration.Baseline, token);
                using var baseline = NonSqlInputPrivateProfiles.CreateBaseline(provider, settings);
                var controlTarget = client.Definition(controlName);
                seedReceipt = new InfisicalDynamicMutationReceipt(controlTarget, InfisicalDynamicOperation.CreateDefinition);
                trial.AttachAttemptReceipt(seedReceipt);
                var created = await client.CreateDefinitionAsync(controlTarget, baseline,
                    new(TimeSpan.FromSeconds(input.DefaultSeconds)), new(TimeSpan.FromSeconds(input.MaximumSeconds)),
                    seedReceipt, cancellationToken: token);
                probe.Contract(created.IsSuccess, NativeFailure.MissingPrerequisite);
                var control = created.Value;
                var baselineFence = await trial.CompleteAsync(seedReceipt.Evidence, token);
                probe.Contract(baselineFence.DefinitionId == control.Id, NativeFailure.EffectMismatch);
                cleanupIds.Add(controlName, control.Id);
                seedAttemptSettled = true;
                await trial.ObserveAsync(control.Id, NonSqlInputConfiguration.Baseline, token);
                var target = method == "CreateDefinitionAsync" ? client.Definition(name) : control.Target;
                var configuration = method switch
                {
                    "CreateDefinitionAsync" => NonSqlInputConfiguration.Selected,
                    "UpdateDefinitionAsync" when variant != "inputs.omitted" => NonSqlInputConfiguration.Selected,
                    "DeleteDefinitionAsync" => NonSqlInputConfiguration.Absent,
                    _ => NonSqlInputConfiguration.Baseline
                };
                await trial.ArmAsync(name, method == "CreateDefinitionAsync" ? null : control.Id,
                    method, variant, row.Key.Case, configuration, token);
                bool denied = row.Key.Case == "denied-authority";
                bool cancel = row.Key.Case == "cancellation-boundary";
                bool lost = row.Key.Case == "lost-response-no-replay";
                requiresReconciliation = (cancel || lost) && (renamed is not null || method == "DeleteDefinitionAsync");
                identities.Role = denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime;
                using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
                Task boundary = transport.Reached.Task;
                Task? cancelling = cancel ? boundary.ContinueWith(_ => cancellation.Cancel(),
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default) : null;
                transport.Arm();
                using var changed = alternative is null ?
                    InfisicalDynamicProfileInputs.Create(provider, selected ??
                        throw new NativeCaseFailureException("missing-input")) :
                    InfisicalDynamicAlternativeProfileInputs.Create(alternativeVariant, alternative);
                var options = variant == "options.omitted" ? null : new NativeDynamicDefinitionOptions(
                    variant == "usernameTemplate.value" ? input.UsernameTemplate : null,
                    variant == "metadata.omitted" ? null : variant == "metadata.value" ?
                        metadata.Select(m => new NativeDynamicMetadata(m.Key, m.Value)).ToArray() : []);
                bool read = method is "InspectDefinitionAsync" or "ListDefinitionsAsync";
                InfisicalDynamicMutationReceipt? receipt = selectedReceipt = read ? null : new(target, method switch
                {
                    "CreateDefinitionAsync" => InfisicalDynamicOperation.CreateDefinition,
                    "DeleteDefinitionAsync" => InfisicalDynamicOperation.DeleteDefinition,
                    _ => InfisicalDynamicOperation.UpdateDefinition
                });
                if (receipt is not null) trial.AttachAttemptReceipt(receipt);
                SecretErrorCategory? status = SecretErrorCategory.Unknown;
                Guid? acknowledgedCreateId = null;
                try
                {
                    switch (method)
                    {
                        case "CreateDefinitionAsync":
                            var selectedCreate = await client.CreateDefinitionAsync(target, changed,
                                new(TimeSpan.FromSeconds(input.DefaultSeconds)),
                                variant == "maximumTtl.omitted" ? null : new(TimeSpan.FromSeconds(input.MaximumSeconds)),
                                receipt!, options, cancellation.Token);
                            status = selectedCreate.Error?.Category;
                            if (selectedCreate.IsSuccess) acknowledgedCreateId = selectedCreate.Value.Id;
                            break;
                        case "UpdateDefinitionAsync":
                            status = (await client.UpdateDefinitionAsync(control, new(
                                variant == "defaultTtl.omitted" ? null : new(TimeSpan.FromSeconds(input.DefaultSeconds + 1)),
                                variant is "maximumTtl.omitted" or "maximumTtl.null" ? null : new(TimeSpan.FromSeconds(input.MaximumSeconds)),
                                clearMaximumTtl: variant == "maximumTtl.null",
                                inputs: variant == "inputs.omitted" ? null : changed, newName: renamed,
                                options: options, clearUsernameTemplate: variant == "usernameTemplate.null"),
                                receipt!, cancellation.Token)).Error?.Category;
                            break;
                        case "UpdateDefinitionPolicyAsync":
                            status = (await client.UpdateDefinitionPolicyAsync(control,
                                new(TimeSpan.FromSeconds(input.DefaultSeconds + 1)),
                                variant == "maximumTtl.null" ? null : new(TimeSpan.FromSeconds(input.MaximumSeconds)),
                                receipt!, cancellation.Token)).Error?.Category;
                            break;
                        case "InspectDefinitionAsync":
                            var inspected = await client.InspectDefinitionAsync(target, cancellation.Token);
                            status = inspected.Error?.Category;
                            if (inspected.IsSuccess)
                                probe.Contract(inspected.Value.Id == control.Id, NativeFailure.ContractMismatch);
                            break;
                        case "ListDefinitionsAsync":
                            var list = await client.ListDefinitionsAsync(cancellation.Token);
                            status = list.Error?.Category;
                            if (list.IsSuccess)
                                probe.Contract(list.Value.IsComplete && list.Value.Items.Count == 1 &&
                                    list.Value.Items[0].Id == control.Id, NativeFailure.ContractMismatch);
                            break;
                        case "DeleteDefinitionAsync":
                            var deleted = await client.DeleteDefinitionAsync(control, receipt!,
                                variant == "forceRecordRemoval.true", cancellation.Token);
                            status = deleted.Error?.Category;
                            if (deleted.IsSuccess)
                                probe.Contract(deleted.Value.ForcedRecordRemoval == (variant == "forceRecordRemoval.true"), NativeFailure.ContractMismatch);
                            break;
                        default:
                            probe.Contract(false, NativeFailure.ContractMismatch);
                            break;
                    }
                }
                catch (OperationCanceledException) when (cancel && boundary.IsCompletedSuccessfully && !token.IsCancellationRequested)
                { status = SecretErrorCategory.Unknown; }
                if (cancelling is not null) await cancelling.WaitAsync(token);
                probe.Contract(status == (cancel || lost ? SecretErrorCategory.Unknown :
                    denied ? SecretErrorCategory.Denied : null), NativeFailure.ContractMismatch);
                if (cancel || lost) probe.Contract(boundary.IsCompletedSuccessfully, NativeFailure.ContractMismatch);
                var disposition = cancel || lost ? DispatchEvidence.PossiblyDispatched :
                    denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied;
                if (receipt is not null)
                    probe.Contract(receipt.Evidence == disposition, NativeFailure.ContractMismatch);
                // Reads have no mutation receipt; their observed dispatch result is
                // passed separately and cannot be interpreted as a mutation commit.
                var fence = await trial.CompleteAsync(receipt?.Evidence ?? disposition, token);
                probe.Contract(acknowledgedCreateId is null || fence.DefinitionId == acknowledgedCreateId,
                    NativeFailure.EffectMismatch);
                if (fence.Applied && fence.DefinitionId is { } fencedId)
                {
                    if (method == "CreateDefinitionAsync") cleanupIds.Add(name, fencedId);
                    else if (renamed is not null)
                    {
                        cleanupIds.Remove(name);
                        cleanupIds.Add(renamed, fencedId);
                    }
                    else if (method == "DeleteDefinitionAsync") cleanupIds.Remove(name);
                }
                selectedAttemptSettled = true;
                if (requiresReconciliation && fence.Disposition == DispatchEvidence.PossiblyDispatched &&
                    fence.DefinitionId == control.Id)
                    settledBoundary = fence;
                transport.Disarm();
                identities.Role = NativeIdentityRole.Setup;
                string currentName = fence.Applied && renamed is not null ? renamed : name;
                var current = await observer.InspectDefinitionAsync(observer.Definition(currentName), token);
                probe.Contract(fence.DefinitionAbsent ?
                    await AbsenceWitness.DefinitionAbsentAsync(observer, current, currentName, null, token) :
                    current.IsSuccess && current.Value.Id == fence.DefinitionId &&
                        current.Value.Provider == provider, NativeFailure.EffectMismatch);
                if (renamed is not null)
                {
                    string formerName = currentName == name ? renamed : name;
                    probe.Contract(await AbsenceWitness.DefinitionAbsentAsync(observer, await observer.InspectDefinitionAsync(
                        observer.Definition(formerName), token), formerName, null, token), NativeFailure.EffectMismatch);
                }
                if (current.IsSuccess)
                {
                    int expectedDefault = method is "UpdateDefinitionAsync" or "UpdateDefinitionPolicyAsync" &&
                        fence.Applied && variant != "defaultTtl.omitted" ? input.DefaultSeconds + 1 : input.DefaultSeconds;
                    bool clearMaximum = fence.Applied && (method == "CreateDefinitionAsync" && variant == "maximumTtl.omitted" ||
                        method is "UpdateDefinitionAsync" or "UpdateDefinitionPolicyAsync" && variant == "maximumTtl.null");
                    probe.Contract(current.Value.DefaultTtl.Duration == TimeSpan.FromSeconds(expectedDefault) &&
                        current.Value.MaximumTtl?.Duration == (clearMaximum ? null : TimeSpan.FromSeconds(input.MaximumSeconds)),
                        NativeFailure.EffectMismatch);
                }
                await trial.ObserveAsync(fence.DefinitionId, fence.DefinitionAbsent ?
                    NonSqlInputConfiguration.Absent : fence.Applied ? configuration : NonSqlInputConfiguration.Baseline, token);
                probe.Effect(NativeObservation.Matched);
            }
            catch (NativeCaseFailureException error) when (error.Message is "effect-mismatch" or "observer-unavailable")
            {
                probe.Contract(false, error.Message == "effect-mismatch" ?
                    NativeFailure.EffectMismatch : NativeFailure.ObserverUnavailable);
                throw;
            }
            finally
            {
                identities.Role = NativeIdentityRole.Administrative;
                transport.Disarm();
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                try
                {
                    // Acknowledgement or an unchanged name cannot prove terminal settlement.
                    bool seedMayHaveApplied = seedReceipt?.Evidence is DispatchEvidence.Applied or DispatchEvidence.PossiblyDispatched;
                    bool selectedMayHaveApplied = selectedReceipt?.Evidence is DispatchEvidence.Applied or DispatchEvidence.PossiblyDispatched;
                    bool mayDelete = (!seedMayHaveApplied || seedAttemptSettled) &&
                        (!selectedMayHaveApplied || selectedAttemptSettled);
                    cleanupComplete &= mayDelete;
                    // The original client must retain its uncertainty fence. An independent
                    // terminal observation can authorize a new cleanup operation, never a retry.
                    await using var cleanupConnection = settledBoundary is null ? null :
                        new InfisicalConnection(env.Origin, env.Tokens(NativeIdentityRole.Administrative),
                            new() { AllowLoopbackDevelopmentHttp = env.AllowLoopbackDevelopmentHttp });
                    await using var reconciled = cleanupConnection is null ? null : new InfisicalDynamicClient(cleanupConnection, scope);
                    var cleanupClient = reconciled ?? client;
                    string? settledName = settledBoundary is { DefinitionAbsent: false } ?
                        settledBoundary.Applied && renamed is not null ? renamed : name : null;
                    cleanupComplete &= !requiresReconciliation || settledBoundary is not null;
                    foreach (string ownedName in ownedNames.Distinct(StringComparer.Ordinal))
                    {
                        var current = await cleanupClient.InspectDefinitionAsync(cleanupClient.Definition(ownedName), cleanup.Token);
                        if (current.IsSuccess)
                        {
                            var independent = await observer.InspectDefinitionAsync(observer.Definition(ownedName), cleanup.Token);
                            if (mayDelete && cleanupIds.TryGetValue(ownedName, out Guid ownedId) &&
                                current.Value.Id == ownedId &&
                                (!requiresReconciliation || (ownedName == settledName && ownedId == settledBoundary?.DefinitionId)) &&
                                independent.IsSuccess && independent.Value.Id == ownedId)
                            {
                                var inventory = await cleanupClient.ListLeasesAsync(current.Value, cleanup.Token);
                                var observed = await observer.ListLeasesAsync(independent.Value, cleanup.Token);
                                if (inventory.IsSuccess && inventory.Value.IsComplete && inventory.Value.Items.Count == 0 &&
                                    observed.IsSuccess && observed.Value.IsComplete && observed.Value.Items.Count == 0)
                                {
                                    cleanupComplete &= (await cleanupClient.DeleteDefinitionAsync(current.Value,
                                        new(current.Value.Target, InfisicalDynamicOperation.DeleteDefinition),
                                        cancellationToken: cleanup.Token)).IsSuccess;
                                }
                                else cleanupComplete = false;
                            }
                            else cleanupComplete = false;
                        }
                        else cleanupComplete &= AbsenceWitness.Concealed(current);
                        cleanupComplete &= await AbsenceWitness.DefinitionAbsentAsync(observer, await observer.InspectDefinitionAsync(
                            observer.Definition(ownedName), cleanup.Token), ownedName, null, cleanup.Token);
                    }
                    var remaining = await observer.ListDefinitionsAsync(cleanup.Token);
                    cleanupComplete &= remaining.IsSuccess && remaining.Value.IsComplete && remaining.Value.Items.Count == 0;
                }
                catch (Exception) { cleanupComplete = false; }
                if (!cleanupComplete)
                    folder.RetainForRecovery();
            }
        }
        finally
        {
            await folder.DisposeAsync();
            await DisposeTrialAsync();
        }
    }
}
