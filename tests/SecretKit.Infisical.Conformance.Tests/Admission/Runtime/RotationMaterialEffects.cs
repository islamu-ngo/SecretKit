using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class RotationMaterialEffects
{
    internal const string Prefix = "i.runtime.InfisicalRotationClient.";
    internal const string Selection = "rotationMaterialWitness";

    internal static bool Supports(NativeCaseDefinition row) => row.Key.Provider == "Infisical" &&
        row.Key.Operation is Prefix + "GetAsync" or Prefix + "ListAsync";

    // Parent dispatches here BEFORE deserializing the legacy SQL-only RotationInput.
    // Selection is per original row; absent selection preserves its old gate.
    internal static bool Selected(NativeEnvironment env, NativeCaseDefinition row) =>
        Supports(row) && InfisicalLifecycleFamilies.Input<JsonElement>(env,
            InfisicalRotationClientEffects.Family, row).TryGetProperty(Selection, out _);

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected, IInfisicalRotationMaterialSource? source = null,
        HttpMessageHandler? transport = null,
        Func<NativeIdentityRole, InfisicalConnection>? consumerFactory = null)
    {
        foreach (var row in expected.Where(Supports))
            registry.Add(new(row, (probe, token) => InfisicalLifecycleFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, row, probe, source, transport, consumerFactory, bounded))));
    }

    internal static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition row,
        NativeCaseProbe probe, IInfisicalRotationMaterialSource? source,
        HttpMessageHandler? offlineTransport, Func<NativeIdentityRole, InfisicalConnection>? consumerFactory,
        CancellationToken token, HttpMessageHandler? observerTransport = null)
    {
        InfisicalLifecycleFamilies.Admission(row, probe);
        probe.Contract(Supports(row), NativeFailure.ContractMismatch);
        JsonElement selected = InfisicalLifecycleFamilies.Input<JsonElement>(env,
            InfisicalRotationClientEffects.Family, row).GetProperty(Selection);
        var input = selected.Deserialize<RotationMaterialInput>(InfisicalLifecycleFamilies.Options)
            ?? throw new NativeCaseFailureException("missing-input");
        // Controlled input is deliberately injection-only; it cannot be selected
        // through the native service settings to manufacture native evidence.
        probe.Contract(source is null ? input.Source == RotationMaterialSource.NativeProvider :
            input.Source == RotationMaterialSource.ControlledFixture, NativeFailure.MissingInput);
        if (source is null)
        {
            probe.Contract(env.DeclaresScope(row.Key.Scope, input.DeploymentId, NativeEnvironment.AdmittedRuntimeRelease),
                NativeFailure.MissingInput);
            var observer = InfisicalLifecycleObservers.FromInputs(env, InfisicalRotationClientEffects.Family, observerTransport);
            if (observer is null) probe.Effect(NativeObservation.Unavailable);
            probe.Contract(env.RequireFamilyInput(InfisicalRotationClientEffects.Family)
                .GetProperty("observer").GetProperty("identity").GetString() == input.SourceIdentity,
                NativeFailure.MissingInput);
            source = new InfisicalRotationMaterialSource(observer!, input.SourceIdentity);
        }
        var trial = await RotationMaterialTrial.OpenAsync(source!, input, row, probe, token);
        bool disposed = false;

        async ValueTask<bool> DisposeTrialAsync()
        {
            if (disposed) return true;
            disposed = true;
            try
            {
                await trial.DisposeAsync();
                return true;
            }
            catch (Exception)
            {
                probe.MarkCleanupIncomplete();
                return false;
            }
        }

        try
        {
            await trial.ArmAsync(token);
            bool denied = row.Key.Case == "denied-authority";
            bool cancel = row.Key.Case == "cancellation-boundary";
            using var transport = new LifecycleTransport(row.Key.Case, offlineTransport);
            using var http = new HttpClient(transport) { Timeout = Timeout.InfiniteTimeSpan };

            var clientTokens = env.Tokens(denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime);
            await using var clientConnection = new InfisicalConnection(env.Origin, clientTokens, new() { Transport = InfisicalTransportOptions.HostControlled(http) });
            var authority = clientConnection.Authority;
            var client = new InfisicalRotationClient(clientConnection, new(authority, clientTokens, input.ProjectId));
            var address = new InfisicalRotationAddress(input.ProjectId, input.Environment, input.Folder,
                input.Profile, input.RotationId);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            // Subscribe before sending, and join the exact cancellation event.
            Task? cancellationTask = cancel ? transport.Reached.Task.ContinueWith(_ => cancellation.Cancel(),
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default) : null;
            trial.MarkReadAttempted();
            transport.Arm();
            SecretErrorCategory? status = SecretErrorCategory.Unknown;
            try
            {
                if (row.Key.Operation == Prefix + "GetAsync")
                {
                    var result = await client.GetAsync(new(authority, address), cancellation.Token);
                    status = result.Error?.Category;
                    if (result.IsSuccess) Validate(result.Value);
                }
                else
                {
                    var result = await client.ListAsync(new(authority, new InfisicalRotationScope(input.ProjectId)),
                        input.MaximumItems, cancellation.Token);
                    status = result.Error?.Category;
                    if (result.IsSuccess)
                    {
                        probe.Contract(result.Value.Items.Count is > 0 &&
                            result.Value.Items.Count <= input.MaximumItems, NativeFailure.ContractMismatch);
                        foreach (var item in result.Value.Items) Validate(item);
                        probe.Contract(result.Value.Items.Count == 1, NativeFailure.ContractMismatch);
                    }
                }
            }
            catch (OperationCanceledException) when (cancel && transport.Reached.Task.IsCompletedSuccessfully &&
                !token.IsCancellationRequested)
            { }
            finally
            {
                transport.Disarm();
                // If construction failed before reaching the event, this continuation
                // has no work to join. Never strand a wait after a synchronous failure.
                if (cancellationTask is not null && transport.Reached.Task.IsCompleted)
                    await cancellationTask.WaitAsync(token);
            }
            trial.RecordObservedStatus(status);
            probe.Contract(status == (cancel ? SecretErrorCategory.Unknown : denied ? SecretErrorCategory.Denied : null) &&
                (!cancel || transport.Reached.Task.IsCompletedSuccessfully), NativeFailure.ContractMismatch);
            await using var consumer = consumerFactory is null ? env.CreateRuntimeClient() :
                consumerFactory(NativeIdentityRole.Runtime);
            using var actual = await RotationMaterialPacket.ReadAsync(consumer, input, false, token);
            await using var deniedConsumer = consumerFactory is null ? env.CreateDeniedClient() :
                consumerFactory(NativeIdentityRole.Denied);
            using var deniedRead = await RotationMaterialPacket.ReadAsync(deniedConsumer, input, true, token);
            await trial.AuthenticateAsync(actual, token);
            await trial.CompleteAsync(status, token);
            if (!await DisposeTrialAsync()) throw new NativeCaseFailureException("cleanup-incomplete");
            probe.Effect(NativeObservation.Matched);
        }
        catch
        {
            await DisposeTrialAsync();
            throw;
        }

        void Validate(InfisicalRotationProgress progress) => probe.Contract(
            progress.Address.Profile == input.Profile && progress.Address.RotationId == input.RotationId &&
            progress.Address.ProjectId == input.ProjectId && progress.Address.Environment == input.Environment &&
            progress.Address.Folder == input.Folder && progress.AutoRotationEnabled == false,
            NativeFailure.ContractMismatch);
    }
}
