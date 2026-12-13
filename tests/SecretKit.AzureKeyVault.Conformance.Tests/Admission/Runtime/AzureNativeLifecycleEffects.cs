using System.Text.Json;
using Azure;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

internal static class AzureNativeLifecycleEffects
{
    public static void Register(NativeCaseRegistry registry, OwnedAzureEnvironment environment,
        IReadOnlyList<NativeCaseDefinition> expected, HttpMessageHandler? handler = null)
    {
        foreach (NativeCaseDefinition definition in expected.Where(d => d.Key.Provider == "AzureKeyVault" &&
            d.Key.Operation is "a.runtime.AzureKeyVaultClient.GetSecretVersionAsync" or
                "a.runtime.AzureKeyVaultClient.GetSecretVersionsAsync" or
                "a.runtime.AzureKeyVaultClient.GetDeletedSecretAsync" or
                "a.runtime.AzureKeyVaultClient.GetDeletedSecretsAsync" or
                "a.runtime.AzureKeyVaultClient.StartDeleteSecretAsync" or
                "a.runtime.AzureKeyVaultClient.StartRecoverDeletedSecretAsync" or
                "a.runtime.AzureKeyVaultClient.PurgeDeletedSecretAsync" or
                "a.runtime.AzureKeyVaultClient.BackupSecretAsync" or
                "a.runtime.AzureKeyVaultClient.RestoreSecretBackupAsync" or
                "a.runtime.AzureKeyVaultClient.CheckLifecycleStatusAsync" or
                "a.runtime.AzureKeyVaultClient.UpdatePropertiesAsync"))
            registry.Add(new(definition, (probe, token) =>
                definition.Key.Operation == "a.runtime.AzureKeyVaultClient.UpdatePropertiesAsync"
                    ? UpdateProperties(environment, definition, probe, token, handler)
                    : definition.Key.Operation is "a.runtime.AzureKeyVaultClient.GetDeletedSecretAsync" or
                        "a.runtime.AzureKeyVaultClient.GetDeletedSecretsAsync"
                        ? Deleted(environment, definition, probe, token, handler)
                        : definition.Key.Operation is "a.runtime.AzureKeyVaultClient.StartDeleteSecretAsync" or
                            "a.runtime.AzureKeyVaultClient.StartRecoverDeletedSecretAsync" or
                            "a.runtime.AzureKeyVaultClient.PurgeDeletedSecretAsync"
                            ? LifecycleMutation(environment, definition, probe, token, handler)
                            : definition.Key.Operation is "a.runtime.AzureKeyVaultClient.BackupSecretAsync" or
                                "a.runtime.AzureKeyVaultClient.RestoreSecretBackupAsync"
                                ? BackupRestore(environment, definition, probe, token, handler)
                                : definition.Key.Operation == "a.runtime.AzureKeyVaultClient.CheckLifecycleStatusAsync"
                                    ? LifecycleStatus(environment, definition, probe, token, handler)
                                    : Versions(environment, definition, probe, token, handler)));
    }

    internal static async ValueTask LifecycleStatus(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler = null)
    {
        probe.Contract(definition.Member ==
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.CheckLifecycleStatusAsync(SecretKit.AzureKeyVault.AzureLifecycleOperation,System.Threading.CancellationToken)" &&
            definition.Key.Variant is "kind.Delete.Pending" or "kind.Delete.Applied" or
                "kind.Recover.Pending" or "kind.Recover.Applied" &&
            definition.Key.Case is "selected-contract" or "denied-authority" or
                "independent-effect" or "cancellation-boundary", NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        // Status denial needs a principal allowed to start but denied to inspect.
        // A separate prefix lets the host select that policy without weakening mutation denial fixtures.
        string sandbox = input.GetProperty("statusNamespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        bool delete = definition.Key.Variant.StartsWith("kind.Delete.", StringComparison.Ordinal);
        bool pending = definition.Key.Variant.EndsWith(".Pending", StringComparison.Ordinal);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string material = Guid.NewGuid().ToString("N");
        string latestMaterial = Guid.NewGuid().ToString("N");
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var setup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var observer = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        var owned = new AzureKeyVaultClientEffects.CleanupEvidence(setup.VaultUri, name);
        bool confirmAbsence = false, clean = false;
        try
        {
            SecretProperties first = (await owned.SeedAsync(setup, new(name, material), token)).Properties;
            SecretProperties latest = (await owned.SeedAsync(setup, new(name, latestMaterial), token)).Properties;
            await owned.RequireOwnedAsync(observer, token);
            if (!delete)
            {
                await setup.StartDeleteSecretAsync(name, token);
                confirmAbsence = true;
                AzureLifecycleState? deletedSeed = await ObserveDeleteStatusAsync(observer, name, latest.Version, token);
                probe.Contract(deletedSeed == AzureLifecycleState.Applied, deletedSeed == AzureLifecycleState.Pending
                    ? NativeFailure.ObserverUnavailable : NativeFailure.EffectMismatch);
            }
            // CheckLifecycleStatusAsync reads inventories, not a single deleted-secret bundle.
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, name,
                delete ? "/deletedsecrets" : "/secrets/" + name + "/versions");
            bool denied = definition.Key.Case == "denied-authority";
            using AzureKeyVaultClient client = environment.CreateClient(denied ?
                NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name));
            var receipt = client.CreateReceipt(target);
            confirmAbsence = false;
            SecretOutcome<AzureLifecycleResult> started = delete ?
                await client.StartDeleteSecretAsync(target, receipt, token) :
                await client.StartRecoverDeletedSecretAsync(target, receipt, token);
            confirmAbsence = !delete && receipt.Evidence == DispatchEvidence.Rejected;
            probe.Contract(started.IsSuccess && receipt.Evidence == DispatchEvidence.Pending, NativeFailure.MissingPrerequisite);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            boundary.Hold = definition.Key.Case == "cancellation-boundary";
            Task<SecretOutcome<AzureLifecycleResult>> operation =
                client.CheckLifecycleStatusAsync(started.Value.Operation, cancellation.Token).AsTask();
            if (boundary.Hold)
            {
                Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            bool applied = false;
            try
            {
                SecretOutcome<AzureLifecycleResult> result = await operation;
                applied = result.IsSuccess && result.Value.State == AzureLifecycleState.Applied;
                probe.Contract(!boundary.Hold && (denied ? result.Error?.Category == SecretErrorCategory.Denied &&
                    boundary.LastAuthorizedStatus == 403 : result.IsSuccess &&
                    result.Value.State == (pending ? AzureLifecycleState.Pending : AzureLifecycleState.Applied)),
                    NativeFailure.ContractMismatch);
            }
            catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested &&
                !token.IsCancellationRequested)
            { probe.Contract(boundary.Observed.Task.IsCompletedSuccessfully, NativeFailure.ContractMismatch); }
            probe.Contract(receipt.Evidence == DispatchEvidence.Pending, NativeFailure.ContractMismatch);
            AzureLifecycleState? observedState = delete
                ? await ObserveDeleteStatusAsync(observer, name, latest.Version, token)
                 : await ObserveVersionMaterialStateAsync(observer, name,
                    (first.Version, material), (latest.Version, latestMaterial), token);
            probe.Contract(observedState is not null, NativeFailure.EffectMismatch);
            // Propagation fixtures must actually expose their declared native state.
            // No delay, replay or substituted response can manufacture a Pending row.
            probe.Contract(observedState == (pending ? AzureLifecycleState.Pending : AzureLifecycleState.Applied),
                NativeFailure.MissingPrerequisite);
            probe.Effect(NativeObservation.Matched);
            // A pending start is not permission to replay deletion or to race recovery.
            if (applied && delete) confirmAbsence = true;
            if (applied && !delete) clean = await owned.TryDeleteAsync(setup, observer);
        }
        finally
        {
            if (confirmAbsence) clean = await ConfirmAbsentAsync(observer, name);
            ReportCleanup(environment, definition, probe, clean);
        }
    }

    internal static void ReportCleanup(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, bool clean)
    {
        if (!clean) probe.MarkCleanupIncomplete();
        environment.ConfirmPrerequisite(definition.Key.Scope, "approved-sandbox-cleanup",
            clean ? NativeObservation.Matched : NativeObservation.Mismatched);
    }

    private static async Task<bool> ConfirmAbsentAsync(SecretClient observer, string name)
    {
        using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await RequireSecretAbsent(observer, name, cleanup.Token); return true; }
        catch (Exception) { return false; }
    }

    internal static async Task<AzureLifecycleState?> ObserveDeleteStatusAsync(SecretClient observer, string name,
        string latestVersion, CancellationToken token)
    {
        try
        {
            DeletedSecret measured = (await observer.GetDeletedSecretAsync(name, token)).Value;
            return measured.DeletedOn is not null &&
                HasSecretCoordinate(measured.Properties, observer.VaultUri, name, latestVersion) &&
                measured.Properties.Id is { IsAbsoluteUri: true, UserInfo.Length: 0 } id &&
                id == new Uri(observer.VaultUri, $"/secrets/{measured.Name}/{latestVersion}") &&
                measured.RecoveryId is { IsAbsoluteUri: true, UserInfo.Length: 0, Query.Length: 0, Fragment.Length: 0 } recovery &&
                recovery == new Uri(observer.VaultUri, $"/deletedsecrets/{measured.Name}")
                ? AzureLifecycleState.Applied : null;
        }
        catch (RequestFailedException error) when (error.Status == 404) { return AzureLifecycleState.Pending; }
    }

    internal static async Task RequireLifecycleStatusCleanupAsync(SecretClient setup, SecretClient observer,
        string name, CancellationToken token)
    {
        try { await setup.StartDeleteSecretAsync(name, token); }
        catch (RequestFailedException error) when (error.Status == 404) { }
        await RequireSecretAbsent(observer, name, token);
    }

    internal static async Task<AzureLifecycleState?> ObserveVersionMaterialStateAsync(SecretClient observer, string name,
        (string Version, string Material) first, (string Version, string Material) latest, CancellationToken token)
    {
        int visible = 0;
        foreach ((string version, string material) in new[] { first, latest })
        {
            try
            {
                KeyVaultSecret measured = (await observer.GetSecretAsync(name, version, token)).Value;
                if (!HasSecretCoordinate(measured.Properties, observer.VaultUri, name, version) ||
                    measured.Value != material) return null;
                visible++;
            }
            catch (RequestFailedException error) when (error.Status == 404) { }
        }
        return visible switch
        {
            2 => AzureLifecycleState.Applied,
            0 => AzureLifecycleState.Pending,
            _ => null
        };
    }

    internal static async ValueTask BackupRestore(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler = null)
    {
        bool restore = definition.Key.Operation == "a.runtime.AzureKeyVaultClient.RestoreSecretBackupAsync";
        probe.Contract(definition.Member == (restore ?
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.RestoreSecretBackupAsync(SecretKit.AzureKeyVault.AzureRestoreSecretRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)" :
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.BackupSecretAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)") &&
            (restore ? definition.Key.Variant is "precondition.None" or "precondition.CreateOnly.rejected" or
                "precondition.MatchVersion.rejected" : definition.Key.Variant == "selector.exact"),
            NativeFailure.ContractMismatch);
        probe.Contract(definition.Key.Case is "selected-contract" or "denied-authority" or
            "independent-effect" or "cancellation-boundary" ||
            restore && definition.Key.Case == "lost-response-no-replay", NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        using OwnedAzureEnvironment destination = OwnedAzureEnvironment.Create(input.GetProperty("backupDestination"));
        probe.Contract(destination.VaultUri != environment.VaultUri, NativeFailure.MissingInput);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string[] material = [Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N")];
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var sourceSetup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var sourceObserver = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        var destinationSetup = new SecretClient(destination.VaultUri, destination.Credential(NativeIdentityRole.Setup), options);
        var destinationObserver = new SecretClient(destination.VaultUri, destination.Credential(NativeIdentityRole.Observer), options);
        MutationReceipt? destinationReceipt = null;
        var seeded = new List<SecretProperties>();
        bool sourceSeedUnsettled = false;
        bool restoreObserved = false;
        try
        {
            for (int index = 0; index < material.Length; index++)
            {
                var secret = new KeyVaultSecret(name, material[index]);
                secret.Properties.Enabled = true;
                secret.Properties.ContentType = "backup-" + index;
                secret.Properties.Tags.Add("version", index.ToString(System.Globalization.CultureInfo.InvariantCulture));
                sourceSeedUnsettled = true;
                try
                {
                    seeded.Add((await sourceSetup.SetSecretAsync(secret, token)).Value.Properties);
                    sourceSeedUnsettled = false;
                }
                catch (RequestFailedException error) when (error.Status == 403)
                {
                    // An explicit denial is not an acknowledgement; any other failure stays uncertain.
                    sourceSeedUnsettled = false;
                    throw;
                }
            }
            // Neither an active nor retained deleted destination may be overwritten.
            try { await destinationObserver.GetSecretAsync(name, cancellationToken: token); probe.Contract(false, NativeFailure.MissingPrerequisite); }
            catch (RequestFailedException error) when (error.Status == 404) { }
            try { await destinationObserver.GetDeletedSecretAsync(name, token); probe.Contract(false, NativeFailure.MissingPrerequisite); }
            catch (RequestFailedException error) when (error.Status == 404) { }
            bool denied = definition.Key.Case == "denied-authority";
            bool rejected = restore && definition.Key.Variant != "precondition.None";
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, name,
                restore ? "/secrets/restore" : "/secrets/" + name + "/backup")
            {
                Hold = definition.Key.Case == "cancellation-boundary",
                Lose = definition.Key.Case == "lost-response-no-replay"
            };
            using AzureKeyVaultClient client = (restore ? destination : environment).CreateClient(denied ?
                NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name));
            var receipt = client.CreateReceipt(target);
            if (restore) destinationReceipt = receipt;
            AzureSecretBackup? setupBackup = null;
            if (restore)
            {
                byte[] bytes = (await sourceSetup.BackupSecretAsync(name, token)).Value;
                try { setupBackup = AzureSecretBackup.FromBytes(bytes); }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
            }
            using AzureSecretBackup? ownedSetupBackup = setupBackup;
            AzureSecretBackup? acquired = null;
            try
            {
                Task operation = Invoke();
                if (boundary.Hold && !rejected)
                {
                    Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                    if (winner == boundary.Observed.Task)
                        cancellation.Cancel();
                }
                bool interrupted = false;
                try { await operation; probe.Contract(!boundary.Hold || rejected, NativeFailure.ContractMismatch); }
                catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested &&
                    !token.IsCancellationRequested)
                {
                    interrupted = true;
                    probe.Contract(boundary.Observed.Task.IsCompletedSuccessfully &&
                        (!restore || receipt.Evidence == DispatchEvidence.PossiblyDispatched), NativeFailure.ContractMismatch);
                }
                if (!restore && acquired is not null)
                {
                    using AzureKeyVaultClient restoreClient = destination.CreateClient(NativeIdentityRole.Setup, wire);
                    var restoreTarget = new SecretReference(restoreClient.Authority, new AzureSecretAddress(name));
                    destinationReceipt = restoreClient.CreateReceipt(restoreTarget);
                    var restored = await restoreClient.RestoreSecretBackupAsync(
                        new(restoreTarget, acquired), destinationReceipt, token);
                    probe.Contract(restored.IsSuccess && destinationReceipt.Evidence == DispatchEvidence.Applied,
                        NativeFailure.MissingPrerequisite);
                }
                bool expectedRestored = !rejected && !denied && (restore || acquired is not null);
                await RequireSeededVersionsAsync(sourceObserver, token);
                if (expectedRestored)
                {
                    await RequireRestoredPairAsync(token);
                    restoreObserved = true;
                }
                else
                {
                    try { await destinationObserver.GetSecretAsync(name, cancellationToken: token); probe.Effect(NativeObservation.Mismatched); }
                    catch (RequestFailedException error) when (error.Status == 404) { }
                }
                // Interrupted acquisition yields no caller-owned artifact to restore.
                probe.Effect(!restore && interrupted ? NativeObservation.Unavailable : NativeObservation.Matched);

                async Task Invoke()
                {
                    if (!restore)
                    {
                        SecretOutcome<AzureSecretBackup> result = await client.BackupSecretAsync(target, cancellation.Token);
                        if (result.IsSuccess) acquired = result.Value;
                        probe.Contract(denied ? result.Error?.Category == SecretErrorCategory.Denied && boundary.LastAuthorizedStatus == 403 :
                            result.IsSuccess, NativeFailure.ContractMismatch);
                    }
                    else
                    {
                        AzureSetSecretPrecondition condition = definition.Key.Variant switch
                        {
                            "precondition.CreateOnly.rejected" => AzureSetSecretPrecondition.CreateOnly,
                            "precondition.MatchVersion.rejected" => AzureSetSecretPrecondition.MatchVersion,
                            _ => AzureSetSecretPrecondition.None
                        };
                        var result = await client.RestoreSecretBackupAsync(new(target, setupBackup!, condition), receipt, cancellation.Token);
                        probe.Contract(rejected ? result.Error?.Category == SecretErrorCategory.Unsupported && receipt.Evidence == DispatchEvidence.NotDispatched :
                            denied ? result.Error?.Category == SecretErrorCategory.Denied && boundary.LastAuthorizedStatus == 403 &&
                                receipt.Evidence == DispatchEvidence.Rejected :
                            boundary.Lose ? result.Error?.Category == SecretErrorCategory.Unknown && receipt.Evidence == DispatchEvidence.PossiblyDispatched :
                            result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied, NativeFailure.ContractMismatch);
                    }
                }
            }
            finally { acquired?.Dispose(); }
        }
        finally
        {
            DispatchEvidence destinationEvidence = destinationReceipt?.Evidence ?? DispatchEvidence.NotDispatched;
            bool clean = true;
            if (destinationEvidence == DispatchEvidence.Applied && restoreObserved)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                try
                {
                    // Recheck before releasing the source. This does not make the name-based delete atomic.
                    await RequireSeededVersionsAsync(sourceObserver, cleanup.Token);
                    await RequireRestoredPairAsync(cleanup.Token);
                    await DeleteAndRequireAbsenceAsync(destinationSetup, destinationObserver, cleanup.Token);
                }
                catch (Exception) { clean = false; }
            }
            else if (destinationEvidence is not (DispatchEvidence.NotDispatched or DispatchEvidence.Rejected))
                clean = false;

            using var sourceCleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                if (sourceSeedUnsettled || seeded.Count == 0)
                {
                    clean = false;
                }
                else
                {
                    await RequireSeededVersionsAsync(sourceObserver, sourceCleanup.Token);
                    var remaining = seeded.Select(s => s.Version).ToHashSet(StringComparer.Ordinal);
                    if (remaining.Count != seeded.Count)
                        throw new NativeCaseFailureException("cleanup-incomplete");
                    await foreach (SecretProperties version in sourceObserver.GetPropertiesOfSecretVersionsAsync(name, sourceCleanup.Token))
                        if (!HasSecretCoordinate(version, sourceObserver.VaultUri, name, version.Version) ||
                            !remaining.Remove(version.Version))
                            throw new NativeCaseFailureException("cleanup-incomplete");
                    if (remaining.Count != 0)
                        throw new NativeCaseFailureException("cleanup-incomplete");
                    await DeleteAndRequireAbsenceAsync(sourceSetup, sourceObserver, sourceCleanup.Token);
                }
            }
            catch (Exception) { clean = false; }
            ReportCleanup(environment, definition, probe, clean);
        }

        async Task RequireSeededVersionsAsync(SecretClient observer, CancellationToken observationToken)
        {
            for (int index = 0; index < seeded.Count; index++)
            {
                SecretProperties expected = seeded[index];
                if (!HasSecretCoordinate(expected, sourceSetup.VaultUri, name, expected.Version))
                    throw new NativeCaseFailureException("effect-mismatch");
                KeyVaultSecret actual = (await observer.GetSecretAsync(name, expected.Version, observationToken)).Value;
                if (actual.Value != material[index] ||
                    !HasSecretCoordinate(actual.Properties, observer.VaultUri, name, expected.Version) ||
                    !MatchesMetadata(actual.Properties, expected, null))
                    throw new NativeCaseFailureException("effect-mismatch");
            }
        }

        async Task RequireRestoredPairAsync(CancellationToken observationToken)
        {
            await RequireSeededVersionsAsync(destinationObserver, observationToken);
            _ = await ObserveVersionPairAsync(destinationObserver, name, seeded[0].Version, seeded[1].Version, observationToken);
        }

        async Task DeleteAndRequireAbsenceAsync(SecretClient setup, SecretClient observer, CancellationToken cleanupToken)
        {
            try { await setup.StartDeleteSecretAsync(name, cleanupToken); }
            catch (RequestFailedException error) when (error.Status is 404 or 409) { }
            await RequireSecretAbsent(observer, name, cleanupToken);
        }
    }

    private static async ValueTask LifecycleMutation(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler)
    {
        string method = definition.Key.Operation["a.runtime.AzureKeyVaultClient.".Length..];
        bool delete = method == "StartDeleteSecretAsync", purge = method == "PurgeDeletedSecretAsync";
        probe.Contract(definition.Member == "SecretKit.AzureKeyVault.AzureKeyVaultClient." + method +
            "(SecretKit.Core.SecretReference,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)" &&
            definition.Key.Variant == "input.target" && definition.Key.Case is "selected-contract" or
                "independent-effect" or "denied-authority" or "cancellation-boundary" or "lost-response-no-replay",
            NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        if (purge)
            probe.Contract(input.GetProperty("allowOwnedSecretPurge").GetBoolean(), NativeFailure.MissingPrerequisite);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string material = Guid.NewGuid().ToString("N");
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var setup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var observer = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        var owned = new AzureKeyVaultClientEffects.CleanupEvidence(setup.VaultUri, name);
        bool clean = false;
        try
        {
            await owned.SeedAsync(setup, new(name, material), token);
            var latest = await owned.SeedAsync(setup, new(name, Guid.NewGuid().ToString("N")), token);
            await owned.RequireOwnedAsync(observer, token);
            if (!delete)
            {
                await setup.StartDeleteSecretAsync(name, token);
                probe.Contract(await ObserveDeleteStatusAsync(observer, name, latest.Properties.Version, token) ==
                    AzureLifecycleState.Applied, NativeFailure.ObserverUnavailable);
            }
            bool denied = definition.Key.Case == "denied-authority";
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, name,
                delete ? "/secrets/" + name : "/deletedsecrets/" + name)
            {
                Hold = definition.Key.Case == "cancellation-boundary",
                Lose = definition.Key.Case == "lost-response-no-replay"
            };
            using AzureKeyVaultClient client = environment.CreateClient(denied ?
                NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name));
            var receipt = client.CreateReceipt(target);
            AzureLifecycleOperation? recovery = null;
            Task operation = Invoke();
            if (boundary.Hold)
            {
                Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            try { await operation; probe.Contract(!boundary.Hold, NativeFailure.ContractMismatch); }
            catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested &&
                !token.IsCancellationRequested)
            {
                probe.Contract(boundary.Observed.Task.IsCompletedSuccessfully &&
                    receipt.Evidence == DispatchEvidence.PossiblyDispatched, NativeFailure.ContractMismatch);
            }
            bool expectActive = denied ? delete : !delete && !purge;
            if (expectActive)
            {
                if (recovery is not null)
                {
                    var status = await client.CheckLifecycleStatusAsync(recovery, token);
                    probe.Contract(status.IsSuccess && status.Value.State == AzureLifecycleState.Applied,
                        NativeFailure.ObserverUnavailable);
                }
                await owned.RequireOwnedAsync(observer, token);
            }
            else
            {
                try { await observer.GetSecretAsync(name, cancellationToken: token); probe.Effect(NativeObservation.Mismatched); }
                catch (RequestFailedException error) when (error.Status == 404) { }
            }
            bool expectDeleted = denied ? !delete : delete;
            var deleted = await ObserveDeleteStatusAsync(observer, name, latest.Properties.Version, token);
            probe.Effect(deleted == (expectDeleted ? AzureLifecycleState.Applied : AzureLifecycleState.Pending)
                ? NativeObservation.Matched : deleted == AzureLifecycleState.Pending
                    ? NativeObservation.Unavailable : NativeObservation.Mismatched);
            if (receipt.Evidence == DispatchEvidence.PossiblyDispatched) return;
            // Only a definitive denial or the original, observed recovery can leave active owned versions.
            clean = expectActive ? (denied || recovery is not null) && await owned.TryDeleteAsync(setup, observer)
                : await ConfirmAbsentAsync(observer, name);

            async Task Invoke()
            {
                ObservedCall status;
                if (purge) status = (await client.PurgeDeletedSecretAsync(target, receipt, cancellation.Token)).ToObservation();
                else
                {
                    SecretOutcome<AzureLifecycleResult> result = delete ?
                        await client.StartDeleteSecretAsync(target, receipt, cancellation.Token) :
                        await client.StartRecoverDeletedSecretAsync(target, receipt, cancellation.Token);
                    status = result.ToObservation();
                    if (result.IsSuccess)
                    {
                        probe.Contract(result.Value.State == AzureLifecycleState.Pending &&
                            result.Value.Operation.Kind == (delete ? AzureLifecycleKind.Delete : AzureLifecycleKind.Recover),
                            NativeFailure.ContractMismatch);
                        if (!delete) recovery = result.Value.Operation;
                    }
                }
                probe.Contract(denied ? status == ObservedCall.Rejected(SecretErrorCategory.Denied) && boundary.LastAuthorizedStatus == 403 &&
                    receipt.Evidence == DispatchEvidence.Rejected :
                    boundary.Lose ? status == ObservedCall.Rejected(SecretErrorCategory.Unknown) && receipt.Evidence == DispatchEvidence.PossiblyDispatched :
                    status == ObservedCall.Accepted && receipt.Evidence == (purge ? DispatchEvidence.Applied : DispatchEvidence.Pending),
                    NativeFailure.ContractMismatch);
            }
        }
        finally
        {
            ReportCleanup(environment, definition, probe, clean);
        }
    }

    private static async ValueTask Deleted(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler)
    {
        bool inventory = definition.Key.Operation == "a.runtime.AzureKeyVaultClient.GetDeletedSecretsAsync";
        probe.Contract(definition.Member == (inventory ?
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.GetDeletedSecretsAsync(SecretKit.AzureKeyVault.AzureInventoryScope,System.Threading.CancellationToken)" :
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.GetDeletedSecretAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)"),
            NativeFailure.ContractMismatch);
        probe.Contract((inventory ? definition.Key.Variant is "selector.exact" or "page.complete" or
                "page.page-budget" or "page.item-budget" : definition.Key.Variant == "selector.exact") &&
            definition.Key.Case is "selected-contract" or "independent-effect" or "denied-authority" or
                "cancellation-boundary", NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var setup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var observer = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        var names = new List<string>();
        bool setupUnsettled = false;
        try
        {
            int count = inventory && definition.Key.Variant == "page.page-budget" ? 26 : inventory ? 2 : 1;
            for (int index = 0; index < count; index++)
            {
                string name = sandbox + "-" + Guid.NewGuid().ToString("N");
                setupUnsettled = true;
                var owned = new AzureKeyVaultClientEffects.CleanupEvidence(setup.VaultUri, name);
                var seed = await owned.SeedAsync(setup, new(name, Guid.NewGuid().ToString("N")), token);
                await owned.RequireOwnedAsync(observer, token);
                await setup.StartDeleteSecretAsync(name, token);
                // One observation only. Native propagation is not made deterministic by sleeping.
                probe.Contract(await ObserveDeleteStatusAsync(observer, name, seed.Properties.Version, token) ==
                    AzureLifecycleState.Applied, NativeFailure.ObserverUnavailable);
                names.Add(name);
                setupUnsettled = false;
            }
            string selected = names[0];
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, selected,
                inventory ? "/deletedsecrets" : "/deletedsecrets/" + selected)
            { Hold = definition.Key.Case == "cancellation-boundary" };
            using AzureKeyVaultClient client = environment.CreateClient(definition.Key.Case == "denied-authority"
                ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            Task operation = Invoke();
            if (boundary.Hold)
            {
                Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            try { await operation; probe.Contract(!boundary.Hold, NativeFailure.ContractMismatch); }
            catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested &&
                !token.IsCancellationRequested)
            { probe.Contract(boundary.Observed.Task.IsCompletedSuccessfully, NativeFailure.ContractMismatch); }
            foreach (string name in names)
            {
                DeletedSecret deleted = (await observer.GetDeletedSecretAsync(name, token)).Value;
                probe.Effect(deleted.Name == name && deleted.DeletedOn is not null &&
                    deleted.ScheduledPurgeDate is not null ? NativeObservation.Matched : NativeObservation.Mismatched);
            }

            async Task Invoke()
            {
                if (!inventory)
                {
                    var target = new SecretReference(client.Authority, new AzureSecretAddress(selected));
                    SecretOutcome<AzureSecretMetadata> result = await client.GetDeletedSecretAsync(target, cancellation.Token);
                    if (definition.Key.Case == "denied-authority")
                        probe.Contract(result.Error?.Category == SecretErrorCategory.Denied && boundary.LastAuthorizedStatus == 403,
                            NativeFailure.ContractMismatch);
                    else
                    {
                        probe.Contract(result.IsSuccess, NativeFailure.ContractMismatch);
                        DeletedSecret measured = (await observer.GetDeletedSecretAsync(selected, token)).Value;
                        probe.Effect(DeletedMatches(result.Value, measured) ?
                            NativeObservation.Matched : NativeObservation.Mismatched);
                    }
                    return;
                }
                JsonElement limits = input.GetProperty("inventory");
                int pages = definition.Key.Variant == "page.page-budget" ? 1 : limits.GetProperty("maximumPages").GetInt32();
                int items = definition.Key.Variant == "page.item-budget" ? 1 : limits.GetProperty("maximumItems").GetInt32();
                SecretOutcome<AzureNativeInventory> list = await client.GetDeletedSecretsAsync(
                    new AzureInventoryScope(client.Authority, pages, items), cancellation.Token);
                if (definition.Key.Case == "denied-authority")
                    probe.Contract(list.Error?.Category == SecretErrorCategory.Denied && boundary.LastAuthorizedStatus == 403,
                        NativeFailure.ContractMismatch);
                else
                {
                    probe.Contract(list.IsSuccess, NativeFailure.ContractMismatch);
                    var measured = new List<DeletedSecret>();
                    await foreach (DeletedSecret deleted in observer.GetDeletedSecretsAsync(token)) measured.Add(deleted);
                    bool complete = definition.Key.Variant is "selector.exact" or "page.complete";
                    probe.Contract(list.Value.IsComplete == complete && list.Value.Items.Count <= items,
                        NativeFailure.ContractMismatch);
                    probe.Effect(list.Value.Items.All(m => measured.Any(d => DeletedMatches(m, d))) &&
                        (complete ? list.Value.Items.Count == measured.Count : list.Value.Items.Count < measured.Count)
                        ? NativeObservation.Matched : NativeObservation.Mismatched);
                }
            }
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            bool clean = !setupUnsettled;
            foreach (string name in names)
            {
                try
                {
                    await RequireSecretAbsent(observer, name, cleanup.Token);
                }
                catch (Exception) { clean = false; }
            }
            ReportCleanup(environment, definition, probe, clean);
        }
    }

    private static bool DeletedMatches(AzureSecretMetadata actual, DeletedSecret measured) =>
        actual.Reference.Address is AzureSecretAddress address && address.Name == measured.Name &&
        address.Version == measured.Properties.Version && actual.DeletedOn == measured.DeletedOn &&
        actual.ScheduledPurgeOn == measured.ScheduledPurgeDate && actual.Enabled == measured.Properties.Enabled &&
        actual.NotBefore == measured.Properties.NotBefore && actual.ExpiresOn == measured.Properties.ExpiresOn &&
        actual.ContentType == measured.Properties.ContentType && actual.Tags.Count == measured.Properties.Tags.Count &&
        actual.Tags.All(t => measured.Properties.Tags.TryGetValue(t.Key, out string? value) && value == t.Value);

    internal static AzureUpdatePropertiesRequest Patch(SecretReference target, string variant, DateTimeOffset now)
    {
        bool? enabled = null;
        DateTimeOffset? notBefore = null, expiresOn = null;
        string? contentType = null;
        IReadOnlyDictionary<string, string>? tags = null;
        AzureSetSecretPrecondition precondition = AzureSetSecretPrecondition.None;
        switch (variant)
        {
            case "precondition.None":
            case "AzureUpdatePropertiesRequest.precondition.None":
                contentType = "patched"; break;
            case "precondition.CreateOnly.rejected":
            case "AzureUpdatePropertiesRequest.precondition.CreateOnly":
                precondition = AzureSetSecretPrecondition.CreateOnly; break;
            case "precondition.MatchVersion.rejected":
            case "AzureUpdatePropertiesRequest.precondition.MatchVersion":
                precondition = AzureSetSecretPrecondition.MatchVersion; break;
            case "AzureUpdatePropertiesRequest.enabled.omitted":
            case "AzureUpdatePropertiesRequest.notBefore.omitted":
            case "AzureUpdatePropertiesRequest.expiresOn.omitted":
            case "AzureUpdatePropertiesRequest.contentType.omitted":
            case "tags.omitted":
                break;
            case "AzureUpdatePropertiesRequest.enabled.false": enabled = false; break;
            case "AzureUpdatePropertiesRequest.enabled.true": enabled = true; break;
            case "AzureUpdatePropertiesRequest.notBefore.value": notBefore = now.AddDays(-2); break;
            case "AzureUpdatePropertiesRequest.expiresOn.value": expiresOn = now.AddDays(3); break;
            case "AzureUpdatePropertiesRequest.contentType.value": contentType = "patched"; break;
            case "tags.nonempty": tags = new Dictionary<string, string> { ["changed"] = "value" }; break;
            case "tags.empty.clear": tags = new Dictionary<string, string>(); break;
            default: throw new NativeCaseFailureException("missing-input");
        }
        return new(target, enabled, notBefore, expiresOn, contentType, tags, precondition);
    }

    internal static async ValueTask UpdateProperties(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler = null)
    {
        probe.Contract(definition.Member ==
            "SecretKit.AzureKeyVault.AzureKeyVaultClient.UpdatePropertiesAsync(SecretKit.AzureKeyVault.AzureUpdatePropertiesRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)" &&
            definition.Key.Case is "selected-contract" or "independent-effect" or "denied-authority" or
                "cancellation-boundary" or "lost-response-no-replay", NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string material = Guid.NewGuid().ToString("N");
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        // Validate the selected variant before acquiring provider authority.
        using AzureKeyVaultClient validationClient = environment.CreateClient(NativeIdentityRole.Runtime);
        var validationTarget = new SecretReference(validationClient.Authority,
            new AzureSecretAddress(name, "11111111111111111111111111111111"));
        string latestMaterial = Guid.NewGuid().ToString("N");
        _ = Patch(validationTarget, definition.Key.Variant, now);
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var setup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var observer = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        bool clean = false;
        try
        {
            // A different latest version catches accidentally updating latest instead of the exact selector.
            var seed = new KeyVaultSecret(name, material);
            seed.Properties.Enabled = definition.Key.Variant != "AzureUpdatePropertiesRequest.enabled.true";
            seed.Properties.NotBefore = now.AddDays(-1);
            seed.Properties.ExpiresOn = now.AddDays(2);
            seed.Properties.ContentType = "baseline";
            seed.Properties.Tags.Add("baseline", "value");
            SecretProperties first = (await setup.SetSecretAsync(seed, token)).Value.Properties;
            probe.Contract(ExactSeed(first), NativeFailure.MissingPrerequisite);
            var latestSeed = new KeyVaultSecret(name, latestMaterial);
            latestSeed.Properties.Tags.Add("baseline", "latest");
            SecretProperties latest = (await setup.SetSecretAsync(latestSeed, token)).Value.Properties;
            probe.Contract(ExactSeed(latest) && first.Version != latest.Version, NativeFailure.MissingPrerequisite);
            var (before, latestBefore) = await ObserveVersionPairAsync(observer, name, first.Version, latest.Version, token);
            probe.Contract(before.Tags.Count == 1 && before.Tags.TryGetValue("baseline", out string? targetTag) &&
                targetTag == "value" && latestBefore.Tags.Count == 1 &&
                latestBefore.Tags.TryGetValue("baseline", out string? latestTag) && latestTag == "latest",
                NativeFailure.ContractMismatch);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, name)
            {
                Hold = definition.Key.Case == "cancellation-boundary",
                Lose = definition.Key.Case == "lost-response-no-replay"
            };
            using AzureKeyVaultClient client = environment.CreateClient(definition.Key.Case == "denied-authority"
                ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name, first.Version));
            AzureUpdatePropertiesRequest request = Patch(target, definition.Key.Variant, now);
            bool rejected = request.Precondition != AzureSetSecretPrecondition.None;
            var receipt = client.CreateReceipt(target);
            Task<SecretOutcome<AzureSecretMetadata>> operation =
                client.UpdatePropertiesAsync(request, receipt, cancellation.Token).AsTask();
            if (boundary.Hold && !rejected)
            {
                Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            bool denied = definition.Key.Case == "denied-authority";
            bool applied = false;
            try
            {
                SecretOutcome<AzureSecretMetadata> result = await operation;
                probe.Contract(rejected ? result.Error?.Category == SecretErrorCategory.Unsupported &&
                    receipt.Evidence == DispatchEvidence.NotDispatched :
                    denied ? AzureKeyVaultClientEffects.DeniedMutationMatches(result.ToObservation(),
                        boundary.LastAuthorizedStatus, receipt.Evidence) :
                    boundary.Lose ? result.Error?.Category == SecretErrorCategory.Unknown &&
                        receipt.Evidence == DispatchEvidence.PossiblyDispatched :
                    !boundary.Hold && result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied,
                    NativeFailure.ContractMismatch);
                applied = !rejected && !denied;
                if (result.IsSuccess)
                    probe.Contract(result.Value.Reference.Address is AzureSecretAddress address &&
                        address.Name == name && address.Version == first.Version, NativeFailure.ContractMismatch);
            }
            catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested &&
                !token.IsCancellationRequested)
            {
                probe.Contract(!rejected && receipt.Evidence == DispatchEvidence.PossiblyDispatched &&
                    boundary.Observed.Task.IsCompletedSuccessfully, NativeFailure.ContractMismatch);
                // This boundary is after the authorized PATCH response, not before dispatch.
                applied = true;
            }
            bool settled = receipt.Evidence is DispatchEvidence.Applied or DispatchEvidence.Rejected or DispatchEvidence.NotDispatched;
            AzureUpdatePropertiesRequest? appliedPatch = applied ? request : null;
            await ObservePropertyUpdateAsync(settled ? setup : null, observer, (first.Id, before, material),
                (latestBefore, latestMaterial), appliedPatch, probe, token);
            if (!settled) return;

            // Deletion affects every version. Recheck material and the complete inventory
            // after effect observation, as close to the non-atomic name delete as possible.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                if (await ObserveVersionMaterialStateAsync(observer, name, (first.Version, material),
                    (latest.Version, latestMaterial), cleanup.Token) != AzureLifecycleState.Applied) return;
                var (current, latestCurrent) = await ObserveVersionPairAsync(observer, name, first.Version,
                    latest.Version, cleanup.Token);
                if (!MatchesMetadata(current, before, appliedPatch, restored: true) ||
                    !Matches(latestCurrent, latestBefore, null)) return;
                try { await setup.StartDeleteSecretAsync(name, cleanup.Token); }
                catch (RequestFailedException error) when (error.Status == 404) { }
                await RequireSecretAbsent(observer, name, cleanup.Token);
                clean = true;
            }
            catch (Exception) { clean = false; }
        }
        finally
        {
            ReportCleanup(environment, definition, probe, clean);
        }

        bool ExactSeed(SecretProperties properties) =>
            HasSecretCoordinate(properties, environment.VaultUri, name, properties.Version) &&
            properties.Version.Length == 32 && properties.Version.All(char.IsAsciiHexDigit) &&
            properties.Id.AbsolutePath == $"/secrets/{properties.Name}/{properties.Version}";
    }

    internal static async Task ObservePropertyUpdateAsync(SecretClient? setup, SecretClient observer,
        (Uri SeedId, SecretProperties Properties, string Material) selected,
        (SecretProperties Properties, string Material) latest,
        AzureUpdatePropertiesRequest? appliedPatch, NativeCaseProbe probe, CancellationToken token)
    {
        string name = selected.Properties.Name;
        var (after, latestAfter) = await ObserveVersionPairAsync(
            observer, name, selected.Properties.Version, latest.Properties.Version, token);
        if (!Matches(after, selected.Properties, appliedPatch) || !Matches(latestAfter, latest.Properties, null))
            probe.Effect(NativeObservation.Mismatched);
        // Disabled values cannot be fetched. Restore only the owned version's enable
        // flag through setup after observing it, then independently verify unchanged material.
        if (after.Enabled == false)
        {
            if (setup is null) throw new NativeCaseFailureException("observer-unavailable");
            SecretProperties restored = (await setup.UpdateSecretPropertiesAsync(
                new SecretProperties(selected.SeedId) { Enabled = true }, token)).Value;
            if (restored.Id != selected.SeedId || restored.Enabled != true) probe.Effect(NativeObservation.Mismatched);
        }
        AzureLifecycleState? materialState = await ObserveVersionMaterialStateAsync(observer, name,
            (selected.Properties.Version, selected.Material), (latest.Properties.Version, latest.Material), token);
        probe.Effect(materialState == AzureLifecycleState.Applied
            ? NativeObservation.Matched : NativeObservation.Mismatched);
    }

    internal static async Task RequireSecretAbsent(SecretClient observer, string name, CancellationToken token)
    {
        try
        {
            await observer.GetSecretAsync(name, cancellationToken: token);
            throw new NativeCaseFailureException("cleanup-incomplete");
        }
        catch (RequestFailedException error) when (error.Status == 404) { }
        await foreach (SecretProperties secret in observer.GetPropertiesOfSecretsAsync(token))
            if (secret.Id is null || string.IsNullOrWhiteSpace(secret.Name) ||
                secret.VaultUri != observer.VaultUri ||
                string.Equals(secret.Name, name, StringComparison.OrdinalIgnoreCase))
                throw new NativeCaseFailureException("cleanup-incomplete");
    }

    internal static async Task<(SecretProperties Selected, SecretProperties Latest)> ObserveVersionPairAsync(
        SecretClient observer, string name, string selectedVersion, string latestVersion, CancellationToken token)
    {
        SecretProperties? selected = null, latest = null;
        await foreach (SecretProperties property in observer.GetPropertiesOfSecretVersionsAsync(name, token))
        {
            if (HasSecretCoordinate(property, observer.VaultUri, name, selectedVersion) && selected is null)
                selected = property;
            else if (selectedVersion != latestVersion &&
                HasSecretCoordinate(property, observer.VaultUri, name, latestVersion) && latest is null)
                latest = property;
            else
                throw new NativeCaseFailureException("effect-mismatch");
        }
        if (selected is null || latest is null)
            throw new NativeCaseFailureException("effect-mismatch");
        return (selected, latest);
    }

    internal static bool HasSecretCoordinate(SecretProperties property, Uri vault, string name, string version) =>
        property.Id is { IsAbsoluteUri: true, UserInfo.Length: 0, Query.Length: 0, Fragment.Length: 0 } &&
        property.VaultUri == vault && string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrWhiteSpace(version) && property.Version == version;

    internal static bool MatchesRestoredVersion(SecretProperties actual, SecretProperties source, Uri destinationVault) =>
        HasSecretCoordinate(actual, destinationVault, source.Name, source.Version) &&
        MatchesMetadata(actual, source, null);

    internal static bool Matches(SecretProperties actual, SecretProperties before, AzureUpdatePropertiesRequest? patch) =>
        HasSecretCoordinate(actual, before.VaultUri, before.Name, before.Version) &&
        MatchesMetadata(actual, before, patch);

    private static bool MatchesMetadata(SecretProperties actual, SecretProperties before,
        AzureUpdatePropertiesRequest? patch, bool restored = false)
    {
        IReadOnlyDictionary<string, string> tags = patch?.Tags ?? new Dictionary<string, string>(before.Tags);
        bool? enabled = patch?.Enabled ?? before.Enabled;
        if (restored && enabled == false) enabled = true;
        return before.Tags.Count > 0 &&
            actual.Enabled == enabled &&
            actual.NotBefore == (patch?.NotBefore ?? before.NotBefore) &&
            actual.ExpiresOn == (patch?.ExpiresOn ?? before.ExpiresOn) &&
            actual.ContentType == (patch?.ContentType ?? before.ContentType) &&
            actual.Tags.Count == tags.Count && tags.All(t => actual.Tags.TryGetValue(t.Key, out string? v) && v == t.Value);
    }

    private static async ValueTask Versions(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler)
    {
        bool exact = definition.Key.Operation == "a.runtime.AzureKeyVaultClient.GetSecretVersionAsync";
        string member = exact ? "GetSecretVersionAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)"
            : "GetSecretVersionsAsync(SecretKit.Core.SecretReference,SecretKit.AzureKeyVault.AzureInventoryScope,System.Threading.CancellationToken)";
        probe.Contract(definition.Member == "SecretKit.AzureKeyVault.AzureKeyVaultClient." + member,
            NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureNativeLifecycle");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string material = Guid.NewGuid().ToString("N");
        using var http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false },
            disposeHandler: handler is null);
        var wire = new HttpClientTransport(http);
        var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V2025_07_01) { Transport = wire };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        var setup = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Setup), options);
        var observer = new SecretClient(environment.VaultUri, environment.Credential(NativeIdentityRole.Observer), options);
        var seeded = new List<SecretProperties>();
        var owned = new AzureKeyVaultClientEffects.CleanupEvidence(setup.VaultUri, name);
        bool clean = false;
        try
        {
            int count = exact ? 1 : definition.Key.Variant == "page.page-budget" ? 26 : 2;
            for (int index = 0; index < count; index++)
            {
                var secret = new KeyVaultSecret(name, material);
                secret.Properties.Enabled = true;
                DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                if (exact)
                {
                    switch (definition.Key.Variant)
                    {
                        case "version.exact.valid": break;
                        case "version.exact.disabled": secret.Properties.Enabled = false; break;
                        case "version.exact.not-yet-valid": secret.Properties.NotBefore = now.AddDays(1); break;
                        case "version.exact.expired": secret.Properties.ExpiresOn = now.AddDays(-1); break;
                        default: throw new NativeCaseFailureException("missing-input");
                    }
                }
                seeded.Add((await owned.SeedAsync(setup, secret, token)).Properties);
            }
            var before = new List<SecretProperties>();
            await foreach (SecretProperties property in observer.GetPropertiesOfSecretVersionsAsync(name, token))
                before.Add(property);
            probe.Contract(before.Count == count && seeded.All(s => before.Any(p => p.Version == s.Version)),
                NativeFailure.MissingPrerequisite);
            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new AzureKeyVaultClientEffects.ResponseBoundary(wire, name)
            {
                Hold = definition.Key.Case == "cancellation-boundary"
            };
            using AzureKeyVaultClient client = environment.CreateClient(definition.Key.Case == "denied-authority"
                ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name,
                exact ? seeded[0].Version : null));
            Task operation = Invoke();
            if (boundary.Hold)
            {
                Task winner = await Task.WhenAny(operation, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            try
            {
                await operation;
                probe.Contract(!boundary.Hold, NativeFailure.ContractMismatch);
            }
            catch (OperationCanceledException) when (boundary.Hold && cancellation.IsCancellationRequested)
            {
                probe.Contract(true, NativeFailure.ContractMismatch);
            }
            var after = new List<SecretProperties>();
            await foreach (SecretProperties property in observer.GetPropertiesOfSecretVersionsAsync(name, token))
                after.Add(property);
            probe.Effect(after.Count == before.Count && before.All(b => after.Any(a =>
                a.Version == b.Version && a.Enabled == b.Enabled && a.NotBefore == b.NotBefore &&
                a.ExpiresOn == b.ExpiresOn)) ? NativeObservation.Matched : NativeObservation.Mismatched);
            if (seeded[0].Enabled == true && seeded[0].NotBefore is null && seeded[0].ExpiresOn is null)
            {
                foreach (SecretProperties property in after)
                {
                    KeyVaultSecret independentlyRead = (await observer.GetSecretAsync(name, property.Version, token)).Value;
                    probe.Effect(independentlyRead.Value == material ? NativeObservation.Matched : NativeObservation.Mismatched);
                }
            }

            clean = await owned.TryDeleteAsync(setup, observer);

            async Task Invoke()
            {
                if (exact)
                {
                    SecretOutcome<SecretRead> result = await client.GetSecretVersionAsync(target, cancellation.Token);
                    if (result.IsSuccess)
                    {
                        using SecretRead read = result.Value;
                        SecretValidity validity = definition.Key.Variant switch
                        {
                            "version.exact.valid" => SecretValidity.Valid,
                            "version.exact.disabled" => SecretValidity.Disabled,
                            "version.exact.not-yet-valid" => SecretValidity.NotYetValid,
                            "version.exact.expired" => SecretValidity.Expired,
                            _ => throw new NativeCaseFailureException("missing-input")
                        };
                        probe.Contract(definition.Key.Case != "denied-authority" &&
                            read.Material.Reveal() == material && read.Observation.Validity == validity,
                            NativeFailure.ContractMismatch);
                    }
                    else probe.Contract(result.Error?.Category == SecretErrorCategory.Denied && boundary.LastAuthorizedStatus == 403 &&
                        (definition.Key.Case == "denied-authority" || definition.Key.Variant != "version.exact.valid"),
                        NativeFailure.ContractMismatch);
                }
                else
                {
                    JsonElement limits = input.GetProperty("inventory");
                    int pages = definition.Key.Variant == "page.page-budget" ? 1 : limits.GetProperty("maximumPages").GetInt32();
                    int items = definition.Key.Variant == "page.item-budget" ? 1 : limits.GetProperty("maximumItems").GetInt32();
                    SecretOutcome<AzureNativeInventory> result = await client.GetSecretVersionsAsync(target,
                        new AzureInventoryScope(client.Authority, pages, items), cancellation.Token);
                    if (definition.Key.Case == "denied-authority")
                        probe.Contract(result.Error?.Category == SecretErrorCategory.Denied, NativeFailure.ContractMismatch);
                    else
                    {
                        probe.Contract(result.IsSuccess, NativeFailure.ContractMismatch);
                        bool complete = definition.Key.Variant is "selector.exact" or "page.complete";
                        probe.Contract(result.Value.IsComplete == complete && result.Value.Items.Count <= items &&
                            result.Value.Items.All(i => i.Reference.Address is AzureSecretAddress a &&
                                a.Name == name && before.Any(p => p.Version == a.Version &&
                                    p.Enabled == i.Enabled && p.NotBefore == i.NotBefore && p.ExpiresOn == i.ExpiresOn)),
                            NativeFailure.ContractMismatch);
                        probe.Effect(AzureKeyVaultClientEffects.InventoryMatches(result.Value.Items.Select(i =>
                            (AzureSecretAddress)i.Reference.Address).Select(a => (a.Name, a.Version)).ToArray(),
                            before.Select(p => (name, (string?)p.Version)).ToArray(), complete) ?
                            NativeObservation.Matched : NativeObservation.Mismatched);
                    }
                }
            }
        }
        finally
        {
            ReportCleanup(environment, definition, probe, clean);
        }
    }
}
