using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

internal static class AzureKeyVaultClientEffects
{
    internal static bool DeniedMutationMatches(ObservedCall status, int? httpStatus, DispatchEvidence evidence) =>
        httpStatus == 403 && (status == ObservedCall.Rejected(SecretErrorCategory.Denied) && evidence == DispatchEvidence.Rejected ||
            status == ObservedCall.Rejected(SecretErrorCategory.Unknown) && evidence == DispatchEvidence.PossiblyDispatched);

    internal static bool InventoryMatches(IReadOnlyList<(string Name, string? Version)> actual,
        IReadOnlyList<(string Name, string? Version)> observed, bool complete)
    {
        var actualSet = actual.ToHashSet();
        var observedSet = observed.ToHashSet();
        return actualSet.Count == actual.Count && observedSet.Count == observed.Count &&
            (complete ? actualSet.SetEquals(observedSet) : actualSet.IsProperSubsetOf(observedSet));
    }

    private const string Prefix = "a.runtime.AzureKeyVaultClient.";
    private sealed record SeedEvidence(string Material, bool? Enabled, DateTimeOffset? NotBefore, DateTimeOffset? ExpiresOn)
    {
        public override string ToString() => "[SeedEvidence]";
    }
    internal sealed class CleanupEvidence(Uri vault, string name)
    {
        private readonly Dictionary<string, SeedEvidence> versions = new(StringComparer.Ordinal);
        private bool unsettled;

        internal bool RecordApplied(string version, string material) =>
            version.Length == 32 && version.All(char.IsAsciiHexDigit) &&
            versions.TryAdd(version, new(material, true, null, null));

        internal async Task<KeyVaultSecret> SeedAsync(SecretClient setup, KeyVaultSecret seed, CancellationToken token)
        {
            if (setup.VaultUri != vault || seed.Name != name) throw new NativeCaseFailureException("missing-prerequisite");
            seed.Properties.Enabled ??= true;
            unsettled = true;
            KeyVaultSecret acknowledged;
            try { acknowledged = (await setup.SetSecretAsync(seed, token)).Value; }
            catch (RequestFailedException error) when (error.Status == 403)
            {
                unsettled = false;
                throw;
            }
            string version = acknowledged.Properties.Version;
            if (!ExactCoordinate(acknowledged.Properties, vault, name, version) ||
                !versions.TryAdd(version, new(seed.Value, seed.Properties.Enabled,
                    seed.Properties.NotBefore, seed.Properties.ExpiresOn)))
                throw new NativeCaseFailureException("missing-prerequisite");
            unsettled = false;
            return acknowledged;
        }

        internal async Task RequireOwnedAsync(SecretClient observer, CancellationToken token)
        {
            if (observer.VaultUri != vault || unsettled || versions.Count == 0)
                throw new NativeCaseFailureException("missing-prerequisite");
            foreach (var (version, expected) in versions)
            {
                try
                {
                    var actual = (await observer.GetSecretAsync(name, version, token)).Value;
                    if (!ExactCoordinate(actual.Properties, observer.VaultUri, name, version) ||
                        !MatchesValidity(actual.Properties, expected) || actual.Value != expected.Material)
                        throw new NativeCaseFailureException("effect-mismatch");
                }
                catch (RequestFailedException error) when (error.Status == 403 &&
                    (expected.Enabled == false || expected.NotBefore is not null || expected.ExpiresOn is not null))
                { /* Exact inventory validity is the witness for a deliberately restricted seed. */ }
            }
            // The final complete inventory narrows the race with a non-atomic name delete.
            var observed = await Versions(observer, name, NativeFailure.EffectMismatch, token);
            if (observed.Count != versions.Count) throw new NativeCaseFailureException("effect-mismatch");
            foreach (var (version, expected) in versions)
                if (!observed.TryGetValue(version, out SecretProperties? properties) ||
                    !ExactCoordinate(properties, observer.VaultUri, name, version) ||
                    !MatchesValidity(properties, expected))
                    throw new NativeCaseFailureException("effect-mismatch");
        }

        internal async Task<bool> TryDeleteAsync(SecretClient setup, SecretClient observer)
        {
            if (setup.VaultUri != vault) return false;
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                await RequireOwnedAsync(observer, cleanup.Token);
                await AzureNativeLifecycleEffects.RequireLifecycleStatusCleanupAsync(setup, observer, name, cleanup.Token);
                return true;
            }
            catch (Exception) { return false; }
        }
    }

    public static void Register(NativeCaseRegistry registry, OwnedAzureEnvironment environment,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        foreach (NativeCaseDefinition definition in expected.Where(d => d.Key.Provider == "AzureKeyVault" &&
            d.Key.Operation is Prefix + "ReadAsync" or Prefix + "SetSecretAsync" or Prefix + "InspectAsync"))
        {
            registry.Add(new(definition, (probe, token) => Execute(environment, definition, probe, token)));
        }
    }

    internal static async ValueTask Execute(OwnedAzureEnvironment environment, NativeCaseDefinition definition,
        NativeCaseProbe probe, CancellationToken token, HttpMessageHandler? handler = null)
    {
        string selectedMember = definition.Key.Operation[Prefix.Length..] switch
        {
            "ReadAsync" => "ReadAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)",
            "InspectAsync" => "InspectAsync(SecretKit.Core.SecretInventoryScope,System.Threading.CancellationToken)",
            "SetSecretAsync" => "SetSecretAsync(SecretKit.AzureKeyVault.AzureSetSecretRequest,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            _ => throw new NativeCaseFailureException("missing-registration")
        };
        probe.Contract(definition.Member == "SecretKit.AzureKeyVault.AzureKeyVaultClient." + selectedMember,
            NativeFailure.ContractMismatch);
        JsonElement input = environment.RequireFamilyInput("C08-AR-AzureKeyVaultClient");
        string sandbox = input.GetProperty("namespace").GetString()!;
        probe.Contract(sandbox.Length is >= 3 and <= 40 && sandbox.All(c =>
            char.IsAsciiLetterOrDigit(c) || c == '-'), NativeFailure.MissingInput);
        string name = sandbox + "-" + Guid.NewGuid().ToString("N");
        string initial = Guid.NewGuid().ToString("N");
        string replacement = Guid.NewGuid().ToString("N");
        string written = Guid.NewGuid().ToString("N");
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
        var ownedNames = new Dictionary<string, CleanupEvidence>(StringComparer.OrdinalIgnoreCase);
        var primary = new CleanupEvidence(setup.VaultUri, name);
        ownedNames.Add(name, primary);
        MutationReceipt? selectedReceipt = null;
        Task? selectedExecution = null;
        bool selectedVersionRecorded = false;
        try
        {
            var seed = new KeyVaultSecret(name, initial);
            seed.Properties.Enabled = true;
            KeyVaultSecret first = await primary.SeedAsync(setup, seed, token);
            seed = new KeyVaultSecret(name, replacement);
            seed.Properties.Enabled = true;
            if (definition.Key.Variant == "validity.disabled-denied") seed.Properties.Enabled = false;
            DateTimeOffset selectedTime = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            if (definition.Key.Variant == "validity.not-yet-valid") seed.Properties.NotBefore = selectedTime.AddDays(1);
            if (definition.Key.Variant == "validity.expired") seed.Properties.ExpiresOn = selectedTime.AddDays(-1);
            KeyVaultSecret latest = await primary.SeedAsync(setup, seed, token);
            string firstVersion = first.Properties.Version;
            string latestVersion = latest.Properties.Version;
            probe.Contract(firstVersion != latestVersion &&
                AzureNativeLifecycleEffects.HasSecretCoordinate(first.Properties, setup.VaultUri, name, firstVersion) &&
                AzureNativeLifecycleEffects.HasSecretCoordinate(latest.Properties, setup.VaultUri, name, latestVersion),
                NativeFailure.MissingPrerequisite);
            if (definition.Key.Operation == Prefix + "InspectAsync" && definition.Key.Variant == "page.page-budget")
            {
                // The SDK requests at most 25 items per page. Own the pagination witness
                // instead of depending on unrelated secrets already in the vault.
                for (int index = 0; index < 25; index++)
                {
                    string additional = sandbox + "-" + Guid.NewGuid().ToString("N");
                    var evidence = new CleanupEvidence(setup.VaultUri, additional);
                    ownedNames.Add(additional, evidence);
                    var pageSeed = new KeyVaultSecret(additional, initial);
                    pageSeed.Properties.Enabled = true;
                    await evidence.SeedAsync(setup, pageSeed, token);
                }
            }
            var baseline = await Versions(observer, name, NativeFailure.MissingPrerequisite, token);
            probe.Contract(baseline.Count == 2 && baseline.ContainsKey(firstVersion) &&
                baseline.ContainsKey(latestVersion), NativeFailure.MissingPrerequisite);

            using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            var boundary = new ResponseBoundary(wire, name);
            using AzureKeyVaultClient client = environment.CreateClient(definition.Key.Case == "denied-authority"
                ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime, boundary);
            var target = new SecretReference(client.Authority, new AzureSecretAddress(name,
                definition.Key.Variant == "version.exact" ? firstVersion : null));
            bool cancelled = definition.Key.Case == "cancellation-boundary";
            bool lost = definition.Key.Case == "lost-response-no-replay";
            string operation = definition.Key.Operation[Prefix.Length..];
            bool rejected = operation == "SetSecretAsync" && definition.Key.Variant != "precondition.None";
            // Rejected preconditions have no transport boundary: cancellation is tested before dispatch.
            if (cancelled && rejected) cancellation.Cancel();
            boundary.Hold = cancelled && !rejected;
            boundary.Lose = lost && !rejected;
            Task execution = selectedExecution = Invoke();
            if (boundary.Hold)
            {
                Task winner = await Task.WhenAny(execution, boundary.Observed.Task).WaitAsync(token);
                if (winner == boundary.Observed.Task)
                    cancellation.Cancel();
            }
            try
            {
                await execution;
                probe.Contract(!cancelled, NativeFailure.ContractMismatch);
            }
            catch (OperationCanceledException) when (cancelled && cancellation.IsCancellationRequested)
            {
                probe.Contract(true, NativeFailure.ContractMismatch);
            }

            var after = await Versions(observer, name, NativeFailure.EffectMismatch, token);
            bool wrote = operation == "SetSecretAsync" && !rejected && definition.Key.Case != "denied-authority";
            probe.Contract(after.Count == baseline.Count + (wrote ? 1 : 0) &&
                baseline.Keys.All(after.ContainsKey), NativeFailure.EffectMismatch);
            if (wrote || seed.Properties.Enabled == true && seed.Properties.NotBefore is null &&
                seed.Properties.ExpiresOn is null)
            {
                bool exact = definition.Key.Variant == "version.exact";
                string expectedVersion = wrote ? after.Keys.Except(baseline.Keys).Single() :
                    exact ? firstVersion : latestVersion;
                KeyVaultSecret independentlyRead = (await observer.GetSecretAsync(name,
                    exact ? firstVersion : null, token)).Value;
                probe.Effect(AzureNativeLifecycleEffects.HasSecretCoordinate(independentlyRead.Properties,
                    observer.VaultUri, name, expectedVersion) &&
                    independentlyRead.Value == (wrote ? written : exact ? initial : replacement)
                    ? NativeObservation.Matched : NativeObservation.Mismatched);
            }
            else
            {
                SecretProperties independentlyRead = after[latestVersion];
                probe.Effect(independentlyRead.Enabled == seed.Properties.Enabled &&
                    independentlyRead.NotBefore == seed.Properties.NotBefore &&
                    independentlyRead.ExpiresOn == seed.Properties.ExpiresOn
                    ? NativeObservation.Matched : NativeObservation.Mismatched);
            }

            async Task Invoke()
            {
                switch (operation)
                {
                    case "ReadAsync":
                        SecretOutcome<SecretRead> read = await client.ReadAsync(target, cancellation.Token);
                        if (read.IsSuccess)
                        {
                            using SecretRead owned = read.Value;
                            probe.Contract(definition.Key.Case != "denied-authority" &&
                                definition.Key.Variant is not ("validity.disabled-denied" or "validity.not-yet-valid" or "validity.expired") &&
                                owned.Material.Reveal() == (definition.Key.Variant == "version.exact" ? initial : replacement),
                                NativeFailure.ContractMismatch);
                        }
                        else
                        {
                            probe.Contract(definition.Key.Case == "denied-authority" ? read.Error?.Category == SecretErrorCategory.Denied :
                                definition.Key.Variant switch
                                {
                                    "validity.disabled-denied" => read.Error?.Category == SecretErrorCategory.Denied,
                                    "validity.not-yet-valid" => read.ToObservation() is { IsSuccess: false, FailureCategory: SecretErrorCategory.Invalid } or { IsSuccess: false, FailureCategory: SecretErrorCategory.Denied },
                                    "validity.expired" => read.ToObservation() is { IsSuccess: false, FailureCategory: SecretErrorCategory.Expired } or { IsSuccess: false, FailureCategory: SecretErrorCategory.Denied },
                                    _ => false
                                }, NativeFailure.ContractMismatch);
                        }
                        break;
                    case "SetSecretAsync":
                        using (SecretMaterial material = SecretMaterial.FromText(written))
                        {
                            AzureSetSecretPrecondition condition = definition.Key.Variant switch
                            {
                                "precondition.None" => AzureSetSecretPrecondition.None,
                                "precondition.CreateOnly.rejected" => AzureSetSecretPrecondition.CreateOnly,
                                "precondition.MatchVersion.rejected" => AzureSetSecretPrecondition.MatchVersion,
                                _ => throw new NativeCaseFailureException("missing-input")
                            };
                            var receipt = selectedReceipt = client.CreateReceipt(target);
                            try
                            {
                                SecretOutcome<AzureSetSecretResult> write = await client.SetSecretAsync(new(target, material, condition),
                                    receipt, cancellation.Token);
                                if (write.IsSuccess && receipt.Evidence == DispatchEvidence.Applied &&
                                    write.Value.Reference.BelongsTo(client.Authority) &&
                                    write.Value.Reference.Address is AzureSecretAddress { Version: { } version } address &&
                                    string.Equals(address.Name, name, StringComparison.OrdinalIgnoreCase))
                                    selectedVersionRecorded = primary.RecordApplied(version, written);
                                probe.Contract(rejected ? write.Error?.Category == SecretErrorCategory.Unsupported &&
                                    receipt.Evidence == DispatchEvidence.NotDispatched :
                                    definition.Key.Case == "denied-authority" ?
                                        DeniedMutationMatches(write.ToObservation(), boundary.LastAuthorizedStatus, receipt.Evidence) :
                                    lost ? write.Error?.Category == SecretErrorCategory.Unknown &&
                                        receipt.Evidence == DispatchEvidence.PossiblyDispatched :
                                    write.IsSuccess && receipt.Evidence == DispatchEvidence.Applied,
                                    NativeFailure.ContractMismatch);
                            }
                            catch (OperationCanceledException)
                            {
                                probe.Contract(receipt.Evidence == (rejected ? DispatchEvidence.NotDispatched :
                                    DispatchEvidence.PossiblyDispatched), NativeFailure.ContractMismatch);
                                throw;
                            }
                        }
                        break;
                    case "InspectAsync":
                        JsonElement limits = input.GetProperty("inventory");
                        int pages = definition.Key.Variant == "page.page-budget" ? 1 : limits.GetProperty("maximumPages").GetInt32();
                        int items = definition.Key.Variant == "page.item-budget" ? 1 : limits.GetProperty("maximumItems").GetInt32();
                        SecretOutcome<SecretInventory> inventory = await client.InspectAsync(
                            new AzureInventoryScope(client.Authority, pages, items), cancellation.Token);
                        if (definition.Key.Case == "denied-authority")
                            probe.Contract(inventory.Error?.Category == SecretErrorCategory.Denied, NativeFailure.ContractMismatch);
                        else
                        {
                            probe.Contract(inventory.IsSuccess, NativeFailure.ContractMismatch);
                            var observed = new List<(string Name, string? Version)>();
                            await foreach (SecretProperties property in observer.GetPropertiesOfSecretsAsync(token))
                            {
                                probe.Contract(property.Id is
                                { IsAbsoluteUri: true, UserInfo.Length: 0, Query.Length: 0, Fragment.Length: 0 } id &&
                                    property.VaultUri == observer.VaultUri &&
                                    property.Name is { Length: >= 1 and <= 127 } &&
                                    property.Name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') &&
                                    (property.Version is null || property.Version.Length == 32 && property.Version.All(char.IsAsciiHexDigit)) &&
                                    id.AbsolutePath == (property.Version is null ? $"/secrets/{property.Name}" :
                                        $"/secrets/{property.Name}/{property.Version}"), NativeFailure.EffectMismatch);
                                observed.Add((property.Name, property.Version));
                            }
                            probe.Contract(inventory.Value.Items.All(i => i.Reference.Address is AzureSecretAddress address &&
                                observed.Contains((address.Name, address.Version))) &&
                                inventory.Value.Items.Count <= items,
                                NativeFailure.ContractMismatch);
                            probe.Contract(InventoryMatches(inventory.Value.Items.Select(i =>
                                (AzureSecretAddress)i.Reference.Address).Select(a => (a.Name, a.Version)).ToArray(),
                                observed, inventory.Value.IsComplete), NativeFailure.EffectMismatch);
                            if (definition.Key.Variant is "selector.exact" or "page.complete")
                                probe.Contract(inventory.Value.IsComplete, NativeFailure.ContractMismatch);
                            else probe.Contract(!inventory.Value.IsComplete, NativeFailure.MissingPrerequisite);
                        }
                        break;
                    default:
                        throw new NativeCaseFailureException("missing-registration");
                }
            }
        }
        finally
        {
            bool selectedSettled = selectedExecution is not { IsCompleted: false } &&
                ((selectedReceipt?.Evidence ?? DispatchEvidence.NotDispatched) switch
                {
                    DispatchEvidence.NotDispatched or DispatchEvidence.Rejected or DispatchEvidence.Conflict => true,
                    DispatchEvidence.Applied => selectedVersionRecorded,
                    _ => false
                });
            bool clean = true;
            foreach (var (ownedName, evidence) in ownedNames)
                if ((ownedName == name && !selectedSettled) || !await evidence.TryDeleteAsync(setup, observer))
                    clean = false;
            AzureNativeLifecycleEffects.ReportCleanup(environment, definition, probe, clean);
        }
    }

    private static bool ExactCoordinate(SecretProperties properties, Uri vault, string name, string version) =>
        AzureNativeLifecycleEffects.HasSecretCoordinate(properties, vault, name, version) &&
        version.Length == 32 && version.All(char.IsAsciiHexDigit) &&
        properties.Id.AbsolutePath == $"/secrets/{properties.Name}/{version}";

    private static bool MatchesValidity(SecretProperties actual, SeedEvidence expected) =>
        actual.Enabled == expected.Enabled && actual.NotBefore == expected.NotBefore && actual.ExpiresOn == expected.ExpiresOn;

    private static async Task<Dictionary<string, SecretProperties>> Versions(SecretClient observer, string name,
        NativeFailure failure, CancellationToken token)
    {
        var versions = new Dictionary<string, SecretProperties>(StringComparer.Ordinal);
        await foreach (SecretProperties property in observer.GetPropertiesOfSecretVersionsAsync(name, token))
            if (!AzureNativeLifecycleEffects.HasSecretCoordinate(property, observer.VaultUri, name, property.Version) ||
                !versions.TryAdd(property.Version, property))
                throw new NativeCaseFailureException(NativeCaseProbe.Reason(failure));
        return versions;
    }

    internal sealed class ResponseBoundary(HttpPipelineTransport inner, string name, string? selectedPath = null) : HttpPipelineTransport
    {
        public bool Hold { get; set; }
        public bool Lose { get; set; }
        public int? LastAuthorizedStatus { get; private set; }
        public TaskCompletionSource Observed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override Request CreateRequest() => inner.CreateRequest();
        public override void Process(HttpMessage message) => throw new InvalidOperationException("async-native-only");
        public override async ValueTask ProcessAsync(HttpMessage message)
        {
            await inner.ProcessAsync(message);
            if (message.Request.Headers.Contains("Authorization"))
                LastAuthorizedStatus = message.Response.Status;
            if ((Hold || Lose) && message.Request.Headers.Contains("Authorization") &&
                message.Request.Uri.ToUri().AbsolutePath.StartsWith(selectedPath ?? "/secrets/" + name, StringComparison.Ordinal))
            {
                // The selected response must never resume normally once held for cancellation.
                Task? held = Hold ? Task.Delay(Timeout.InfiniteTimeSpan, message.CancellationToken) : null;
                Observed.TrySetResult();
                if (held is not null) await held;
                if (Lose)
                {
                    message.Response.Dispose();
                    throw new IOException("native-lost-response");
                }
            }
        }
    }
}
