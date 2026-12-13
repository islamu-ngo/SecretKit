using System.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalStaticFamilies
{
    public static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected, IBulkAuxiliarySource? bulkAuxiliary = null,
        HttpMessageHandler? bulkAuxiliaryTransport = null)
    {
        InfisicalClientEffects.Register(registry, env, expected);
        InfisicalNativeReadEffects.Register(registry, env, expected);
        InfisicalNativeInventoryEffects.Register(registry, env, expected);
        InfisicalStaticChangesEffects.Register(registry, env, expected);
        NativeBulkEffects.Register(registry, env, expected, bulkAuxiliary, bulkAuxiliaryTransport);
    }

    internal static T Input<T>(NativeEnvironment env, string family, NativeCaseDefinition definition)
    {
        try
        {
            JsonElement scopes = env.RequireFamilyInput(family).GetProperty("scopes");
            return scopes.GetProperty(definition.Key.Scope)
                .GetProperty(definition.Key.Operation).GetProperty(definition.Key.Variant)
                .GetProperty(definition.Key.Case).Deserialize<T>(Options)
                ?? throw new NativeCaseFailureException("missing-input");
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new NativeCaseFailureException("missing-input");
        }
    }

    internal static JsonSerializerOptions Options { get; } = new(NativeRunProtocol.JsonOptions)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    internal static bool Case(string value, bool mutation) => value is
        "selected-contract" or "denied-authority" or "cancellation-boundary" or "independent-effect" ||
        mutation && value == "lost-response-no-replay";

    internal static bool Unchanged(StaticExpectedSecret[] expected, StaticSeed[] seeds) =>
        expected.All(s => seeds.SingleOrDefault(seed => seed.Key == s.Key) is { } seed ?
            s.Status == null && s.Value == seed.Value :
            s.Status == SecretErrorCategory.Absent && s.Value is null);

    internal static async ValueTask BoundedAsync(NativeCaseProbe probe, CancellationToken token,
        Func<CancellationToken, ValueTask> execute)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(40));
        try { await execute(deadline.Token); }
        catch (NativeCaseFailureException error)
        {
            probe.Contract(false, error.Message switch
            {
                "missing-input" => NativeFailure.MissingInput,
                "contract-mismatch" => NativeFailure.ContractMismatch,
                "observer-unavailable" => NativeFailure.ObserverUnavailable,
                "cleanup-incomplete" => NativeFailure.CleanupIncomplete,
                _ => NativeFailure.UnexpectedFailure
            });
        }
        catch (OperationCanceledException)
        {
            probe.Contract(false, token.IsCancellationRequested ?
                NativeFailure.UnexpectedCancellation : NativeFailure.DeadlineExceeded);
        }
        catch (Exception error) when (error is ArgumentException or JsonException or KeyNotFoundException)
        {
            probe.Contract(false, NativeFailure.MissingInput);
        }
    }

    internal static async ValueTask<StaticDispatch<T>> DispatchAsync<T>(NativeEnvironment env,
        NativeCaseDefinition definition, NativeCaseProbe probe,
        Func<CancellationToken, ValueTask<SecretOutcome<T>>> call, CancellationToken token) where T : notnull
    {
        if (definition.Key.Case is not ("cancellation-boundary" or "lost-response-no-replay"))
            return new(await call(token), false);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var boundary = new StaticSendBoundary(env.Origin, cancellation,
            definition.Key.Case == "lost-response-no-replay");
        bool cancelled = false;
        SecretOutcome<T>? outcome = null;
        try { outcome = await call(cancellation.Token); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !token.IsCancellationRequested)
        {
            cancelled = true;
        }
        probe.Contract(boundary.Reached.Task.IsCompletedSuccessfully && cancelled,
            NativeFailure.ContractMismatch);
        return new(outcome, cancelled);
    }
}

internal sealed record StaticDispatch<T>(SecretOutcome<T>? Outcome, bool Cancelled) where T : notnull;

// Every field arrives through the existing protected stdin protocol, never environment variables.
internal sealed record StaticFixtureInput(string ProjectId, string Environment, string EnvironmentId,
    string OwnedNamespace, StaticSeed[] Seeds, StaticApiRevision ApiRevision)
{
    public override string ToString() => "[StaticFixtureInput]";
}

// Names the fixed native endpoint contracts, not a vendor software-version claim.
internal enum StaticApiRevision { SecretsV4FoldersV2 }

internal sealed record StaticSeed(string Key, string Value)
{
    public override string ToString() => "[StaticSeed]";
}

internal sealed record StaticExpectedSecret(string Key, SecretErrorCategory? Status, string? Value, int? Version)
{
    public override string ToString() => "[StaticExpectedSecret]";
}

internal sealed class StaticOwnedFixture : IAsyncDisposable
{
    private readonly NativeEnvironment env;
    private readonly NativeCaseProbe probe;
    private readonly string scope;
    private readonly List<(string Parent, string Name, string? Id)> folders = [];
    private readonly List<MutationReceipt> setupWrites = [];
    private InfisicalBulkReceipt? recreationDelete;
    private bool retainForRecovery;
    private string? importSource;
    internal StaticFixtureInput Input { get; }
    internal InfisicalConnection Setup { get; }
    internal InfisicalConnection Runtime { get; }
    internal InfisicalConnection Denied { get; }
    internal InfisicalConnection Administrative { get; }
    internal InfisicalConnection Observer { get; }
    internal string Folder { get; private set; } = "";
    internal string FolderId { get; private set; } = "";

    internal StaticOwnedFixture(NativeEnvironment env, StaticFixtureInput input,
        NativeCaseProbe probe, string scope)
    {
        ValidateInput(input);
        this.env = env;
        Input = input;
        this.probe = probe;
        this.scope = scope;
        Setup = env.CreateClient(NativeIdentityRole.Setup);
        Runtime = env.CreateRuntimeClient();
        Denied = env.CreateDeniedClient();
        Administrative = env.CreateClient(NativeIdentityRole.Administrative);
        Observer = env.CreateObserverClient();
    }

    internal static void ValidateInput(StaticFixtureInput input)
    {
        if (string.IsNullOrWhiteSpace(input.OwnedNamespace) || input.OwnedNamespace == "/" ||
            !input.OwnedNamespace.StartsWith('/') ||
            input.OwnedNamespace.Split('/').Any(p => p is "." or "..") ||
            !Guid.TryParse(input.EnvironmentId, out _) || input.Seeds is null ||
            input.Seeds.Length > 128 || input.Seeds.Any(s => string.IsNullOrWhiteSpace(s.Key)) ||
            input.Seeds.Select(s => s.Key).Distinct(StringComparer.Ordinal).Count() != input.Seeds.Length ||
            input.ApiRevision != StaticApiRevision.SecretsV4FoldersV2)
            throw new NativeCaseFailureException("missing-input");
    }

    internal SecretReference Secret(InfisicalConnection client, string key, string? folder = null,
        int? version = null, InfisicalResolution resolution = InfisicalResolution.Raw, bool imports = false) =>
        new(client.Authority, new InfisicalSecretAddress(Input.ProjectId, Input.Environment,
            folder ?? Folder, key, version, resolution, imports));

    internal InfisicalNativeAuthority Authority(InfisicalConnection client, NativeIdentityRole role,
        string? folder = null) => new(client.Authority, env.Tokens(role), Input.ProjectId,
            Input.Environment, folder ?? Folder);

    internal async ValueTask InitializeAsync(CancellationToken token, string? folderName = null, bool observerOnly = false)
    {
        (Folder, FolderId) = await AddFolderAsync(token, folderName);
        foreach (StaticSeed seed in Input.Seeds)
            await SeedAsync(seed.Key, seed.Value, Folder, token, observerOnly);
        // An observer fetch proves access with the selected credential, not that
        // two opaque tokens belong to different service principals.
    }

    internal async ValueTask<(string Path, string Id)> AddFolderAsync(CancellationToken token,
        string? folderName = null, bool childOfRoot = false)
    {
        string parent = childOfRoot && Folder.Length != 0 ? Folder : Input.OwnedNamespace.TrimEnd('/');
        string name = folderName ?? "sk-" + Guid.NewGuid().ToString("N");
        string path = parent + "/" + name;
        var target = new SecretReference(Setup.Authority, new InfisicalFolderAddress(
            Input.ProjectId, Input.Environment, Input.EnvironmentId, parent, name: name));
        var receipt = Setup.CreateReceipt(target);
        // An uncertain setup blocks ancestor cleanup but grants no deletion authority.
        int cleanupIndex = folders.Count;
        folders.Add((parent, name, null));
        SecretOutcome<InfisicalFolder> created = await new InfisicalPolicyClient(Setup).CreateFolderAsync(target,
            Authority(Setup, NativeIdentityRole.Setup, parent), receipt, cancellationToken: token);
        probe.Contract(created.IsSuccess && receipt.Evidence == DispatchEvidence.Applied,
            NativeFailure.MissingPrerequisite);
        var observedTarget = new SecretReference(Observer.Authority, new InfisicalFolderAddress(
            Input.ProjectId, Input.Environment, Input.EnvironmentId, parent, created.Value.Id, name));
        SecretOutcome<InfisicalFolder> observed = await new InfisicalInventoryClient(Observer).GetFolderAsync(observedTarget, token);
        probe.Contract(observed.IsSuccess && observed.Value.Name == name &&
            observed.Value.Id == created.Value.Id, NativeFailure.ObserverUnavailable);
        folders[cleanupIndex] = (parent, name, created.Value.Id);
        return (path, created.Value.Id);
    }

    internal async ValueTask WriteSetupSecretAsync(string key, string value, string folder, bool create,
        CancellationToken token)
    {
        SecretReference target = Secret(Setup, key, folder);
        var receipt = Setup.CreateReceipt(target);
        setupWrites.Add(receipt);
        using SecretMaterial material = SecretMaterial.FromText(value);
        var client = new InfisicalSecretClient(Setup);
        var result = create ? await client.CreateAsync(target, material, receipt, token) :
            await client.UpdateValueAsync(target, material, receipt, token);
        probe.Contract(result.IsSuccess && result.Value.Disposition == InfisicalChangeDisposition.Applied &&
            receipt.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
    }

    internal async ValueTask SeedAsync(string key, string value, string folder, CancellationToken token,
        bool observerOnly = false)
    {
        await WriteSetupSecretAsync(key, value, folder, create: true, token);
        if (observerOnly)
        {
            var observed = await new InfisicalSecretClient(Observer).ReadAsync(Secret(Observer, key, folder), token);
            using var read = observed.IsSuccess ? observed.Value : null;
            probe.Contract(read is not null && read.Material.Use(value, static (span, expected) => span.SequenceEqual(expected)),
                NativeFailure.ObserverUnavailable);
        }
        else await ObserveAsync([new(key, null, value, null)], token, folder, recordEffect: false);
    }

    internal async ValueTask ObserveAsync(IReadOnlyList<StaticExpectedSecret> expected,
        CancellationToken token, string? folder = null, int? version = null,
        InfisicalResolution resolution = InfisicalResolution.Raw, bool imports = false,
        bool denied = false, bool recordEffect = true)
    {
        if (expected.Count is 0 or > 128)
            probe.Contract(false, NativeFailure.MissingInput);
        foreach (StaticExpectedSecret state in expected)
        {
            if (state.Status is not (null or SecretErrorCategory.Absent) ||
                state.Status == null && state.Value is null)
                probe.Contract(false, NativeFailure.MissingInput);
            SecretOutcome<SecretRead> observation = await new InfisicalSecretClient(Observer).ReadAsync(
                Secret(Observer, state.Key, folder, version, resolution, imports), token);
            if (observation.IsSuccess)
            {
                using SecretRead read = observation.Value;
                Observation(Matches(read, state)
                    ? NativeObservation.Matched : NativeObservation.Mismatched, recordEffect);
            }
            else if (state.Status == SecretErrorCategory.Absent && AbsenceWitness.Concealed(observation))
                // A concealed read alone is not absence; the observer's complete folder inventory must omit the key.
                Observation(await AbsenceWitness.SecretAbsentAsync(Observer, observation, new InfisicalSecretAddress(
                    Input.ProjectId, Input.Environment, folder ?? Folder, state.Key, version, resolution, imports), token)
                    ? NativeObservation.Matched : NativeObservation.Mismatched, recordEffect);
            else
                Observation(observation.Error?.Category is SecretErrorCategory.Denied or SecretErrorCategory.Unavailable or SecretErrorCategory.Unknown
                    ? NativeObservation.Unavailable : NativeObservation.Mismatched, recordEffect);

            InfisicalConnection reader = denied ? Denied : Runtime;
            SecretOutcome<SecretRead> delivered = await new InfisicalSecretClient(reader).ReadAsync(
                Secret(reader, state.Key, folder, version, resolution, imports), token);
            if (delivered.IsSuccess)
            {
                using SecretRead read = delivered.Value;
                Observation(!denied && Matches(read, state)
                    ? NativeObservation.Matched : NativeObservation.Mismatched, recordEffect);
            }
            else
                // Absence was proven by the observer above; the delivering principal must see it concealed.
                Observation((denied ? delivered.Error?.Category == SecretErrorCategory.Denied :
                    state.Status == SecretErrorCategory.Absent && AbsenceWitness.Concealed(delivered))
                    ? NativeObservation.Matched : NativeObservation.Mismatched, recordEffect);
        }

        static bool Matches(SecretRead read, StaticExpectedSecret state) =>
            state.Status == null && state.Value is { } value &&
            (state.Version is null || read.Observation.Version == state.Version.Value.ToString(CultureInfo.InvariantCulture)) &&
            read.Material.Use(value, static (span, expectedValue) => span.SequenceEqual(expectedValue));
    }

    private void Observation(NativeObservation observation, bool recordEffect)
    {
        if (recordEffect) probe.Effect(observation);
        else probe.Contract(observation == NativeObservation.Matched, observation == NativeObservation.Unavailable ?
            NativeFailure.ObserverUnavailable : NativeFailure.MissingPrerequisite);
    }

    internal void RetainForRecovery() => retainForRecovery = true;

    internal InfisicalBulkReceipt BeginRecreationDelete(SecretReference bulk, InfisicalBulkSecret[] items)
    {
        if (recreationDelete is not null) throw new NativeCaseFailureException("contract-mismatch");
        return recreationDelete = new(Setup, bulk, items, InfisicalBulkOperation.Delete);
    }

    // Imported reads create the destination first and the source as its sibling.
    // Record the edge before sending the import, even if its acknowledgement is lost.
    internal void RequireDestinationRemovalBeforeSource(string sourceFolder) => importSource = sourceFolder;

    public async ValueTask DisposeAsync() => _ = await DisposeAndConfirmAsync();

    internal async ValueTask<bool> DisposeAndConfirmAsync()
    {
        // A confirmed folder ID cannot settle a child write that may still apply.
        static bool Settled(DispatchEvidence evidence) => evidence is DispatchEvidence.NotDispatched
            or DispatchEvidence.Applied or DispatchEvidence.Rejected or DispatchEvidence.Conflict;
        bool clean = !retainForRecovery && setupWrites.All(r => Settled(r.Evidence)) &&
            (recreationDelete is null || Settled(recreationDelete.Evidence) &&
                recreationDelete.Items.All(item => Settled(item.Evidence)));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            if (!clean) return false;
            var retained = new List<string>();
            bool destinationRemoved = false;
            foreach (var folder in folders.OrderByDescending(f => f.Parent.Count(c => c == '/')))
            {
                string path = folder.Parent + "/" + folder.Name;
                try
                {
                    if (folder.Id is null || path == importSource && !destinationRemoved ||
                        retained.Any(p => p == path || p.StartsWith(path + "/", StringComparison.Ordinal)))
                    {
                        clean = false;
                        retained.Add(path);
                        continue;
                    }
                    var target = new SecretReference(Administrative.Authority, new InfisicalFolderAddress(
                        Input.ProjectId, Input.Environment, Input.EnvironmentId, folder.Parent,
                        folder.Id, folder.Name));
                    var receipt = Administrative.CreateReceipt(target);
                    SecretOutcome<InfisicalFolder> result = await new InfisicalPolicyClient(Administrative).DeleteFolderAsync(target,
                        Authority(Administrative, NativeIdentityRole.Administrative, folder.Parent),
                        receipt, forceDelete: true, cancellationToken: deadline.Token);
                    var observer = new InfisicalInventoryClient(Observer);
                    var exact = await observer.GetFolderAsync(new(Observer.Authority, target.Address), deadline.Token);
                    var scopeTarget = new SecretReference(Observer.Authority, new InfisicalFolderAddress(
                        Input.ProjectId, Input.Environment, Input.EnvironmentId, folder.Parent));
                    SecretOutcome<InfisicalNativeList<InfisicalFolder>> remaining =
                        await observer.ListFoldersAsync(scopeTarget, cancellationToken: deadline.Token);
                    if (result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied &&
                        AbsenceWitness.Holds(exact, remaining, new(folder.Id, folder.Name, f => f.Id, f => f.Name)))
                    {
                        if (path == Folder) destinationRemoved = true;
                        continue;
                    }
                }
                catch (Exception) { /* Unconfirmed removal must block ancestor cleanup. */ }
                clean = false;
                retained.Add(path);
            }
        }
        finally
        {
            foreach (InfisicalConnection client in new[] { Setup, Runtime, Denied, Administrative, Observer })
            {
                try { await client.DisposeAsync(); }
                catch (Exception) { clean = false; }
            }
            env.ConfirmPrerequisite(scope, "approved-sandbox-cleanup",
                clean ? NativeObservation.Matched : NativeObservation.Mismatched);
            if (!clean) probe.MarkCleanupIncomplete();
        }
        return clean;
    }
}

// The SDK disables diagnostic propagation. HttpClient's BCL EventSource still exposes
// correlated request/header events without replacing transport or reflecting SDK members.
// HeadersStart is the send boundary, not proof of provider receipt. HeadersStop on
// the response loses the body before the SDK can acknowledge it; no mutation is replayed.
internal sealed class StaticSendBoundary : EventListener
{
    private static readonly AsyncLocal<StaticSendBoundary?> Current = new();
    private readonly StaticSendBoundary? previous;
    private readonly Uri? origin;
    private readonly CancellationTokenSource? cancellation;
    private readonly bool loseResponse;
    private bool selected;
    internal TaskCompletionSource Reached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal StaticSendBoundary(Uri origin, CancellationTokenSource cancellation, bool loseResponse)
    {
        this.origin = origin;
        this.cancellation = cancellation;
        this.loseResponse = loseResponse;
        previous = Current.Value;
        Current.Value = this;
    }

    protected override void OnEventSourceCreated(EventSource source)
    {
        if (source.Name == "System.Net.Http")
            EnableEvents(source, EventLevel.Verbose, EventKeywords.All);
    }

    protected override void OnEventWritten(EventWrittenEventArgs value)
    {
        // EventListener can receive source callbacks during its base constructor.
        if (origin is null || cancellation is null || !ReferenceEquals(Current.Value, this)) return;
        // The execution context identifies this exact SDK dispatch even when EventSource
        // activity IDs are unavailable. Concurrent fixture/observer dispatches cannot match.
        if (value.EventName == "RequestStart" && value.Payload is { Count: >= 4 } fields &&
            fields[0] is string scheme && scheme == origin.Scheme &&
            fields[1] is string host && host == origin.Host &&
            fields[2] is int port && port == origin.Port &&
            fields[3] is string path && path.StartsWith("/api/v4/secrets", StringComparison.Ordinal))
            selected = true;
        bool reached = selected && value.EventName ==
            (loseResponse ? "ResponseHeadersStop" : "RequestHeadersStart");
        if (reached && Reached.TrySetResult()) cancellation.Cancel();
    }

    public override void Dispose()
    {
        if (ReferenceEquals(Current.Value, this)) Current.Value = previous;
        base.Dispose();
    }
}
