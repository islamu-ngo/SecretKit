using System.Text.Json.Serialization;

namespace SecretKit.TestFixtures;

public readonly record struct NativeCaseKey
{
    public string Provider { get; init; }
    public string Operation { get; init; }
    public string Variant { get; init; }
    public string Scope { get; init; }
    public string Case { get; init; }

    public string Identity => string.Join("|", new[] { Provider, Operation, Variant, Scope, Case }.Select(Uri.EscapeDataString));
}

public sealed record NativeCaseDefinition(NativeCaseKey Key, string Member)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ObservationKind { get; init; }
}

public sealed record NativeCaseRegistration(NativeCaseDefinition Definition,
    Func<NativeCaseProbe, CancellationToken, ValueTask> Execute);

public sealed class NativeCaseRegistry
{
    private readonly Dictionary<NativeCaseKey, NativeCaseRegistration> registrations = [];

    public void Add(NativeCaseRegistration registration)
    {
        ArgumentNullException.ThrowIfNull(registration);
        ArgumentNullException.ThrowIfNull(registration.Execute);
        if (!registrations.TryAdd(registration.Definition.Key, registration))
        {
            throw new InvalidOperationException("duplicate-registration");
        }
    }

    public void ValidateAgainst(IReadOnlyList<NativeCaseDefinition> expected)
    {
        var definitions = new Dictionary<NativeCaseKey, NativeCaseDefinition>();
        foreach (NativeCaseDefinition definition in expected)
        {
            if (!definitions.TryAdd(definition.Key, definition))
            {
                throw new InvalidOperationException("duplicate-expected-case");
            }
        }

        foreach (NativeCaseRegistration registration in registrations.Values)
        {
            if (!definitions.TryGetValue(registration.Definition.Key, out NativeCaseDefinition? definition))
            {
                throw new InvalidOperationException("unknown-registration");
            }

            if (!string.Equals(definition.Member, registration.Definition.Member, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("member-mismatch");
            }
        }
    }

    public NativeCaseRegistration? Find(NativeCaseKey key) => registrations.GetValueOrDefault(key);
}

public enum NativeObservation { Matched, Mismatched, Unavailable }

public enum NativeFailure
{
    ContractMismatch,
    MissingInput,
    MissingPrerequisite,
    ObserverUnavailable,
    EffectMismatch,
    UnexpectedCancellation,
    DeadlineExceeded,
    CleanupIncomplete,
    UnexpectedFailure,
    LegacyPrivilegeIdCleanupUnavailable
}

public sealed class NativeCaseProbe
{
    private readonly object gate = new();
    private bool contract;
    private bool effect;
    private bool cleanupIncomplete;
    private string? failure;

    public void Contract(bool matched, NativeFailure reason)
    {
        lock (gate)
        {
            contract = true;
            if (!matched)
            {
                Fail(reason);
            }
        }
    }

    public void Effect(NativeObservation observation)
    {
        lock (gate)
        {
            switch (observation)
            {
                case NativeObservation.Matched:
                    effect = true;
                    break;
                case NativeObservation.Mismatched:
                    effect = false;
                    Fail(NativeFailure.EffectMismatch);
                    break;
                case NativeObservation.Unavailable:
                    effect = false;
                    Fail(NativeFailure.ObserverUnavailable);
                    break;
                default:
                    Fail(NativeFailure.UnexpectedFailure);
                    break;
            }
        }
    }

    private void Fail(NativeFailure reason)
    {
        string code = Reason(reason);
        // The first failure is the case's diagnosis; a later cleanup failure must not mask it.
        cleanupIncomplete |= reason == NativeFailure.CleanupIncomplete;
        failure ??= code;

        throw new NativeCaseFailureException(code);
    }

    public void MarkCleanupIncomplete()
    {
        lock (gate) cleanupIncomplete = true;
    }

    public NativeCaseResult Result(NativeCaseKey key, string? executionFailure = null)
    {
        lock (gate)
        {
            string code = failure ?? executionFailure ?? (!contract ? "missing-contract" : !effect ? "missing-effect" : "observed");
            if (code == "observed" && cleanupIncomplete) code = "cleanup-incomplete";
            return new()
            {
                Provider = key.Provider,
                Operation = key.Operation,
                Variant = key.Variant,
                Scope = key.Scope,
                Case = key.Case,
                Passed = code == "observed",
                EffectObserved = effect,
                ReasonCode = code,
                CleanupIncomplete = cleanupIncomplete
            };
        }
    }

    public static string Reason(NativeFailure reason) => reason switch
    {
        NativeFailure.ContractMismatch => "contract-mismatch",
        NativeFailure.MissingInput => "missing-input",
        NativeFailure.MissingPrerequisite => "missing-prerequisite",
        NativeFailure.ObserverUnavailable => "observer-unavailable",
        NativeFailure.EffectMismatch => "effect-mismatch",
        NativeFailure.UnexpectedCancellation => "unexpected-cancellation",
        NativeFailure.DeadlineExceeded => "deadline-exceeded",
        NativeFailure.CleanupIncomplete => "cleanup-incomplete",
        NativeFailure.LegacyPrivilegeIdCleanupUnavailable => "legacy-privilege-id-cleanup-unavailable",
        _ => "unexpected-failure"
    };
}

public sealed class NativeCaseFailureException(string reasonCode) : Exception(reasonCode);

public sealed record NativeCaseResult
{
    public required string Provider { get; init; }
    public required string Operation { get; init; }
    public required string Variant { get; init; }
    public required string Scope { get; init; }
    public required string Case { get; init; }
    public required bool Passed { get; init; }
    public required bool EffectObserved { get; init; }
    public required string ReasonCode { get; init; }
    [JsonRequired] public bool CleanupIncomplete { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ObservationKind { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? FixtureSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WitnessSha256 { get; init; }
}

public static class NativeCaseRunner
{
    public static async Task<IReadOnlyList<NativeCaseResult>> RunAsync(NativeCaseRegistry registry,
        IReadOnlyList<NativeCaseDefinition> expected, CancellationToken token)
    {
        registry.ValidateAgainst(expected);
        var results = new List<NativeCaseResult>(expected.Count);
        foreach (NativeCaseDefinition definition in expected)
        {
            var probe = new NativeCaseProbe();
            NativeCaseRegistration? registration = registry.Find(definition.Key);
            string? failure = null;
            if (registration is null)
            {
                failure = "missing-registration";
            }
            else if (token.IsCancellationRequested)
            {
                failure = "unexpected-cancellation";
            }
            else
            {
                Task? execution = null;
                try
                {
                    execution = registration.Execute(probe, token).AsTask();
                    await execution.WaitAsync(token).ConfigureAwait(false);
                }
                catch (NativeCaseFailureException error)
                {
                    // Input/observer helpers can fail without touching the probe.
                    // Preserve only known material-free codes; never serialize arbitrary exception text.
                    failure = Enum.GetValues<NativeFailure>().Any(value => NativeCaseProbe.Reason(value) == error.Message)
                        ? error.Message : "unexpected-failure";
                }
                catch (OperationCanceledException)
                {
                    failure = execution is { IsCompleted: false } ? "incomplete-execution" : "unexpected-cancellation";
                    if (execution is { IsCompleted: false })
                    {
                        _ = execution.ContinueWith(task => _ = task.Exception, CancellationToken.None,
                            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                            TaskScheduler.Default);
                    }
                }
                catch (Exception)
                {
                    failure = "unexpected-failure";
                }
            }

            results.Add(probe.Result(definition.Key, failure));
        }

        return results;
    }
}
