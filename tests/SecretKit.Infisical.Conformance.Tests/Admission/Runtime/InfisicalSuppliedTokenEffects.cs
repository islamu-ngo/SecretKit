using System.Runtime.InteropServices;
using System.Security.Cryptography;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalSuppliedTokenEffects
{
    private const string Operation = "i.runtime.InfisicalSuppliedTokenSource.GetTokenAsync";
    private const string Member = "SecretKit.Infisical.InfisicalSuppliedTokenSource.GetTokenAsync(System.Threading.CancellationToken)";

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        foreach (var row in expected.Where(d => d.Key.Provider == "Infisical" && d.Key.Operation == Operation))
            registry.Add(new(row, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, row, probe, bounded))));
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition row,
        NativeCaseProbe probe, CancellationToken token)
    {
        string variant = row.Key.Variant;
        probe.Contract(row.Member == Member &&
            variant is "copy.independent-ownership" or "expiry.supplied" or "expiry.unobserved" or "source.disposed" &&
            InfisicalStaticFamilies.Case(row.Key.Case, false), NativeFailure.ContractMismatch);
        var input = InfisicalStaticFamilies.Input<SuppliedInput>(env, InfisicalPeriodicTokenSessionEffects.Family, row);
        if (input.Fixture is not { Seeds: [{ Value: { } protectedValue } seed] } || seed.Key != input.Key)
            throw new NativeCaseFailureException("missing-input");

        bool denied = row.Key.Case == "denied-authority";
        bool cancelled = row.Key.Case == "cancellation-boundary";
        var credential = await env.Tokens(denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime).GetTokenAsync(token);
        probe.Contract(credential.IsSuccess, NativeFailure.MissingPrerequisite);
        using var supplied = credential.Value;
        var clock = new WitnessClock();
        DateTimeOffset? expiry = variant == "expiry.supplied" ? clock.Now.AddMinutes(1) : null;
        if (variant == "expiry.unobserved") clock.Now = DateTimeOffset.MaxValue;
        using var borrowed = supplied.Material.Copy();
        using var source = new InfisicalSuppliedTokenSource(borrowed, expiry, clock);

        if (cancelled)
        {
            bool rejected = false;
            try
            {
                var unexpected = await source.GetTokenAsync(new CancellationToken(canceled: true));
                if (unexpected.IsSuccess) unexpected.Value.Dispose();
            }
            catch (OperationCanceledException) { rejected = true; }
            probe.Contract(rejected, NativeFailure.ContractMismatch);
        }
        if (variant == "copy.independent-ownership") borrowed.Dispose();
        var first = await source.GetTokenAsync(token);
        using var initial = first.IsSuccess ? first.Value : null;
        var second = await source.GetTokenAsync(token);
        using var delivered = second.IsSuccess ? second.Value : null;
        probe.Contract(initial is not null && delivered is not null && initial.ExpiresAt == expiry &&
            delivered.ExpiresAt == expiry, NativeFailure.ContractMismatch);
        initial!.Dispose();
        probe.Contract(SameMaterial(delivered!.Material, supplied.Material), NativeFailure.ContractMismatch);

        if (expiry is { } threshold)
        {
            clock.Now = threshold;
            var expired = await source.GetTokenAsync(token);
            if (expired.IsSuccess) expired.Value.Dispose();
            probe.Contract(expired is { Status: SecretStatus.Expired, Reason: SecretFailureReason.CredentialUnavailable } &&
                SameMaterial(delivered.Material, supplied.Material), NativeFailure.ContractMismatch);
        }
        source.Dispose();
        if (variant == "source.disposed")
        {
            bool refused = false;
            try
            {
                var unexpected = await source.GetTokenAsync(token);
                if (unexpected.IsSuccess) unexpected.Value.Dispose();
            }
            catch (ObjectDisposedException) { refused = true; }
            probe.Contract(refused && SameMaterial(borrowed, supplied.Material), NativeFailure.ContractMismatch);
        }
        probe.Contract(SameMaterial(delivered.Material, supplied.Material), NativeFailure.ContractMismatch);

        await using var fixture = new StaticOwnedFixture(env, input.Fixture, probe, row.Key.Scope);
        await fixture.InitializeAsync(token, observerOnly: true);
        using var transported = new InfisicalSuppliedTokenSource(delivered.Material);
        await using var consumer = env.CreateClient(transported);
        var independent = await ObserveAsync(fixture.Observer, false);
        var received = await ObserveAsync(consumer, denied);
        var deniedContrast = denied || await ObserveAsync(fixture.Denied, true);
        probe.Effect(independent && received && deniedContrast ? NativeObservation.Matched : NativeObservation.Mismatched);

        async ValueTask<bool> ObserveAsync(InfisicalConnection client, bool expectDenial)
        {
            var read = await new InfisicalSecretClient(client).ReadAsync(fixture.Secret(client, input.Key), token);
            using var owned = read.IsSuccess ? read.Value : null;
            return expectDenial ? read.Status == SecretStatus.Denied :
                owned is not null && owned.Material.Use(protectedValue, static (span, value) => span.SequenceEqual(value));
        }
    }

    private static bool SameMaterial(SecretMaterial first, SecretMaterial second)
    {
        char[] reference = second.ExportCharacters();
        try
        {
            return first.Use(reference, static (candidate, expected) =>
                CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(candidate), MemoryMarshal.AsBytes(expected.AsSpan())));
        }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(reference.AsSpan())); }
    }

    private sealed class WitnessClock : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed record SuppliedInput(StaticFixtureInput Fixture, string Key)
    {
        public override string ToString() => "[SuppliedInput]";
    }
}
