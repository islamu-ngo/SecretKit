using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class InfisicalRuntimeBootstrapEffects
{
    internal const string Ensure = "i.runtime.InfisicalRuntimeSession.EnsureAuthenticatedAsync";
    internal const string Open = "i.runtime.InfisicalRuntimeSession.OpenUniversalAsync";
    private const string EnsureMember = "SecretKit.Infisical.InfisicalRuntimeSession.EnsureAuthenticatedAsync(System.Threading.CancellationToken)";
    private const string OpenMember = "SecretKit.Infisical.InfisicalRuntimeSession.OpenUniversalAsync(SecretKit.Infisical.InfisicalRuntimeOptions,SecretKit.Core.SecretMaterial,SecretKit.Infisical.InfisicalRuntimeOpenAttempt,System.Threading.CancellationToken)";
    private const string Family = "C08-IR-InfisicalUniversalAuthentication";
    private const string LoginPath = "/api/v1/auth/universal-auth/login";

    internal sealed record InterruptionFixture(Func<bool> AcceptedLogin, Action ReleaseResponse);

    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected, IInfisicalSessionLifetimeObserver? observer, TimeProvider? testClock,
        InterruptionFixture? interruptionFixture)
    {
        foreach (var row in expected.Where(d => d.Key.Provider == "Infisical" && d.Key.Operation is Ensure or Open))
            registry.Add(new(row, (probe, token) => InfisicalStaticFamilies.BoundedAsync(probe, token,
                bounded => ExecuteAsync(env, row, probe, observer, testClock, interruptionFixture, bounded))));
    }

    private static async ValueTask ExecuteAsync(NativeEnvironment env, NativeCaseDefinition row,
        NativeCaseProbe probe, IInfisicalSessionLifetimeObserver? observer, TimeProvider? testClock,
        InterruptionFixture? interruptionFixture,
        CancellationToken token)
    {
        bool deferred = row.Key.Operation == Ensure;
        string variant = row.Key.Variant;
        probe.Contract(row.Member == (deferred ? EnsureMember : OpenMember) &&
            (variant is "organizationSlug.omitted" or "organizationSlug.value" or "lifetime.finite" or "lifetime.periodic" ||
                deferred && variant == "deferred.single-admission") &&
            InfisicalStaticFamilies.Case(row.Key.Case, true), NativeFailure.ContractMismatch);
        var input = InfisicalStaticFamilies.Input<BootstrapInput>(env, Family, row);
        var time = testClock ?? TimeProvider.System;
        bool periodic = input.Lifetime == InfisicalTokenLifetime.Periodic;
        bool denied = row.Key.Case == "denied-authority";
        bool interrupted = row.Key.Case is "cancellation-boundary" or "lost-response-no-replay";
        probe.Contract(input.Fixture is not null && !string.IsNullOrWhiteSpace(input.ClientId) &&
            !string.IsNullOrWhiteSpace(input.ClientSecret) && !string.IsNullOrWhiteSpace(input.DeniedClientSecret) &&
            input.ClientSecret != input.DeniedClientSecret &&
            input.Lifetime is InfisicalTokenLifetime.Finite or InfisicalTokenLifetime.Periodic &&
            (periodic ? input.Period is { } interval && interval > TimeSpan.FromSeconds(1) &&
                interval.TotalSeconds == input.Fixture.ExpectedPeriod &&
                (input.AbsoluteLifetimeLimit is null || input.AbsoluteLifetimeLimit > time.GetUtcNow())
                : input.Period is null && input.Fixture.ExpectedPeriod == 0 && input.AbsoluteLifetimeLimit is null) &&
            (variant switch
            {
                "organizationSlug.omitted" => input.OrganizationSlug is null,
                "organizationSlug.value" => !string.IsNullOrWhiteSpace(input.OrganizationSlug),
                "lifetime.finite" => !periodic,
                "lifetime.periodic" => periodic,
                _ => true
            }), NativeFailure.MissingInput);

        // The runtime creates the receipt inside the SDK. The existing issuance
        // observer cannot prearm this attempt; do not intentionally lose a live
        // login or promote an opaque token inventory into original-attempt proof.
        if (interrupted && (interruptionFixture is null || !env.Origin.IsLoopback || !env.AllowLoopbackDevelopmentHttp))
            probe.Effect(NativeObservation.Unavailable);
        if (!denied && !interrupted)
        {
            observer ??= InfisicalLifecycleObservers.FromInputs(env, Family);
            if (observer is null) probe.Effect(NativeObservation.Unavailable);
        }

        var options = new InfisicalRuntimeOptions
        {
            Origin = env.Origin,
            ClientId = input.ClientId,
            OrganizationSlug = input.OrganizationSlug,
            Lifetime = input.Lifetime,
            Period = input.Period,
            AbsoluteLifetimeLimit = input.AbsoluteLifetimeLimit,
            RenewBefore = TimeSpan.FromSeconds(1),
            Network = new() { AllowLoopbackDevelopmentHttp = env.AllowLoopbackDevelopmentHttp },
            TimeProvider = time
        };
        options.ValidateForBootstrap();
        using var secret = SecretMaterial.FromText(denied ? input.DeniedClientSecret : input.ClientSecret);
        var expected = input.Fixture!;
        await using var fixture = new AuthenticationFixture(env, expected, probe, row.Key.Scope);
        await fixture.InitializeAsync(token);

        int acquired = 0;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool join = deferred && variant == "deferred.single-admission" && !interrupted;
        if (!join) release.SetResult();
        await using var pending = deferred ? InfisicalRuntimeSession.CreateDeferred(options, BorrowAsync) : null;
        var attempt = pending?.OpeningAttempt ?? new InfisicalRuntimeOpenAttempt();
        probe.Contract(attempt.LoginReceipt is null && (pending is null || !pending.IsAuthenticated) &&
            acquired == 0, NativeFailure.ContractMismatch);
        DateTimeOffset before = time.GetUtcNow();
        InfisicalUniversalLoginReceipt? interruptedReceipt = null;
        var dispatch = await AuthenticationDispatch.InvokeAsync(env, row, probe, LoginPath, InvokeAsync, token,
            onInterruptedBoundary: () => interruptedReceipt = attempt.LoginReceipt);
        await using var opened = !deferred && dispatch.Outcome is { IsSuccess: true } success ? success.Value : null;
        DateTimeOffset after = time.GetUtcNow();
        var receipt = attempt.LoginReceipt;
        if (dispatch.Interrupted)
        {
            Task<SecretOutcome<InfisicalRuntimeSession>>? sharedWaiter = null;
            try
            {
                if (row.Key.Case == "lost-response-no-replay")
                    probe.Contract(interruptionFixture!.AcceptedLogin(), NativeFailure.ContractMismatch);
                if (pending is not null)
                {
                    sharedWaiter = pending.EnsureAuthenticatedAsync(token).AsTask();
                    probe.Contract(!sharedWaiter.IsCompleted && !pending.IsAuthenticated, NativeFailure.ContractMismatch);
                }
            }
            finally { interruptionFixture!.ReleaseResponse(); }
            if (pending is not null)
            {
                var settled = await sharedWaiter!;
                probe.Contract(interruptionFixture!.AcceptedLogin() &&
                    settled.Error?.Code == SecretErrorCode.DispatchTransportFailure &&
                    !pending.IsAuthenticated && acquired == 1,
                    NativeFailure.ContractMismatch);
                await pending.StopAsync();
            }
            probe.Contract(receipt is not null && ReferenceEquals(receipt, interruptedReceipt) &&
                ReferenceEquals(receipt, attempt.LoginReceipt) &&
                receipt.Evidence == DispatchEvidence.PossiblyDispatched &&
                (pending is null || acquired == 1), NativeFailure.ContractMismatch);
            if (!deferred) await AssertOpenCannotReplayAsync(receipt!);
            await fixture.ObserveInterruptedAsync(token);
            return;
        }

        var outcome = dispatch.Outcome!;
        probe.Contract(outcome.Error?.Category == (denied ? SecretErrorCategory.Denied : null) &&
            receipt?.Evidence == (denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied), NativeFailure.ContractMismatch);
        if (!deferred) await AssertOpenCannotReplayAsync(receipt!);
        else
        {
            var latched = await pending!.EnsureAuthenticatedAsync(token);
            probe.Contract(latched.Error?.Category == outcome.Error?.Category && ReferenceEquals(pending.OpeningAttempt, attempt) &&
                ReferenceEquals(attempt.LoginReceipt, receipt) && acquired == 1 &&
                (!latched.IsSuccess || ReferenceEquals(pending, latched.Value)), NativeFailure.ContractMismatch);
        }
        if (denied)
        {
            probe.Contract(pending is null || !pending.IsAuthenticated, NativeFailure.ContractMismatch);
            await fixture.ObserveRejectedAsync(token);
            return;
        }
        var runtime = outcome.Value;
        probe.Contract(runtime.IsAuthenticated && ReferenceEquals(runtime.OpeningAttempt, attempt) &&
            runtime.TokenSession.LastRenewal is null, NativeFailure.ContractMismatch);
        var tokenOutcome = await runtime.TokenSession.GetTokenAsync(token);
        probe.Contract(tokenOutcome.IsSuccess, NativeFailure.ContractMismatch);
        using var issued = tokenOutcome.Value;
        probe.Contract(issued.ExpiresAt is { } deadline && (deadline - before).TotalSeconds >= expected.ExpectedExpiresIn &&
            (deadline - after).TotalSeconds <= expected.ExpectedExpiresIn, NativeFailure.ContractMismatch);
        await fixture.ObserveConsumerAsync(runtime.Connection, "universal-auth", token);
        var measured = await observer!.MeasureAsync(issued.Material, token);
        var ttl = measured.ExpiresAt - measured.OriginalIssuedAt;
        // The SDK starts its deadline before dispatch. Independent issuance can occur later.
        probe.Effect(measured.OriginalIssuedAt >= before && measured.OriginalIssuedAt <= after &&
            ttl.TotalSeconds == expected.ExpectedExpiresIn && issued.ExpiresAt <= measured.ExpiresAt &&
            (periodic ? ttl <= measured.Period :
                measured.ReportedMaximumTtl.TotalSeconds == expected.ExpectedMaximumTtl && ttl <= measured.ReportedMaximumTtl) &&
            measured.Lifetime == input.Lifetime && measured.Period == input.Period &&
            measured.AbsoluteLifetimeLimit == input.AbsoluteLifetimeLimit &&
            measured.ReportedMaximumTtl.TotalSeconds == expected.ExpectedReportedMaximumTtl &&
            measured.ReportedMaximumTtl == runtime.TokenSession.ReportedMaximumTtl &&
            runtime.TokenSession.LastRenewal is null ? NativeObservation.Matched : NativeObservation.Mismatched);

        async ValueTask<SecretMaterial> BorrowAsync(CancellationToken ct)
        {
            Interlocked.Increment(ref acquired);
            entered.TrySetResult();
            await release.Task.WaitAsync(ct);
            return secret.Copy();
        }

        async ValueTask<SecretOutcome<InfisicalRuntimeSession>> InvokeAsync(CancellationToken ct)
        {
            if (pending is null) return await InfisicalRuntimeSession.OpenUniversalAsync(options, secret, attempt, ct);
            if (!join) return await pending.EnsureAuthenticatedAsync(ct);
            var first = pending.EnsureAuthenticatedAsync(ct).AsTask();
            await entered.Task.WaitAsync(ct);
            var second = pending.EnsureAuthenticatedAsync(ct).AsTask();
            release.SetResult();
            var joined = await Task.WhenAll(first, second);
            probe.Contract(joined[0].Error?.Category == joined[1].Error?.Category &&
                (!joined[0].IsSuccess || ReferenceEquals(joined[0].Value, joined[1].Value)), NativeFailure.ContractMismatch);
            return joined[0];
        }

        async ValueTask AssertOpenCannotReplayAsync(InfisicalUniversalLoginReceipt original)
        {
            var repeat = await InfisicalRuntimeSession.OpenUniversalAsync(options, secret, attempt,
                new CancellationToken(canceled: true));
            await using var unexpected = repeat.IsSuccess ? repeat.Value : null;
            probe.Contract(repeat.Error?.Category == SecretErrorCategory.Invalid && ReferenceEquals(attempt.LoginReceipt, original),
                NativeFailure.ContractMismatch);
        }
    }

    private sealed record BootstrapInput(AuthenticationFixtureInput Fixture, string ClientId, string ClientSecret,
        string DeniedClientSecret, string? OrganizationSlug, InfisicalTokenLifetime Lifetime,
        TimeSpan? Period = null, DateTimeOffset? AbsoluteLifetimeLimit = null)
    {
        public override string ToString() => "[BootstrapInput]";
    }
}
