using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalAuthenticationIssuanceTests
{
    [Test]
    [Arguments(false, "organizationSlug.omitted")]
    [Arguments(false, "organizationSlug.value")]
    [Arguments(true, "proof.AliCloud")]
    [Arguments(true, "proof.Aws.method-omitted")]
    [Arguments(true, "proof.Aws.method-value")]
    [Arguments(true, "proof.Azure")]
    [Arguments(true, "proof.Gcp")]
    [Arguments(true, "proof.Jwt")]
    [Arguments(true, "proof.Kubernetes")]
    [Arguments(true, "proof.Oidc")]
    [Arguments(true, "proof.Spiffe.JWT-SVID")]
    [Arguments(true, "proof.Ldap")]
    [Arguments(true, "proof.Oci.date")]
    [Arguments(true, "proof.Oci.x-date")]
    [Arguments(true, "proof.Oci.date-and-x-date")]
    [Arguments(true, "proof.Oci.dates-omitted")]
    [Arguments(true, "organizationSlug.omitted")]
    [Arguments(true, "organizationSlug.value")]
    [Arguments(true, "maximumTTL.zero")]
    [Arguments(true, "maximumTTL.positive")]
    public async Task InterruptedOriginalUsesExactCapturedCredentialWithoutReceiptRewrite(bool proof, string variant)
    {
        foreach (string boundary in new[] { "cancellation-boundary", "lost-response-no-replay" })
            foreach (bool applied in new[] { false, true })
            {
                await using var fixture = new InfisicalAuthenticationIssuanceFixture();
                fixture.Server.Apply = applied;
                var root = fixture.Root(variant, proof, boundary);
                var outcome = await ExerciseAsync(fixture, root, proof);
                await Assert.That(outcome).IsEqualTo(applied ? AuthenticationIssuanceDisposition.Applied :
                    AuthenticationIssuanceDisposition.NonApplied);
                await Assert.That(fixture.Server.Logins).IsEqualTo(1);
                await Assert.That(fixture.CapturesTaken).IsEqualTo(applied ? 1 : 0);
                await ReleasedAsync(fixture);
            }
    }

    [Test]
    [Arguments("bad-signature", "observer-unavailable")]
    [Arguments("missing-seal", "observer-unavailable")]
    [Arguments("tampered-content", "observer-unavailable")]
    [Arguments("wrong-nonce", "observer-unavailable")]
    [Arguments("wrong-identity", "effect-mismatch")]
    [Arguments("wrong-method", "effect-mismatch")]
    [Arguments("wrong-request", "effect-mismatch")]
    [Arguments("wrong-ingress", "effect-mismatch")]
    [Arguments("wrong-metadata", "effect-mismatch")]
    [Arguments("wrong-policy", "effect-mismatch")]
    [Arguments("wrong-state", "effect-mismatch")]
    [Arguments("wrong-capture", "effect-mismatch")]
    [Arguments("wrong-credential", "effect-mismatch")]
    [Arguments("contradictory-delivery", "effect-mismatch")]
    [Arguments("contradictory-issuer", "observer-unavailable")]
    [Arguments("omitted-capture", "observer-unavailable")]
    [Arguments("partial", "observer-unavailable")]
    [Arguments("pending-issuer", "observer-unavailable")]
    [Arguments("pending-capture", "observer-unavailable")]
    [Arguments("pending-delivery", "observer-unavailable")]
    [Arguments("pending-seal", "observer-unavailable")]
    [Arguments("lost-capture", "observer-unavailable")]
    [Arguments("wrong-access", "effect-mismatch")]
    public async Task SourceAndEffectCounterexamplesFailClosed(string fault, string reason)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = fault };
        string? observed = null;
        try { await ExerciseAsync(fixture, fixture.Root(), proof: false); }
        catch (NativeCaseFailureException error) { observed = error.Message; }
        await Assert.That(observed).IsEqualTo(reason);
        await Assert.That(fixture.FaultReached).IsTrue();
        await Assert.That(fixture.Server.Logins).IsEqualTo(1);
        await ReleasedAsync(fixture);
    }

    [Test]
    [Arguments("key-cleanup")]
    [Arguments("registration-cleanup")]
    [Arguments("remaining-cleanup")]
    [Arguments("missing-revocation")]
    [Arguments("borrowed-cleanup")]
    public async Task CleanupEvidenceCannotCertifyUnsettledOrForeignOwnership(string fault)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = fault };
        string? reason = null;
        try { await ExerciseAsync(fixture, fixture.Root(), proof: false); }
        catch (NativeCaseFailureException error) { reason = error.Message; }
        await Assert.That(reason).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.FaultReached).IsTrue();
        await Assert.That(fixture.AllOwnedBuffersZeroed()).IsTrue();
    }

    [Test]
    [Arguments("lost-open")]
    [Arguments("cancel-open")]
    [Arguments("collision")]
    [Arguments("enrollment")]
    public async Task RecoveryPrecedesBootstrapAndDoesNotNeedReturnedIds(string fault)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = fault };
        AuthenticationIssuanceTrial? retained = null;
        bool failed = false;
        using var capability = SecretMaterial.FromText("owned-capability");
        try
        {
            await AuthenticationIssuanceTrial.OpenAsync(fixture.Source, fixture.Root(), capability,
                value => retained = value, CancellationToken.None);
        }
        catch (Exception error) when (error is NativeCaseFailureException or OperationCanceledException) { failed = true; }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await Assert.That(failed && retained is not null && fixture.FaultReached).IsTrue();
        await Assert.That(fixture.Server.Logins).IsEqualTo(0);
        await ReleasedAsync(fixture);
    }

    [Test]
    public async Task CancelledTransportWithoutIssuerIngressRequiresTerminalNoLateCommitFence()
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture();
        fixture.Server.BlockIngress = fixture.Server.HoldHeaders = true;
        var root = fixture.Root(boundary: "cancellation-boundary");
        using var capability = SecretMaterial.FromText("owned-capability");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var cancel = new CancellationTokenSource();
        AuthenticationIssuanceTrial? trial = null;
        try
        {
            await AuthenticationIssuanceTrial.OpenAsync(fixture.Source, root, capability, t => trial = t, deadline.Token);
            using var authentication = new InfisicalUniversalAuthentication(fixture.Server.Origin,
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
            using var credential = SecretMaterial.FromText("original-proof");
            var receipt = authentication.CreateReceipt();
            await trial!.ArmAsync(receipt, deadline.Token);
            var original = authentication.LoginAsync("original-client", credential, receipt,
                cancellationToken: cancel.Token).AsTask();
            await fixture.Server.TransportArrived.Task.WaitAsync(deadline.Token);
            await cancel.CancelAsync();
            bool interrupted = false;
            try { await original.WaitAsync(deadline.Token); }
            catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { interrupted = true; }
            await Assert.That(interrupted && receipt.Evidence == DispatchEvidence.PossiblyDispatched).IsTrue();
            await trial.SettleAsync(deadline.Token);
            using var environment = fixture.Environment();
            using var value = SecretMaterial.FromText("owned-material");
            await trial.ObserveAsync(environment, value, deadline.Token);
            await Assert.That(trial.Outcome).IsEqualTo(AuthenticationIssuanceDisposition.NonApplied);
            await Assert.That(fixture.Server.Applied).IsFalse();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        finally { if (trial is not null) await trial.DisposeAsync(); }
        await ReleasedAsync(fixture);
    }

    [Test]
    public async Task CloseWaitsForExactDrainSignalBeforeCertifyingInventory()
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = "drain-barrier" };
        using var capability = SecretMaterial.FromText("owned-capability");
        var trial = await AuthenticationIssuanceTrial.OpenAsync(fixture.Source, fixture.Root(), capability,
            _ => { }, CancellationToken.None);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task closed = trial.DisposeAsync().AsTask();
        await fixture.DrainEntered.Task.WaitAsync(deadline.Token);
        await Assert.That(closed.IsCompleted).IsFalse();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        fixture.DrainRelease.TrySetResult();
        await closed.WaitAsync(deadline.Token);
        await ReleasedAsync(fixture);
    }

    [Test]
    [Arguments("recover-pending-issuer")]
    [Arguments("recover-pending-capture")]
    [Arguments("recover-pending-delivery")]
    [Arguments("recover-pending-seal")]
    [Arguments("recover-omitted-capture")]
    [Arguments("recover-partial")]
    [Arguments("recover-unexpected-access")]
    public async Task IneligibleIssuanceRecoveryDoesNotIssueDestructiveAuthority(string fault)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = fault };
        var root = fixture.Root();
        string? reason = null;
        try { await ExerciseAsync(fixture, root, proof: false); }
        catch (NativeCaseFailureException error) { reason = error.Message; }
        await Assert.That(reason).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.FaultReached).IsTrue();
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.HasRecoveryGrant).IsFalse();
        await Assert.That(fixture.Releases).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Server.Exists && !fixture.Server.Revoked && !fixture.Closed).IsTrue();
        var rawStatus = await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
            recoverEvent: "forged-event", censusHash: "forged-hash");
        await Assert.That(rawStatus).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
    }

    [Test]
    [Arguments("late-login")]
    [Arguments("borrowed-damage")]
    public async Task ChangedIssuanceStateAfterRecoveryInvalidatesReleaseAtRemoval(string change)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture();
        fixture.OnRecovered = () =>
        {
            if (change == "late-login") fixture.Server.RecordLateLogin();
            else fixture.RecordBorrowedDamage();
        };
        string? reason = null;
        try { await ExerciseAsync(fixture, fixture.Root(), proof: false); }
        catch (NativeCaseFailureException error) { reason = error.Message; }
        await Assert.That(reason).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.ReleaseRequests).IsEqualTo(1);
        await Assert.That(fixture.Releases).IsEqualTo(0);
        await Assert.That(fixture.HasRecoveryGrant).IsFalse();
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Server.Exists && !fixture.Server.Revoked && !fixture.Closed).IsTrue();
    }

    [Test]
    [Arguments("recover-wrong-metadata")]
    [Arguments("recover-wrong-disposition")]
    [Arguments("recover-wrong-delivery")]
    [Arguments("recover-wrong-remaining")]
    [Arguments("recover-borrowed-damage")]
    [Arguments("recover-bad-signature")]
    [Arguments("recover-tampered-content")]
    public async Task IssuanceRecoveryCannotRewriteSettledFactsOrContradictReceipt(string fault)
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture { Fault = fault };
        string? reason = null;
        try { await ExerciseAsync(fixture, fixture.Root(), proof: false); }
        catch (NativeCaseFailureException error) { reason = error.Message; }
        await Assert.That(reason).IsEqualTo("cleanup-incomplete");
        await Assert.That(fixture.FaultReached).IsTrue();
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.ReleaseRequests).IsEqualTo(0);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Server.Exists && !fixture.Server.Revoked && !fixture.Closed).IsTrue();
    }

    [Test]
    public async Task FormerDestructiveIssuanceCloseCannotReleaseAnOpenedRoot()
    {
        await using var fixture = new InfisicalAuthenticationIssuanceFixture();
        var root = fixture.Root();
        using var capability = SecretMaterial.FromText("owned-capability");
        var trial = await AuthenticationIssuanceTrial.OpenAsync(fixture.Source, root, capability,
            _ => { }, CancellationToken.None);
        try
        {
            var status = await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Close);
            await Assert.That(status).IsEqualTo(HttpStatusCode.Gone);
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Server.Exists && !fixture.Closed).IsTrue();
        }
        finally { await trial.DisposeAsync(); }
        await ReleasedAsync(fixture);
    }

    [Test]
    public async Task DirectIssuanceRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using (var fixture = new InfisicalAuthenticationIssuanceFixture())
        {
            var root = fixture.Root();
            using var capability = SecretMaterial.FromText("owned-capability");
            await fixture.Source.StepAsync(root, AuthenticationIssuanceStep.Reserve, capability,
                ReadOnlyMemory<byte>.Empty, CancellationToken.None);
            await fixture.Source.StepAsync(root, AuthenticationIssuanceStep.Open, null,
                ReadOnlyMemory<byte>.Empty, CancellationToken.None);
            // Release before Recover must be rejected with 409 Conflict.
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
                recoverEvent: "none", censusHash: "none")).IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);

            // Recover issues a single-use grant; double Recover on source is rejected.
            var recovered = await fixture.Source.RecoverAsync(root, CancellationToken.None);
            await Assert.That(fixture.HasRecoveryGrant).IsTrue();
            string? doubleRecoverReason = null;
            try { await fixture.Source.RecoverAsync(root, CancellationToken.None); }
            catch (NativeCaseFailureException error) { doubleRecoverReason = error.Message; }
            await Assert.That(doubleRecoverReason).IsEqualTo("cleanup-incomplete");

            // Tampered censusHash consumes the single-use grant, so even the real hash afterwards returns 409.
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
                recoverEvent: fixture.RecoveredEvent, censusHash: "tampered-hash")).IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(fixture.HasRecoveryGrant).IsFalse();
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
                recoverEvent: fixture.RecoveredEvent, censusHash: fixture.RecoveredCensusHash))
                .IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.Server.Exists && !fixture.Closed).IsTrue();

            // Fresh raw Recover re-issues a grant; valid Release succeeds once; replaying Release returns 409.
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Recover))
                .IsEqualTo(HttpStatusCode.OK);
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
                recoverEvent: fixture.RecoveredEvent, censusHash: fixture.RecoveredCensusHash))
                .IsEqualTo(HttpStatusCode.OK);
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
            await Assert.That(await SendRawStepAsync(fixture, root, AuthenticationIssuanceStep.Release,
                recoverEvent: fixture.RecoveredEvent, censusHash: fixture.RecoveredCensusHash))
                .IsEqualTo(HttpStatusCode.Conflict);
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
            await Assert.That(fixture.Closed && !fixture.Server.Exists).IsTrue();
        }

        // Lost release transport fails closed with cleanup-incomplete and zero destructive entries.
        await using (var lost = new InfisicalAuthenticationIssuanceFixture { Fault = "lost-release" })
        {
            string? reason = null;
            try { await ExerciseAsync(lost, lost.Root(), proof: false); }
            catch (NativeCaseFailureException error) { reason = error.Message; }
            await Assert.That(reason).IsEqualTo("cleanup-incomplete");
            await Assert.That(lost.FaultReached).IsTrue();
            await Assert.That(lost.Recoveries).IsEqualTo(1);
            await Assert.That(lost.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(lost.Server.Exists && !lost.Closed).IsTrue();
        }
    }

    private static async ValueTask<HttpStatusCode> SendRawStepAsync(InfisicalAuthenticationIssuanceFixture fixture,
        AuthenticationIssuanceRoot root, AuthenticationIssuanceStep step,
        string? recoverEvent = null, string? censusHash = null)
    {
        using var client = new HttpClient(fixture.Transport, disposeHandler: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://issuance.invalid/authentication-issuance/step");
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "private-channel");
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "nonce", value: Guid.NewGuid().ToString("N"));
            writer.WritePropertyName("root");
            JsonSerializer.Serialize(writer, root, AuthenticationIssuanceContract.Options);
            writer.WriteNumber("step", (int)step);
            if (recoverEvent is not null) writer.WriteString(propertyName: "recoverEvent", value: recoverEvent);
            if (censusHash is not null) writer.WriteString(propertyName: "censusHash", value: censusHash);
            writer.WriteEndObject();
        }
        request.Content = new StringContent(Encoding.UTF8.GetString(stream.ToArray()), Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }

    [Test]
    public async Task RetainedInventoryKeepsTwentyOnePairsAndAllOneHundredFiveBoundaries()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var document = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        var definitions = document.RootElement.GetProperty("operations").EnumerateArray().Where(o =>
            o.GetProperty("id").GetString() is InfisicalUniversalAuthenticationEffects.Operation or
                InfisicalProofAuthenticationEffects.Operation).SelectMany(o =>
                o.GetProperty("variants").EnumerateArray().SelectMany(v =>
                    o.GetProperty("requiredCases").EnumerateArray().Select(c => new NativeCaseDefinition(
                        new()
                        {
                            Provider = "Infisical",
                            Operation = o.GetProperty("id").GetString()!,
                            Variant = v.GetString()!,
                            Scope = "local",
                            Case = c.GetString()!
                        },
                        o.GetProperty("member").GetString()!)))).ToArray();
        await Assert.That(definitions.Length).IsEqualTo(105);
        await Assert.That(definitions.Select(d => (d.Key.Operation, d.Key.Variant)).Distinct().Count()).IsEqualTo(21);
        await Assert.That(definitions.All(AuthenticationIssuanceContract.Owns)).IsTrue();
        await Assert.That(definitions.Count(d => AuthenticationIssuanceContract.Interrupted(d.Key.Case))).IsEqualTo(42);
        // mTLS presentation stays host-owned; this fixture has not qualified it.
        await Assert.That(definitions.Count(d => d.Key.Variant == "proof.TlsCertificate.host-mtls")).IsEqualTo(5);
    }

    private static async Task<AuthenticationIssuanceDisposition?> ExerciseAsync(
        InfisicalAuthenticationIssuanceFixture fixture, AuthenticationIssuanceRoot root, bool proof)
    {
        AuthenticationIssuanceTrial? trial = null;
        using var capability = SecretMaterial.FromText("owned-capability");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var environment = fixture.Environment();
        try
        {
            await AuthenticationIssuanceTrial.OpenAsync(fixture.Source, root, capability, value => trial = value, deadline.Token);
            await DispatchAsync(fixture, root, trial!, proof, deadline.Token);
            await trial!.SettleAsync(deadline.Token);
            using var value = SecretMaterial.FromText("owned-material");
            await trial.ObserveAsync(environment, value, deadline.Token);
            return trial.Outcome;
        }
        finally { if (trial is not null) await trial.DisposeAsync(); }
    }

    internal static async ValueTask DispatchAsync(InfisicalAuthenticationIssuanceFixture fixture,
        AuthenticationIssuanceRoot root, AuthenticationIssuanceTrial trial, bool proof, CancellationToken token)
    {
        fixture.Server.HoldHeaders = true;
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var credential = SecretMaterial.FromText("original-proof");
        var network = new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true };
        if (proof)
        {
            using var authentication = new InfisicalProofAuthentication(fixture.Server.Origin, network);
            using var input = Proof(root.Variant, credential);
            var receipt = authentication.CreateReceipt();
            await trial.ArmAsync(receipt, token);
            Task<SecretOutcome<InfisicalProofLogin>> call = authentication.LoginAsync(input, receipt, cancellation.Token).AsTask();
            await InterruptAsync(call);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        else
        {
            using var authentication = new InfisicalUniversalAuthentication(fixture.Server.Origin, network);
            var receipt = authentication.CreateReceipt();
            await trial.ArmAsync(receipt, token);
            Task<SecretOutcome<InfisicalUniversalLogin>> call = authentication.LoginAsync("original-client", credential,
                receipt, root.Variant == "organizationSlug.value" ? "owned" : null, cancellation.Token).AsTask();
            await InterruptAsync(call);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        async ValueTask InterruptAsync<T>(Task<SecretOutcome<T>> call) where T : notnull
        {
            await fixture.Server.Received.Task.WaitAsync(token);
            if (root.Boundary == "cancellation-boundary") await cancellation.CancelAsync();
            else await fixture.Server.DrainAsync(token);
            bool cancelled = false;
            try
            {
                var result = await call.WaitAsync(token);
                if (result.IsSuccess && result.Value is IDisposable owned) owned.Dispose();
                await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { cancelled = true; }
            await Assert.That(cancelled).IsEqualTo(root.Boundary == "cancellation-boundary");
        }
    }
    internal static InfisicalLoginProof Proof(string variant, SecretMaterial credential)
    {
        const string identity = InfisicalAuthenticationIssuanceServer.Identity;
        string? slug = variant == "organizationSlug.value" ? "owned" : null;
        return variant switch
        {
            "proof.AliCloud" => InfisicalLoginProof.AliCloud(identity, accessKeyId: credential, signature: credential, signatureNonce: credential,
                timestamp: "2026-10-14T00:00:00Z", version: "2015-04-01", organizationSlug: slug),
            "proof.Aws.method-omitted" => InfisicalLoginProof.Aws(identity, iamRequestBody: credential, iamRequestHeaders: credential, null, organizationSlug: slug),
            "proof.Aws.method-value" => InfisicalLoginProof.Aws(identity, iamRequestBody: credential, iamRequestHeaders: credential, iamHttpRequestMethod: "POST", organizationSlug: slug),
            "proof.Azure" => InfisicalLoginProof.Azure(identity, credential, slug),
            "proof.Gcp" => InfisicalLoginProof.Gcp(identity, credential, slug),
            "proof.Kubernetes" => InfisicalLoginProof.Kubernetes(identity, credential, slug),
            "proof.Oidc" => InfisicalLoginProof.Oidc(identity, credential, slug),
            "proof.Spiffe.JWT-SVID" => InfisicalLoginProof.Spiffe(identity, credential, slug),
            "proof.Ldap" => InfisicalLoginProof.Ldap(identityId: identity, username: "owned-user", credential, slug),
            "proof.Oci.date" => InfisicalLoginProof.Oci(identityId: identity, userOcid: "owned-user", credential, host: "issuer", date: "date", null, organizationSlug: slug),
            "proof.Oci.x-date" => InfisicalLoginProof.Oci(identityId: identity, userOcid: "owned-user", credential, host: "issuer", null, xDate: "x-date", organizationSlug: slug),
            "proof.Oci.date-and-x-date" => InfisicalLoginProof.Oci(identityId: identity, userOcid: "owned-user", credential, host: "issuer", date: "date", xDate: "x-date", organizationSlug: slug),
            "proof.Oci.dates-omitted" => InfisicalLoginProof.Oci(identityId: identity, userOcid: "owned-user", credential, host: "issuer", date: null, xDate: null, organizationSlug: slug),
            "proof.TlsCertificate.host-mtls" => InfisicalLoginProof.TlsCertificate(identityId: identity, organizationSlug: slug),
            _ => InfisicalLoginProof.Jwt(identity, credential, slug)
        };
    }
    internal static async Task ReleasedAsync(InfisicalAuthenticationIssuanceFixture fixture)
    {
        await Assert.That(fixture.Closed && !fixture.Server.Exists && fixture.BorrowedExists).IsTrue();
        await Assert.That(fixture.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Releases).IsEqualTo(1);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.AllOwnedBuffersZeroed()).IsTrue();
    }
}
