using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalWorkloadTransitionSourceTests
{
    [Test]
    public async Task SourceCloseWaitsForCapturedResponseBuffersToBeReleased()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var root = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var source = provider.Source.CreateClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var capability = SecretMaterial.FromText("workload-capability");
        var reserved = await source.ReserveAsync(root, capability, deadline.Token);
        var issued = await source.OpenAsync(root, deadline.Token);
        await source.BeginAsync(root, "before", deadline.Token);
        provider.ResponseRelease = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task written = provider.ResponseWritten.Task;
        try
        {
            var result = await env.Tokens(NativeIdentityRole.Observer).GetTokenAsync(deadline.Token);
            using var credential = result.Value;
            var read = WorkloadTransitionEffects.ReadAsync(env, credential.Material, issued.Target, allowed: true, deadline.Token).AsTask();
            await written.WaitAsync(deadline.Token);
            await read;
            var recovering = source.RecoverAsync(root, deadline.Token).AsTask();
            await Assert.That(recovering.IsCompleted).IsFalse();
            provider.ResponseRelease.TrySetResult();
            var recovered = await recovering;
            var release = WorkloadTransitionRelease.Admit(root, recovered, reserved.Stamp.Registration,
                issued.Stamp.Sequence, issued.Stamp.At, reserved, issued, liveReceipt: null, fence: null, tokenIds: null);
            await source.ReleaseAsync(root, release, deadline.Token);
            await Assert.That(provider.Copies.All(b => b.All(v => v == 0))).IsTrue();
            await Assert.That(provider.Remaining).IsEqualTo(0);
        }
        finally { provider.ResponseRelease.TrySetResult(); }
    }

    [Test]
    public async Task OriginalRootCloseDrainsPreenrolledIssuerWithoutOpenReply()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var root = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var source = provider.Source.CreateClient();
        using var capability = SecretMaterial.FromText("workload-capability");
        var reserved = await source.ReserveAsync(root, capability, CancellationToken.None);
        provider.Source.PauseIssuer = true;
        Task entered = provider.Source.IssuerEntered.Task;
        Task<WorkloadTransitionIssuance> opening = source.OpenAsync(root, CancellationToken.None).AsTask();
        await entered.WaitAsync(TimeSpan.FromSeconds(15));
        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        var release = WorkloadTransitionRelease.Admit(root, recovered, reserved.Stamp.Registration,
            reserved.Stamp.Sequence, reserved.Stamp.At, reserved, issuance: null, liveReceipt: null, fence: null, tokenIds: null);
        var closed = await source.ReleaseAsync(root, release, CancellationToken.None);
        await FailsAsync(async () => { await opening; });
        provider.Source.IssuerRelease.TrySetResult();
        await Assert.That(closed.PendingWork).IsEqualTo(0);
        await Assert.That(closed.Remaining.Length).IsEqualTo(0);
        await Assert.That(closed.Enrolled.Count(r => r.Kind == "issuer-work")).IsEqualTo(1);
        await Assert.That(provider.Source.IssuerWork).Contains("terminal:" + root.Id);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);
        await FailsAsync(() => source.OpenAsync(root, CancellationToken.None).AsTask());
        await Assert.That(provider.Copies.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    public async Task CollisionRecoveryCannotCloseAnotherOwnedRoot()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var first = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var second = first with { Id = Guid.NewGuid().ToString("N"), Nonce = Guid.NewGuid().ToString("N") };
        var a = provider.Source.CreateClient(); var b = provider.Source.CreateClient();
        using var capability = SecretMaterial.FromText("workload-capability");
        var reservedA = await a.ReserveAsync(first, capability, CancellationToken.None);
        var issuedA = await a.OpenAsync(first, CancellationToken.None);
        int before = provider.Remaining;
        await FailsAsync(() => b.ReserveAsync(second, capability, CancellationToken.None).AsTask());
        var otherRecovered = await b.RecoverAsync(second, CancellationToken.None);
        var otherRelease = WorkloadTransitionRelease.Admit(second, otherRecovered, null, -1, at: default,
            reservation: null, issuance: null, liveReceipt: null, fence: null, tokenIds: null);
        var otherClose = await b.ReleaseAsync(second, otherRelease, CancellationToken.None);
        await Assert.That(otherClose.Enrolled.Length).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsEqualTo(before);
        await Assert.That(provider.Owns(first)).IsTrue();
        var recoveredA = await a.RecoverAsync(first, CancellationToken.None);
        var releaseA = WorkloadTransitionRelease.Admit(first, recoveredA, reservedA.Stamp.Registration,
            issuedA.Stamp.Sequence, issuedA.Stamp.At, reservedA, issuedA, liveReceipt: null, fence: null, tokenIds: null);
        await a.ReleaseAsync(first, releaseA, CancellationToken.None);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.BorrowedPreserved).IsTrue();
    }

    [Test]
    public async Task FormerDestructiveWorkloadCloseCannotRemoveOwnedResources()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var root = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var source = provider.Source.CreateClient();
        using var capability = SecretMaterial.FromText("workload-capability");
        var reserved = await source.ReserveAsync(root, capability, CancellationToken.None);
        var issued = await source.OpenAsync(root, CancellationToken.None);
        int before = provider.Remaining;
        using var http = new HttpClient(provider.Source.Transport);
        using var close = await PostDirectAsync(http, "workload-transition/close",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(close.StatusCode).IsEqualTo(HttpStatusCode.Gone);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsEqualTo(before);
        await Assert.That(provider.Source.Registrations).IsEqualTo(1);

        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        var release = WorkloadTransitionRelease.Admit(root, recovered, reserved.Stamp.Registration,
            issued.Stamp.Sequence, issued.Stamp.At, reserved, issued, liveReceipt: null, fence: null, tokenIds: null);
        await source.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);
    }

    [Test]
    public async Task DirectWorkloadRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var root = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var source = provider.Source.CreateClient();
        using var capability = SecretMaterial.FromText("workload-capability");
        _ = await source.ReserveAsync(root, capability, CancellationToken.None);
        _ = await source.OpenAsync(root, CancellationToken.None);
        int before = provider.Remaining;
        using var http = new HttpClient(provider.Source.Transport);

        using (var premature = await PostDirectAsync(http, "workload-transition/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = "missing", censusHash = "missing" }))
            await Assert.That(premature.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsEqualTo(before);

        var first = await RecoverDirectAsync(http, root);
        string firstHash = first.Fingerprint();

        using (var tampered = await PostDirectAsync(http, "workload-transition/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.Stamp.Event, censusHash = "tampered" }))
            await Assert.That(tampered.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        using (var exhausted = await PostDirectAsync(http, "workload-transition/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.Stamp.Event, censusHash = firstHash }))
            await Assert.That(exhausted.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(provider.Remaining).IsEqualTo(before);

        var second = await RecoverDirectAsync(http, root);
        string secondHash = second.Fingerprint();
        using (var admitted = await PostDirectAsync(http, "workload-transition/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.Stamp.Event, censusHash = secondHash }))
            await Assert.That(admitted.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(provider.Remaining).IsEqualTo(0);
        await Assert.That(provider.Source.Registrations).IsEqualTo(0);

        using (var replay = await PostDirectAsync(http, "workload-transition/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.Stamp.Event, censusHash = secondHash }))
            await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(provider.DestructiveCleanupEntries).IsEqualTo(1);
    }

    [Test]
    public async Task ConsumedStagesAndTerminalIngressForbidReplayAndLateWork()
    {
        await using var provider = new InfisicalWorkloadTransitionFixture();
        using var env = provider.Environment(InfisicalWorkloadTransitionCalibrationTests.Families());
        var root = InfisicalWorkloadTransitionCalibrationTests.Root(env,
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "templateId.value", boundary: "independent-effect");
        var source = provider.Source.CreateClient();
        WorkloadTransitionTrial? retained = null;
        using var capability = SecretMaterial.FromText("workload-capability");
        try
        {
            var trial = await WorkloadTransitionTrial.OpenAsync(source, root, capability, 15,
                t => retained = t, CancellationToken.None);
            await WorkloadTransitionEffects.WitnessAsync(env, root, trial, after: false, CancellationToken.None);
            await trial.ArmAsync(CancellationToken.None);
            await FailsAsync(() => trial.ArmAsync(CancellationToken.None).AsTask());
            var receipt = await WorkloadTransitionEffects.DispatchAsync(env, root, trial.Issued,
                CancellationToken.None, trial.AttachReceipt);
            await trial.SettleAsync(receipt, CancellationToken.None);
            await FailsAsync(() => source.SettleAsync(root, CancellationToken.None).AsTask());
            var client = env.CreateManagementClient();
            using var input = new KubernetesAuthConfigurationInput(templateId:
                WorkloadAuthNullableText.FromValue(trial.Issued.TemplateB));
            using var request = WorkloadIdentityAuthenticationOperations.UpdateKubernetesAuth(organizationId: root.Organization,
                identityId: trial.Issued.Target.Identity, input);
            var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Administrative, root.Organization);
            var second = await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, request.Target), client.CreateReceipt(request));
            if (second.IsSuccess) second.Value.Dispose();
            await Assert.That(second.IsSuccess).IsFalse();
            await Assert.That(provider.Originals).IsEqualTo(1);
            await Assert.That(provider.LateRejections).Contains("dispatch");
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await FailsAsync(() =>
        {
            lock (provider.Gate) provider.Enroll(kind: "identity", id: Guid.NewGuid().ToString());
            return Task.CompletedTask;
        });
        await Assert.That(provider.Remaining).IsEqualTo(0);
    }

    [Test]
    public async Task MissingProfileAndUnqualifiedSemanticsRemainGated()
    {
        var d = InfisicalWorkloadTransitionCalibrationTests.Definition(
            operation: InfisicalWorkloadTransitionEffectTests.UpdateKubernetes, variant: "reviewerJwt.null", boundary: "selected-contract");
        await Assert.That(WorkloadTransitionContract.Gate(d, null)).IsNotNull();
        var input = InfisicalWorkloadTransitionCalibrationTests.Input();
        await Assert.That(WorkloadTransitionContract.Gate(d, input with
        { Profile = input.Profile with { ReviewerNullUsesClient = false } })).IsNotNull();
        var invalid = input.Profile with
        {
            Journals = input.Profile.Journals.Select(j => j with { Writer = "coordinator-only" }).ToArray()
        };
        await FailsAsync(() =>
        {
            WorkloadTransitionContract.Profile(invalid); return Task.CompletedTask;
        });
    }

    [Test]
    public async Task ProtectedMaterialFormattingDoesNotRevealOwnedCredentials()
    {
        var proof = new WorkloadTransitionProof(Name: "proof", Jwt: "private-jwt", PublicKey: "public-key", Subject: "subject");
        await Assert.That(proof.ToString().Contains("private-jwt", StringComparison.Ordinal)).IsFalse();
        await Assert.That(InfisicalWorkloadTransitionCalibrationTests.Input().ToString()
            .Contains("workload-capability", StringComparison.Ordinal)).IsFalse();
    }

    private static async Task<HttpResponseMessage> PostDirectAsync(HttpClient http, string path, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://workload-source.invalid/" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "source-channel-token");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(body, WorkloadTransitionContract.Options);
        try
        {
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new("application/json");
            return await http.SendAsync(request, CancellationToken.None);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static async Task<WorkloadTransitionRecovery> RecoverDirectAsync(HttpClient http, WorkloadTransitionRoot root)
    {
        using var response = await PostDirectAsync(http, "workload-transition/recover",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        byte[] payload = await response.Content.ReadAsByteArrayAsync();
        try
        {
            using var doc = JsonDocument.Parse(payload);
            return doc.RootElement.GetProperty("facts").Deserialize<WorkloadTransitionRecovery>(WorkloadTransitionContract.Options)!;
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    private static async Task FailsAsync(Func<Task> action)
    {
        bool rejected = false;
        try { await action(); }
        catch (NativeCaseFailureException) { rejected = true; }
        catch (OperationCanceledException) { rejected = true; }
        await Assert.That(rejected).IsTrue();
    }
}
