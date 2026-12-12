using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalSpiffeRefreshSourceTests
{
    [Test]
    [Arguments("open")]
    [Arguments("arm")]
    public async Task LostSourceReplyStillClosesRootWithoutReplay(string route)
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        var source = fixture.Source.Client();
        var root = InfisicalSpiffeRefreshCalibrationTests.Root("independent-effect");
        using var capability = SecretMaterial.FromText("exclusive-capability");
        fixture.Source.LostReply = route;
        bool unavailable = false;
        SpiffeRefreshBinding? binding = null;
        try
        {
            binding = await source.OpenAsync(root, capability, CancellationToken.None);
            using var baseline = await InfisicalSpiffeRefreshCalibrationTests.GetAsync(env, CancellationToken.None);
            await source.ArmAsync(binding, CancellationToken.None);
        }
        catch (NativeCaseFailureException e)
        { unavailable = e.Message == "observer-unavailable"; }
        finally
        {
            var recovered = await source.RecoverAsync(root, CancellationToken.None);
            var release = SpiffeRefreshRelease.Admit(root, recovered, binding, arm: null, liveReceipt: null, settlement: null);
            var cleanup = await source.ReleaseAsync(root, release, CancellationToken.None);
            await Assert.That(cleanup.OwnedAbsent && cleanup.CopiesDestroyed && cleanup.ExcludesLateWork &&
                cleanup.Registrations == 0).IsTrue();
        }
        await Assert.That(unavailable).IsTrue();
        await Assert.That(fixture.Source.Opens).IsEqualTo(1);
        await Assert.That(fixture.Source.Recoveries).IsEqualTo(1);
        await Assert.That(fixture.Source.Releases).IsEqualTo(1);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
        await Assert.That(fixture.Requests.Count).IsEqualTo(0);
        await Assert.That(capability.Reveal()).IsEqualTo("exclusive-capability");
        await Assert.That(fixture.Source.Buffers.All(b => b.All(v => v == 0))).IsTrue();
    }

    [Test]
    public async Task FenceRejectsLateSameIdentityIngressAndCannotHideItInCleanup()
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        var source = fixture.Source.Client();
        var root = InfisicalSpiffeRefreshCalibrationTests.Root("independent-effect");
        using var capability = SecretMaterial.FromText("exclusive-capability");
        SpiffeRefreshBinding? binding = null;
        SpiffeRefreshArm? arm = null;
        SpiffeRefreshSettlement? before = null;
        try
        {
            binding = await source.OpenAsync(root, capability, CancellationToken.None);
            using var baseline = await InfisicalSpiffeRefreshCalibrationTests.GetAsync(env, CancellationToken.None);
            arm = await source.ArmAsync(binding, CancellationToken.None);
            before = await source.SettleAsync(arm,
                new(DispatchEvidence.NotDispatched, SecretErrorCategory.Unknown, Cancelled: true), CancellationToken.None);
            await Assert.That(before.Requests).IsEqualTo(0);
            var client = env.CreateManagementClient();
            using var late = ExternalIdentityAuthenticationOperations.RefreshSpiffeBundle(root.OrganizationId, root.IdentityId);
            var receipt = client.CreateReceipt(late);
            var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Administrative,
                root.OrganizationId);
            var result = await client.ExecuteAsync(late, authority, authority.IssueGrant(late.OperationId, late.Target), receipt);
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
            await Assert.That(fixture.Requests.Count).IsEqualTo(0);
            await Assert.That(fixture.Cache.Count).IsEqualTo(1);
            await Assert.That(fixture.ForeignRequests).IsEqualTo(1);
        }
        finally
        {
            var recovered = await source.RecoverAsync(root, CancellationToken.None);
            await Assert.That(recovered.ExcludesLateWork).IsFalse();
            await Assert.That(recovered.ForeignRequests).IsEqualTo(1);
            await Assert.That(SpiffeRefreshRecovery.Releasable(root, recovered)).IsFalse();
            await Assert.That(() => SpiffeRefreshRelease.Admit(root, recovered, binding, arm,
                DispatchEvidence.NotDispatched, before)).Throws<NativeCaseFailureException>();
            await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
            await Assert.That(fixture.OwnedAbsent).IsFalse();
            await Assert.That(fixture.Source.Registrations).IsEqualTo(1);
        }
    }

    [Test]
    public async Task FormerDestructiveSpiffeCloseCannotRemoveOwnedCacheOrTokens()
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        var source = fixture.Source.Client();
        var root = InfisicalSpiffeRefreshCalibrationTests.Root("independent-effect");
        using var capability = SecretMaterial.FromText("exclusive-capability");
        var binding = await source.OpenAsync(root, capability, CancellationToken.None);
        using var http = new HttpClient(fixture.Source, disposeHandler: false);
        using var close = await PostDirectAsync(http, "spiffe-refresh/close",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(close.StatusCode).IsEqualTo(HttpStatusCode.Gone);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.OwnedAbsent).IsFalse();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);

        var recovered = await source.RecoverAsync(root, CancellationToken.None);
        var release = SpiffeRefreshRelease.Admit(root, recovered, binding, arm: null, liveReceipt: null, settlement: null);
        var cleanup = await source.ReleaseAsync(root, release, CancellationToken.None);
        await Assert.That(cleanup.OwnedAbsent && cleanup.Registrations == 0).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);
    }

    [Test]
    public async Task DirectSpiffeRecoveryAndReleaseHttpBoundariesEnforceSingleUse()
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        var source = fixture.Source.Client();
        var root = InfisicalSpiffeRefreshCalibrationTests.Root("independent-effect");
        using var capability = SecretMaterial.FromText("exclusive-capability");
        _ = await source.OpenAsync(root, capability, CancellationToken.None);
        using var http = new HttpClient(fixture.Source, disposeHandler: false);

        using (var premature = await PostDirectAsync(http, "spiffe-refresh/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = "missing", censusHash = "missing" }))
            await Assert.That(premature.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);

        var first = await RecoverDirectAsync(http, root);
        string firstHash = first.Fingerprint();

        using (var tampered = await PostDirectAsync(http, "spiffe-refresh/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.EventId, censusHash = "tampered" }))
            await Assert.That(tampered.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        using (var exhausted = await PostDirectAsync(http, "spiffe-refresh/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = first.EventId, censusHash = firstHash }))
            await Assert.That(exhausted.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(0);
        await Assert.That(fixture.Source.Registrations).IsEqualTo(1);

        var second = await RecoverDirectAsync(http, root);
        string secondHash = second.Fingerprint();
        using (var admitted = await PostDirectAsync(http, "spiffe-refresh/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.EventId, censusHash = secondHash }))
            await Assert.That(admitted.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
        await Assert.That(fixture.OwnedAbsent).IsTrue();
        await Assert.That(fixture.Source.Registrations).IsEqualTo(0);

        using (var replay = await PostDirectAsync(http, "spiffe-refresh/release",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root, recoverEvent = second.EventId, censusHash = secondHash }))
            await Assert.That(replay.StatusCode).IsEqualTo(HttpStatusCode.Conflict);
        await Assert.That(fixture.DestructiveCleanupEntries).IsEqualTo(1);
    }

    [Test]
    public async Task ClosedOptionalInputDoesNotInventStaticOrHttpRefresh()
    {
        await using var fixture = new InfisicalSpiffeRefreshFixture();
        using var env = InfisicalSpiffeRefreshCalibrationTests.Environment(fixture);
        var input = SpiffeRefreshInput.FromInputs(env);
        await Assert.That(input is not null).IsTrue();
        bool rejected = false;
        try { (input! with { BundleEndpoint = "http://publisher.invalid/bundle" }).Validate(); }
        catch (NativeCaseFailureException) { rejected = true; }
        await Assert.That(rejected).IsTrue();
        await Assert.That(fixture.Source.Opens).IsEqualTo(0);
        await Assert.That(fixture.Bundles.Count).IsEqualTo(0);
    }

    private static async Task<HttpResponseMessage> PostDirectAsync(HttpClient http, string path, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://source.invalid/private/" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme: "Bearer", parameter: "channel");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(body, InfisicalSpiffeRefreshFixture.Json);
        try
        {
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new("application/json");
            return await http.SendAsync(request, CancellationToken.None);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static async Task<SpiffeRefreshRecovery> RecoverDirectAsync(HttpClient http, SpiffeRefreshRoot root)
    {
        using var response = await PostDirectAsync(http, "spiffe-refresh/recover",
            new { schemaVersion = 1, nonce = Guid.NewGuid().ToString("N"), root });
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        byte[] payload = await response.Content.ReadAsByteArrayAsync();
        try
        {
            using var doc = JsonDocument.Parse(payload);
            return doc.RootElement.GetProperty("facts").Deserialize<SpiffeRefreshRecovery>(InfisicalSpiffeRefreshFixture.Json)!;
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }
}
