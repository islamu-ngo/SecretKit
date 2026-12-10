using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class AzureClientLifetimeTests
{
    [Test]
    public async Task LastAdmissionReleasesOwnedResourceExactlyOnce()
    {
        var owned = new ReleaseProbe();
        using var lifetime = AzureClientLifetime.Own(new HttpClient(owned), out _);
        using var first = lifetime.Enter();
        using var second = lifetime.Enter();
        lifetime.Dispose();
        first.Dispose();
        first.Dispose();
        await Assert.That(owned.Releases).IsEqualTo(0);
        await Assert.That(() => lifetime.Enter()).Throws<ObjectDisposedException>();
        second.Dispose();
        lifetime.Dispose();
        await Assert.That(owned.Releases).IsEqualTo(1);
    }

    private sealed class ReleaseProbe : HttpMessageHandler
    {
        internal int Releases { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            throw new InvalidOperationException("No dispatch expected.");
        protected override void Dispose(bool disposing)
        {
            if (disposing) Releases++;
            base.Dispose(disposing);
        }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task RetiringClientRejectsNewWorkBeforeCredentialOrTransport(bool borrowed)
    {
        var wire = new WireTransport((_, _) => Task.FromResult(WireTransport.Json(403, "{}")));
        var credential = new TestCredential();
        var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), credential, borrowed ? wire : null);
        var target = new SecretReference(client.Authority, new AzureSecretAddress("one"));
        var receipt = client.CreateReceipt(target);
        using var material = SecretMaterial.FromText("synthetic");
        ISecretReader alias = client;
        await Assert.That(alias is IDisposable).IsTrue();
        ((IDisposable)alias).Dispose();
        ((IDisposable)alias).Dispose();

        // Even a broken retirement check must not allow the default transport to make a live call.
        var token = new CancellationToken(canceled: !borrowed);
        await Assert.That(async () => await client.ReadAsync(target, token)).Throws<ObjectDisposedException>();
        await Assert.That(async () => await client.SetSecretAsync(new(target, material), receipt, token)).Throws<ObjectDisposedException>();
        await Assert.That(() => client.CreateReceipt(target)).Throws<ObjectDisposedException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That((wire.Requests.Count, credential.Scopes.Count)).IsEqualTo((0, 0));
    }

    [Test]
    public async Task RetirementDoesNotInterruptAdmittedAndQueuedWrites()
    {
        var vault = new Uri("https://draining.vault.azure.net");
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var wire = new WireTransport(async (request, token) =>
        {
            if (request.Headers.Authorization is null) return WireTransport.Challenge();
            if (request.Method != HttpMethod.Put) return WireTransport.Json(204, "");
            entered.SetResult();
            await release.Task.WaitAsync(token);
            return WireTransport.Json(200, JsonSerializer.Serialize(new { id = $"{vault}secrets/one/{new string('a', 32)}" }));
        });
        var client = new AzureKeyVaultClient(vault, new TestCredential(), wire);
        var target = new SecretReference(client.Authority, new AzureSecretAddress("one"));
        using var material = SecretMaterial.FromText("synthetic");
        var a = client.CreateReceipt(target);
        var b = client.CreateReceipt(target);
        var first = client.SetSecretAsync(new(target, material), a).AsTask();
        var guard = TimeSpan.FromSeconds(5);
        await entered.Task.WaitAsync(guard);
        var second = client.PurgeDeletedSecretAsync(target, b).AsTask();
        try
        {
            ISecretReader alias = client;
            await Assert.That(alias is IDisposable).IsTrue();
            ((IDisposable)alias).Dispose();
            await Assert.That((a.Evidence, b.Evidence)).IsEqualTo((DispatchEvidence.PossiblyDispatched, DispatchEvidence.NotDispatched));
            await Assert.That(async () => await client.BackupSecretAsync(target)).Throws<ObjectDisposedException>();
        }
        finally { release.TrySetResult(); }
        await Assert.That((await first.WaitAsync(guard)).IsSuccess).IsTrue();
        await Assert.That((await second.WaitAsync(guard)).IsSuccess).IsTrue();
        await Assert.That((a.Evidence, b.Evidence)).IsEqualTo((DispatchEvidence.Applied, DispatchEvidence.Applied));
    }
}
