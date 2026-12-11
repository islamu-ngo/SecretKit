using System.Text.Json;
using SecretKit.AzureKeyVault.Internal;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Tests;

public sealed class AzureClientLifetimeTests
{
    private sealed class CleanupClock : TimeProvider
    {
        internal int Releases;
        internal Action? OnRelease { get; init; }
        internal Exception? Fault { get; init; } = new IOException("timer-cleanup-canary");
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new FaultTimer(this);
        private sealed class FaultTimer(CleanupClock clock) : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { clock.Releases++; clock.OnRelease?.Invoke(); if (clock.Fault is { } fault) throw fault; }
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }

    [Test]
    [Arguments("direct")]
    [Arguments("aggregate")]
    [Arguments("cancel")]
    public async Task PublicReadPreservesFatalIdentity(string shape)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel };
        var fatal = new OutOfMemoryException("synthetic-fatal");
        Exception failure = shape switch
        {
            "direct" => fatal,
            "aggregate" => new AggregateException(new IOException(), fatal),
            _ => new OperationCanceledException("synthetic-cancel", fatal, caller.Token)
        };
        var wire = new WireTransport((_, _) => throw failure);
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(), wire, time, operationTimeout: TimeSpan.FromMinutes(1));
        var observed = await Assert.That(async () => await client.ReadAsync(new SecretReference(client.Authority, new AzureSecretAddress("one")), caller.Token)).Throws<OutOfMemoryException>();
        await Assert.That(ReferenceEquals(observed, fatal)).IsTrue();
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PublicReadChecksCallerAfterRetirement(bool cleanupFails)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel, Fault = cleanupFails ? new IOException("synthetic-cleanup") : null };
        var wire = new WireTransport((_, _) => Task.FromResult(WireTransport.Json(403, "{}")));
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(), wire, time, operationTimeout: TimeSpan.FromMinutes(1));
        var observed = await Assert.That(async () => await client.ReadAsync(new SecretReference(client.Authority, new AzureSecretAddress("one")), caller.Token)).Throws<OperationCanceledException>();
        await Assert.That(observed!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BudgetRetirementPreservesPublicReadPrimary(bool cancel)
    {
        var time = new CleanupClock();
        using var caller = new CancellationTokenSource();
        var wire = new WireTransport((_, _) =>
        {
            if (cancel) caller.Cancel();
            caller.Token.ThrowIfCancellationRequested();
            return Task.FromResult(WireTransport.Json(403, "{}"));
        });
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(), wire,
            timeProvider: time, operationTimeout: TimeSpan.FromMinutes(1));
        var target = new SecretReference(client.Authority, new AzureSecretAddress("one"));
        if (cancel)
        {
            var error = await Assert.That(async () => await client.ReadAsync(target, caller.Token)).Throws<OperationCanceledException>();
            await Assert.That(error!.CancellationToken).IsEqualTo(caller.Token);
        }
        else await Assert.That((await client.ReadAsync(target)).Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    // Supplement public ReadAsync regressions with a retained result owner: a public caller cannot observe an unpublished value.
    private static ValueTask<SecretOutcome<T>> RunWithOwnedResult<T>(AzureKeyVaultClient client, Func<CancellationToken, ValueTask<SecretOutcome<T>>> run, CancellationToken caller = default) where T : notnull
    {
        const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
        var operations = typeof(AzureKeyVaultClient).GetField("_operations", flags)!.GetValue(client)!;
        var method = operations.GetType().GetMethod("RunAsync", flags)!.MakeGenericMethod(typeof(T));
        var read = Enum.Parse(method.GetParameters()[0].ParameterType, "Read");
        return (ValueTask<SecretOutcome<T>>)method.Invoke(operations, [read, run, null, caller])!;
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RetirementCancellationDisposesUnpublishedMaterial(bool cleanupFails)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel, Fault = cleanupFails ? new IOException("synthetic-cleanup") : null };
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(),
            new WireTransport((_, _) => throw new InvalidOperationException("Unexpected send.")), time, operationTimeout: TimeSpan.FromMinutes(1));
        using var material = SecretMaterial.FromText("synthetic");
        var canceled = await Assert.That(async () => await RunWithOwnedResult(client,
            _ => ValueTask.FromResult(SecretOutcome<SecretMaterial>.Success(material)), caller.Token)).Throws<OperationCanceledException>();
        await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task BudgetRetirementDisposesUnpublishableValueBeforeReportingCleanup()
    {
        var time = new CleanupClock();
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(),
            new WireTransport((_, _) => throw new InvalidOperationException("Unexpected send.")), time, operationTimeout: TimeSpan.FromMinutes(1));
        using var material = SecretMaterial.FromText("synthetic");
        var fault = await Assert.That(async () => await RunWithOwnedResult(client,
            _ => ValueTask.FromResult(SecretOutcome<SecretMaterial>.Success(material)))).Throws<InvalidOperationException>();
        await Assert.That(fault!.Message).IsEqualTo("Operation cleanup failed.");
        await Assert.That(fault.InnerException).IsNull();
        await Assert.That(() => material.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task BudgetRetirementPreservesFirstFatal(bool firstFatal)
    {
        var initial = new OutOfMemoryException("synthetic first fatal");
        var later = new OutOfMemoryException("synthetic later fatal");
        var time = new CleanupClock { Fault = new AggregateException(later) };
        using var client = new AzureKeyVaultClient(new("https://retired.vault.azure.net"), new TestCredential(),
            new WireTransport((_, _) => throw new InvalidOperationException("Unexpected send.")), time, operationTimeout: TimeSpan.FromMinutes(1));
        var observed = await Assert.That(async () => await RunWithOwnedResult(client,
            _ => firstFatal ? ValueTask.FromException<SecretOutcome<bool>>(initial) :
                ValueTask.FromResult(SecretOutcome<bool>.Failure(new SecretError(SecretErrorCode.Denied)))))
            .Throws<OutOfMemoryException>();
        await Assert.That(ReferenceEquals(observed, firstFatal ? initial : later)).IsTrue();
        await Assert.That(time.Releases).IsEqualTo(1);
    }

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
