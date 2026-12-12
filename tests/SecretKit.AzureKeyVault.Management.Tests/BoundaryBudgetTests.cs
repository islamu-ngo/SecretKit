using System.Net;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class BoundaryBudgetTests
{
    private sealed class CleanupClock : TimeProvider
    {
        internal int Releases;
        internal Action? OnRelease { get; init; }
        internal bool Fail = true;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new FaultTimer(this);
        private sealed class FaultTimer(CleanupClock clock) : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { clock.Releases++; clock.OnRelease?.Invoke(); if (clock.Fail) throw new IOException("timer-cleanup-canary"); }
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
        var wire = new WireBackend((_, _) => throw failure);
        var client = new VaultAdministration(new Credential(), wire, timeProvider: time);
        var observed = await Assert.That(async () => await client.GetVaultAsync(ScopeAuthorityTests.Scope(), caller.Token)).Throws<OutOfMemoryException>();
        await Assert.That(ReferenceEquals(observed, fatal)).IsTrue();
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task PublicReadChecksCallerAfterRetirement(bool cleanupFails)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel, Fail = cleanupFails };
        var wire = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(403, "{}")));
        var client = new VaultAdministration(new Credential(), wire, timeProvider: time);
        var observed = await Assert.That(async () => await client.GetVaultAsync(ScopeAuthorityTests.Scope(), caller.Token)).Throws<OperationCanceledException>();
        await Assert.That(observed!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BudgetRetirementPreservesManagementReadPrimary(bool cancel)
    {
        var time = new CleanupClock();
        using var caller = new CancellationTokenSource();
        var wire = new WireBackend((_, _) =>
        {
            if (cancel) caller.Cancel();
            caller.Token.ThrowIfCancellationRequested();
            return Task.FromResult(WireBackend.Json(403, "{}"));
        });
        var client = new VaultAdministration(new Credential(), wire, timeProvider: time);
        if (cancel)
        {
            var error = await Assert.That(async () => await client.GetVaultAsync(ScopeAuthorityTests.Scope(), caller.Token)).Throws<OperationCanceledException>();
            await Assert.That(error!.CancellationToken).IsEqualTo(caller.Token);
        }
        else await Assert.That((await client.GetVaultAsync(ScopeAuthorityTests.Scope())).Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(time.Releases).IsEqualTo(1);
    }

    [Test]
    [Arguments("success")]
    [Arguments("overflow")]
    [Arguments("malformed")]
    [Arguments("canceled")]
    public async Task ReturnedReadScratchContainsNoResponseBytes(string scenario)
    {
        using var canceled = new CancellationTokenSource();
        var text = scenario switch
        {
            "overflow" => new string('a', 1200),
            "malformed" => "not-json",
            _ => ScopeAuthorityTests.VaultJson(ScopeAuthorityTests.Id)
        };
        var body = new RetainedRead(text, scenario == "canceled" ? canceled : null);
        var client = new VaultAdministration(new Credential(), new WireBackend((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) })),
            maximumResponseBytes: 1024);
        if (scenario == "canceled")
            await Assert.That(async () => await client.GetVaultAsync(ScopeAuthorityTests.Scope(), canceled.Token))
                .Throws<OperationCanceledException>();
        else
        {
            var result = await client.GetVaultAsync(ScopeAuthorityTests.Scope());
            await Assert.That(result.IsSuccess).IsEqualTo(scenario == "success");
        }
        await Assert.That(body.Destination.IsEmpty).IsFalse();
        await Assert.That(body.Destination.Span.ContainsAnyExcept((byte)0)).IsFalse();
    }

    private sealed class RetainedRead(string text, CancellationTokenSource? cancel) :
        MemoryStream(System.Text.Encoding.UTF8.GetBytes(text))
    {
        public override bool CanSeek => false;
        internal Memory<byte> Destination { get; private set; }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int size = await base.ReadAsync(buffer, cancellationToken);
            if (size > 0)
            {
                Destination = buffer;
                cancel?.Cancel();
            }
            return size;
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StatusZeroTransportFailureIsUnavailable(bool wrapped)
    {
        var backend = new WireBackend((_, _) => throw (wrapped
            ? new Azure.RequestFailedException(0, message: "protected-canary", null, new HttpRequestException("private-canary"))
            : new Azure.RequestFailedException(0, "protected-canary")));
        var result = await new VaultAdministration(new Credential(), backend)
            .GetVaultAsync(ScopeAuthorityTests.Scope());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
        await Assert.That(result.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LateStatusResponseCannotPublishAfterLocalCancellation(bool deadline)
    {
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        var time = new ManualTime();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new WireBackend(async (request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                var response = WireBackend.Json(202, "");
                response.Headers.TryAddWithoutValidation(name: "Location", value: url);
                response.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                return response;
            }
            entered.TrySetResult();
            await release.Task;
            return WireBackend.Json(200, """{"status":"Succeeded"}""");
        });
        var client = new VaultAdministration(new Credential(), backend, timeProvider: time);
        var scope = new DeletedVaultScope(ScopeAuthorityTests.Scope().ResourceGroup.Subscription, location: "eastus", vaultName: "vault-canary");
        var receipt = client.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        var started = await client.PurgeDeletedVaultAsync(scope, receipt);
        using var handle = started.Value;
        using var cancellation = new CancellationTokenSource();
        var check = handle.CheckStatusAsync(cancellation.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        if (deadline) time.FireDeadline(); else cancellation.Cancel();
        release.SetResult();
        if (deadline)
            await Assert.That((await check).Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        else
            await Assert.That(async () => await check).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(handle.State).IsEqualTo(NativeProvisioningState.Pending);
    }

    [Test]
    public async Task DeniedPollSurvivesTimerCleanupWithoutRewritingReceipt()
    {
        var time = new CleanupClock();
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        int polls = 0;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                var accepted = WireBackend.Json(202, "");
                accepted.Headers.TryAddWithoutValidation(name: "Location", value: url);
                accepted.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                return Task.FromResult(accepted);
            }
            polls++;
            return Task.FromResult(WireBackend.Json(403, "{}"));
        });
        time.Fail = false;
        var admin = new VaultAdministration(new Credential(), backend, timeProvider: time);
        var scope = new DeletedVaultScope(ScopeAuthorityTests.Scope().ResourceGroup.Subscription, location: "eastus", vaultName: "vault-canary");
        var receipt = admin.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        using var handle = (await admin.PurgeDeletedVaultAsync(scope, receipt)).Value;
        time.Fail = true;
        await Assert.That((await handle.CheckStatusAsync()).Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(polls).IsEqualTo(1);
    }

    private sealed class ThrowOnDeniedDisposeTransport(WireBackend inner) : Azure.Core.Pipeline.HttpPipelineTransport
    {
        internal int Disposals;
        internal bool RejectBufferedContent { get; init; }
        internal byte[] RejectedBytes { get; private set; } = [];
        public override Azure.Core.Request CreateRequest() => inner.CreateRequest();
        public override void Process(Azure.Core.HttpMessage message) => throw new InvalidOperationException("Async only.");
        public override async ValueTask ProcessAsync(Azure.Core.HttpMessage message)
        {
            await inner.ProcessAsync(message);
            if (message.Response.Status == 403) message.Response = new DeniedResponse(message.Response, this);
        }

        private sealed class DeniedResponse(Azure.Response response, ThrowOnDeniedDisposeTransport owner) : Azure.Response
        {
            public override int Status => response.Status;
            public override string ReasonPhrase => response.ReasonPhrase;
            public override Stream? ContentStream
            {
                get => response.ContentStream;
                set
                {
                    if (owner.RejectBufferedContent && value is MemoryStream buffer)
                    {
                        owner.RejectedBytes = buffer.GetBuffer();
                        throw new IOException("rejected-response-buffer");
                    }
                    response.ContentStream = value;
                }
            }
            public override string ClientRequestId { get => response.ClientRequestId; set => response.ClientRequestId = value; }
            protected override bool ContainsHeader(string name) => response.Headers.Contains(name);
            protected override bool TryGetHeader(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value) => response.Headers.TryGetValue(name, out value);
            protected override bool TryGetHeaderValues(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IEnumerable<string>? values) => response.Headers.TryGetValues(name, out values);
            protected override IEnumerable<Azure.Core.HttpHeader> EnumerateHeaders() => response.Headers;
            public override void Dispose()
            {
                response.Dispose();
                owner.Disposals++;
                throw new IOException("response-cleanup-canary");
            }
        }
    }

    [Test]
    public async Task RejectedResponseBufferIsClearedWhenPublicationAndDisposalBothFail()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(403, new string('z', 40_000))));
        var transport = new ThrowOnDeniedDisposeTransport(backend) { RejectBufferedContent = true };
        var client = new VaultAdministration(new Credential(), transport);

        var result = await client.GetVaultAsync(ScopeAuthorityTests.Scope());

        await Assert.That(result.IsSuccess).IsFalse();
        await Assert.That(transport.RejectedBytes.Length).IsGreaterThanOrEqualTo(40_000);
        await Assert.That(transport.RejectedBytes.AsSpan().ContainsAnyExcept((byte)0)).IsFalse();
    }

    [Test]
    public async Task DeniedPollSurvivesResponseCleanupWithoutRewritingReceipt()
    {
        var time = new CleanupClock();
        const string url = "https://management.azure.com/subscriptions/11111111-1111-1111-1111-111111111111/providers/Microsoft.KeyVault/locations/eastus/operations/55555555-5555-5555-5555-555555555555?api-version=2026-02-01";
        int polls = 0;
        var backend = new WireBackend((request, _) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                var accepted = WireBackend.Json(202, "");
                accepted.Headers.TryAddWithoutValidation(name: "Location", value: url);
                accepted.Headers.TryAddWithoutValidation(name: "Azure-AsyncOperation", value: url);
                return Task.FromResult(accepted);
            }
            polls++;
            return Task.FromResult(WireBackend.Json(403, "{}"));
        });
        time.Fail = false;
        var transport = new ThrowOnDeniedDisposeTransport(backend);
        var admin = new VaultAdministration(new Credential(), transport, timeProvider: time);
        var scope = new DeletedVaultScope(ScopeAuthorityTests.Scope().ResourceGroup.Subscription, location: "eastus", vaultName: "vault-canary");
        var receipt = admin.PrepareReceipt(scope, ManagementMutation.PurgeDeletedVault);
        using var handle = (await admin.PurgeDeletedVaultAsync(scope, receipt)).Value;
        time.Fail = false;
        await Assert.That((await handle.CheckStatusAsync()).Error?.Code).IsEqualTo(SecretErrorCode.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That(polls).IsEqualTo(1);
        await Assert.That(transport.Disposals).IsGreaterThan(0);
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(false, true)]
    [Arguments(true, false)]
    [Arguments(true, true)]
    public async Task RetirementCancellationDisposesUnpublishedInventory(bool partialFailure, bool cleanupFails)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel, Fail = cleanupFails };
        using var first = SecretMaterial.FromText("first");
        using var second = SecretMaterial.FromText("second");
        var inventory = new ManagementInventory<SecretMaterial>([first, second], !partialFailure,
            partialFailure ? new SecretError(SecretErrorCode.Denied) : null);
        // Retain the otherwise unobservable rows to check the actual inventory publication owner's disposal.
        var owner = typeof(VaultAdministration).Assembly.GetType("SecretKit.AzureKeyVault.Management.Internal.ManagementDeadline", throwOnError: true)!;
        var method = owner.GetMethod("InventoryAsync", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .MakeGenericMethod(typeof(SecretMaterial));
        Func<CancellationTokenSource, ValueTask<ManagementInventory<SecretMaterial>>> collect = _ => ValueTask.FromResult(inventory);
        var pending = (ValueTask<ManagementInventory<SecretMaterial>>)method.Invoke(null, [TimeSpan.FromMinutes(1), time, collect, caller.Token])!;
        var canceled = await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(() => first.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(() => second.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RetirementCancellationDoesNotUndoAcceptedDispatch(bool cleanupFails)
    {
        using var caller = new CancellationTokenSource();
        var time = new CleanupClock { OnRelease = caller.Cancel, Fail = cleanupFails };
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(204, "")));
        var client = new VaultAdministration(new Credential(), backend, timeProvider: time);
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteVault);
        var canceled = await Assert.That(async () => await client.DeleteVaultAsync(scope, receipt, caller.Token)).Throws<OperationCanceledException>();
        await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task CredentialFailureHasNoDispatchOrBackendEffect()
    {
        bool changed = false;
        var backend = new WireBackend((_, _) =>
        {
            changed = true;
            return Task.FromResult(WireBackend.Json(204, ""));
        });
        var client = new VaultAdministration(new Credential { Fail = true }, backend);
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteVault);
        var result = await client.DeleteVaultAsync(scope, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(changed).IsFalse();
        await Assert.That(result.ToString().Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(403, DispatchEvidence.Rejected, SecretErrorCategory.Denied)]
    [Arguments(409, DispatchEvidence.Conflict, SecretErrorCategory.Conflict)]
    [Arguments(429, DispatchEvidence.PossiblyDispatched, SecretErrorCategory.Unknown)]
    public async Task MutationResponseEvidenceRemainsConservative(int status,
        DispatchEvidence evidence, SecretErrorCategory? outcome)
    {
        bool exists = true;
        var backend = new WireBackend((_, _) =>
        {
            if (!exists)
            {
                throw new InvalidOperationException("Rejected operation changed backend state.");
            }

            return Task.FromResult(WireBackend.Json(status, """{"error":{"code":"Rejected","message":"canary"}}"""));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteVault);
        var result = await client.DeleteVaultAsync(scope, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(outcome);
        await Assert.That(receipt.Evidence).IsEqualTo(evidence);
        await Assert.That(exists).IsTrue();
    }

    [Test]
    public async Task ChunkedResponseBudgetIsEnforcedBeforeSdkDeserialization()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamingContent(ScopeAuthorityTests.VaultJson(ScopeAuthorityTests.Id) + new string(' ', 2048))
        }));
        var result = await new VaultAdministration(new Credential(), backend, maximumResponseBytes: 1024)
            .GetVaultAsync(ScopeAuthorityTests.Scope());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task InitialLroResponseSubstitutionCannotPublishPendingHandle()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(201,
            ScopeAuthorityTests.VaultJson(ScopeAuthorityTests.Id.Replace(oldValue: "group-canary", newValue: "other-group")))));
        var client = new VaultAdministration(new Credential(), backend);
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateOrUpdateVault);
        var configuration = new VaultConfiguration("eastus",
            Guid.Parse("22222222-2222-2222-2222-222222222222"), VaultSku.Standard,
            VaultAuthorization.Rbac, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled);
        var result = await client.CreateOrUpdateVaultAsync(scope, configuration, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task PrivateConnectionNoContentMeansAbsent()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(204, "")));
        var result = await new VaultAdministration(new Credential(), backend)
            .GetPrivateConnectionAsync(new PrivateConnectionScope(ScopeAuthorityTests.Scope(), "connection-canary"));
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.Absent);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Absent);
    }

    [Test]
    public async Task InjectedDeadlineCancelsExactInFlightReadWithoutSleep()
    {
        var time = new ManualTime();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new WireBackend(async (_, token) =>
        {
            var canceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = token.Register(() => canceled.TrySetCanceled(token));
            entered.SetResult();
            await canceled.Task;
            return WireBackend.Json(200, "{}");
        });
        var pending = new VaultAdministration(new Credential(), backend, timeProvider: time)
            .GetVaultAsync(ScopeAuthorityTests.Scope()).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        time.FireDeadline();
        var result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
    }

    internal sealed class ManualTime : TimeProvider
    {
        private readonly List<Timer> _timers = [];
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new Timer(callback, state);
            _timers.Add(timer);
            return timer;
        }

        public void FireDeadline()
        {
            foreach (var timer in _timers.ToArray())
            {
                timer.Fire();
            }
        }

        private sealed class Timer(TimerCallback callback, object? state) : ITimer
        {
            private bool _disposed;
            public bool Change(TimeSpan dueTime, TimeSpan period) => !_disposed;
            public void Fire()
            {
                if (!_disposed)
                {
                    callback(state);
                }
            }

            public void Dispose() => _disposed = true;
            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class StreamingContent(string text) : HttpContent
    {
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new NonSeekableStream(System.Text.Encoding.UTF8.GetBytes(text)));
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text)).AsTask();
    }

    private sealed class NonSeekableStream(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }
}
