using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class OperationBudgetTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoginCannotDispatchAfterElapsedDeadlineWithoutTimerNotification(bool proofLogin)
    {
        var clock = new DispatchClock();
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"accessToken":"issued","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer"}""")
        });
        var network = new InfisicalNetworkOptions
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            OperationTimeout = TimeSpan.FromSeconds(2)
        };
        using var secret = SecretMaterial.FromText("bootstrap");
        DispatchEvidence evidence;
        SecretErrorCode? reason;
        if (proofLogin)
        {
            using var authentication = new InfisicalProofAuthentication(new("https://auth.test"), network, clock);
            using var proof = InfisicalLoginProof.Jwt("identity", secret);
            var receipt = authentication.CreateReceipt();
            var result = await authentication.LoginAsync(proof, receipt);
            using var issued = result.IsSuccess ? result.Value : null;
            evidence = receipt.Evidence;
            reason = result.Error?.Code;
        }
        else
        {
            using var authentication = new InfisicalUniversalAuthentication(new("https://auth.test"), network, clock);
            var receipt = authentication.CreateReceipt();
            var result = await authentication.LoginAsync("client", secret, receipt);
            using var issued = result.IsSuccess ? result.Value : null;
            evidence = receipt.Evidence;
            reason = result.Error?.Code;
        }
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(reason).IsEqualTo(SecretErrorCode.DeadlineExceeded);
    }

    private sealed class DispatchClock : TimeProvider
    {
        private bool _timerCreated;
        private long _elapsed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _elapsed;
        public override DateTimeOffset GetUtcNow()
        {
            if (_timerCreated) _elapsed = TimeSpan.FromSeconds(3).Ticks;
            return DateTimeOffset.UnixEpoch.AddTicks(_elapsed);
        }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            _timerCreated = true;
            return new WithheldTimer();
        }
        private sealed class WithheldTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    [Arguments(true, true)]
    public async Task ReadUsesOneDeadlineThroughResponseConsumption(bool native, bool cancelCaller)
    {
        var clock = new CountingClock();
        using var body = new StalledBody();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(body)
        });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                OperationTimeout = TimeSpan.FromSeconds(2)
            }, clock);
        var reference = FailureEvidenceTests.Reference(client);
        using var caller = new CancellationTokenSource();
        var pending = ReadFailureAsync();
        await body.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        int timersAtBody = clock.Created;
        if (cancelCaller) caller.Cancel();
        else clock.Advance(TimeSpan.FromSeconds(2));
        if (cancelCaller)
        {
            var canceled = await Assert.That(async () => await pending).Throws<OperationCanceledException>();
            await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        }
        else
        {
            var result = await pending;
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        }
        await Assert.That(body.Disposed).IsTrue();
        await Assert.That(timersAtBody).IsEqualTo(1);
        await Assert.That(clock.Created).IsEqualTo(1);

        async Task<SecretOutcome<object>> ReadFailureAsync() => native
            ? (await new InfisicalSecretClient(client).ReadNativeAsync(reference, caller.Token)).ConvertFailure<object>()
            : (await new InfisicalSecretClient(client).ReadAsync(reference, caller.Token)).ConvertFailure<object>();
    }

    private sealed class CountingClock : TimeProvider
    {
        private readonly InfisicalTransportOwnershipTests.ShutdownClock _clock = new();
        private int _created;
        internal int Created => Volatile.Read(ref _created);
        internal void Advance(TimeSpan amount) => _clock.Advance(amount);
        public override DateTimeOffset GetUtcNow() => _clock.GetUtcNow();
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Interlocked.Increment(ref _created);
            return _clock.CreateTimer(callback, state, dueTime, period);
        }
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    [Arguments(true, true)]
    public async Task SlowErrorDetailsPreserveHttpRejectionAndCallerCancellation(bool mutation, bool cancelCaller)
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var body = new StalledBody();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StreamContent(body)
        });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                OperationTimeout = TimeSpan.FromSeconds(2)
            }, clock);
        var target = FailureEvidenceTests.Reference(client);
        var receipt = client.CreateReceipt(target);
        using var value = SecretMaterial.FromText("selected-value");
        using var cancellation = new CancellationTokenSource();
        Task<SecretOutcome<object>> pending = ExecuteAsync();
        await body.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        if (cancelCaller) cancellation.Cancel();
        else clock.Advance(TimeSpan.FromSeconds(3));

        if (cancelCaller)
            await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        else
            await Assert.That((await pending).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(mutation ? DispatchEvidence.Rejected : DispatchEvidence.NotDispatched);
        await Assert.That(body.Disposed).IsTrue();
        await Assert.That(wire.Requests).IsEqualTo(1);

        async Task<SecretOutcome<object>> ExecuteAsync() => mutation
            ? (await new InfisicalSecretClient(client).CreateAsync(target, value, receipt, cancellation.Token)).ConvertFailure<object>()
            : (await new InfisicalSecretClient(client).ReadAsync(target, cancellation.Token)).ConvertFailure<object>();
    }

    [Test]
    public async Task SecondarySerializersRejectEncodedOverflowWithoutDispatch()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Oversized request dispatched."));
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumRequestBytes = 1024 });
        var authority = new InfisicalNativeAuthority(client.Authority, new FailureEvidenceTests.Tokens(), "project");
        string escaped = new('\u00e9', 600);
        var tag = new SecretReference(client.Authority, new InfisicalTagAddress(projectId: "project", selector: "tag", InfisicalOrganizationSelector.Slug));
        var tagResult = await new InfisicalPolicyClient(client).CreateTagAsync(tag, escaped, authority, client.CreateReceipt(tag));
        var import = new SecretReference(client.Authority,
            new InfisicalImportAddress(projectId: "project", environment: "test", folder: "/", folderId: Guid.NewGuid().ToString()));
        var importResult = await new InfisicalImportClient(client).CreateImportAsync(import, new(environment: escaped, path: "/"), replication: false, authority, client.CreateReceipt(import));
        var rule = new SecretReference(client.Authority,
            new InfisicalValidationAddress("project", InfisicalValidationKind.StaticSecrets, secretPath: "/"));
        var ruleResult = await new InfisicalPolicyClient(client).CreateValidationRuleAsync(rule,
            new(name: "rule", keyConstraints: new(regexPattern: escaped)), authority, client.CreateReceipt(rule));
        var bulk = new SecretReference(client.Authority, new InfisicalBulkAddress(projectId: "project", environment: "test", folder: "/"));
        using var material = SecretMaterial.FromText(escaped);
        InfisicalBulkSecret[] inputs = [new("key", material)];
        var bulkReceipt = new InfisicalBulkReceipt(client, bulk, inputs, InfisicalBulkOperation.Create);
        var bulkResult = await new InfisicalSecretClient(client).CreateSecretsAsync(bulk, inputs, authority, bulkReceipt);
        await Assert.That(tagResult.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(importResult.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(ruleResult.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(bulkResult.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(bulkReceipt.Envelope.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments(0)]
    [Arguments(1023)]
    [Arguments(16777217)]
    public async Task InvalidRequestBudgetsAreRejectedBeforeTransportUse(int maximum)
    {
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Invalid budget dispatched."));
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumRequestBytes = maximum };
        await Assert.That(() => new InfisicalUniversalAuthentication(new("https://api.test"), network)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalProofAuthentication(new("https://api.test"), network)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(), network)).Throws<ArgumentException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task LargerRequestBudgetDoesNotDependOnSmallerResponseBudget()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"secret":{"secretKey":"key-canary","workspace":"project-canary","environment":"test","secretPath":"/","type":"shared","version":1}}""")
        });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                MaximumRequestBytes = 4096,
                MaximumResponseBytes = 1024
            });
        using var material = SecretMaterial.FromText(new string('x', 2000));
        var target = FailureEvidenceTests.Reference(client);
        var receipt = client.CreateReceipt(target);
        var result = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task OversizedResponsePreservesReadAndMutationFailureEvidence()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent(new string('x', 1025)) });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumResponseBytes = 1024 });
        var target = FailureEvidenceTests.Reference(client);
        var read = await new InfisicalSecretClient(client).ReadNativeAsync(target);
        await Assert.That(read.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(read.Error?.Code).IsEqualTo(SecretErrorCode.ResponseTooLarge);
        using var material = SecretMaterial.FromText("value");
        var receipt = client.CreateReceipt(target);
        var mutation = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(mutation.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(mutation.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponseTooLarge);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(wire.Requests).IsEqualTo(2);
    }

    [Test]
    [Arguments("read", SecretErrorCategory.Unavailable)]
    [Arguments("dynamic", SecretErrorCategory.Unavailable)]
    [Arguments("rotation", SecretErrorCategory.Unavailable)]
    [Arguments("universal", SecretErrorCategory.Unknown)]
    [Arguments("proof", SecretErrorCategory.Unknown)]
    [Arguments("revocation", SecretErrorCategory.Unknown)]
    [Arguments("renewal", SecretErrorCategory.Unknown)]
    public async Task EveryDispatchOwnerBoundsStreamingAndSettlesOwnedBody(string owner, SecretErrorCategory? expected)
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var body = new StalledBody();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StreamContent(body) });
        var network = new InfisicalNetworkOptions
        {
            Transport = InfisicalTransportOptions.HostControlled(wire),
            OperationTimeout = TimeSpan.FromSeconds(2)
        };
        Task<SecretErrorCategory?> pending = ExecuteAsync();
        await body.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(3));
        await Assert.That(await pending.WaitAsync(TimeSpan.FromSeconds(10))).IsEqualTo(expected);
        await Assert.That(body.Disposed).IsTrue();
        await Assert.That(wire.Requests).IsEqualTo(1);

        async Task<SecretErrorCategory?> ExecuteAsync()
        {
            var tokens = new FailureEvidenceTests.Tokens();
            using var material = SecretMaterial.FromText("owned-token");
            switch (owner)
            {
                case "read":
                    await using (var client = new InfisicalConnection(new("https://api.test"), tokens, network, clock))
                        return (await new InfisicalSecretClient(client).ReadAsync(FailureEvidenceTests.Reference(client))).Error?.Category;
                case "dynamic":
                    await using (var dynamicConnection = new InfisicalConnection(new("https://api.test"), tokens, network, clock))
                    await using (var client = new InfisicalDynamicClient(dynamicConnection, new(projectSlug: "project", environmentSlug: "test", path: "/", Guid.NewGuid())))
                        return (await client.ListDefinitionsAsync()).Error?.Category;
                case "rotation":
                    await using (var rotationConnection = new InfisicalConnection(new("https://api.test"), tokens, network, clock))
                    await using (var client = new InfisicalRotationClient(rotationConnection, new(rotationConnection.Authority, tokens, "project")))
                        return (await client.ListAsync(new(rotationConnection.Authority, new InfisicalRotationScope("project")))).Error?.Category;
                case "universal":
                    using (var client = new InfisicalUniversalAuthentication(new("https://api.test"), network, clock))
                        return (await client.LoginAsync("client", material, client.CreateReceipt())).Error?.Category;
                case "proof":
                    using (var client = new InfisicalProofAuthentication(new("https://api.test"), network, clock))
                    using (var proof = InfisicalLoginProof.Jwt("identity", material))
                        return (await client.LoginAsync(proof, client.CreateReceipt())).Error?.Category;
                case "revocation":
                    using (var client = new InfisicalProofAuthentication(new("https://api.test"), network, clock))
                        return (await client.RevokeTokenAsync(material, client.CreateRevocationReceipt())).Error?.Category;
                case "renewal":
                    await using (var session = new InfisicalPeriodicTokenSession(new("https://api.test"), material,
                        new InfisicalTokenLifetimeEvidence
                        {
                            OriginalIssuedAt = clock.GetUtcNow(),
                            ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                            Lifetime = InfisicalTokenLifetime.Periodic,
                            Period = TimeSpan.FromMinutes(2),
                            ReportedMaximumTtl = TimeSpan.Zero
                        }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), network, clock))
                        return (await session.RenewAsync()).Error?.Category;
                default: throw new InvalidOperationException("Unexpected dispatch owner.");
            }
        }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LateCredentialIsDisposedWithoutDispatchAndCallerCancellationWins(bool callerCanceled)
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokens = new LateTokens(entered, release);
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        await using var client = new InfisicalConnection(new("https://api.test"), tokens,
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                OperationTimeout = TimeSpan.FromSeconds(2)
            }, clock);
        using var caller = new CancellationTokenSource();
        var pending = new InfisicalSecretClient(client).ReadAsync(FailureEvidenceTests.Reference(client), caller.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.Advance(TimeSpan.FromSeconds(3));
        if (callerCanceled) caller.Cancel();
        release.SetResult();
        if (callerCanceled)
            await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        else
        {
            var result = await pending.WaitAsync(TimeSpan.FromSeconds(10));
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        }
        await Assert.That(() => tokens.Issued!.Material.Reveal()).Throws<ObjectDisposedException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    public async Task UnexpectedDependencyCancellationIsTransportFailure()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => throw new OperationCanceledException("dependency-canary"));
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
        var result = await new InfisicalSecretClient(client).ReadAsync(FailureEvidenceTests.Reference(client));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.TransportFailure);
    }

    [Test]
    public async Task RequestAndResponseLimitsAreIndependentAndOversizeNeverDispatches()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent("""{"secret":{"_id":"resource","secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","id":"resource","workspace":"project-canary","environment":"test","secretPath":"/","type":"shared","version":1,"secretValue":"small","secretKey":"key-canary","secretValueHidden":false}}""", Encoding.UTF8, "application/json") });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                MaximumRequestBytes = 1024,
                MaximumResponseBytes = 4096
            });
        using var value = SecretMaterial.FromText(new string('x', 2000));
        var target = FailureEvidenceTests.Reference(client);
        var receipt = client.CreateReceipt(target);
        var result = await new InfisicalSecretClient(client).CreateAsync(target, value, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
        using var read = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(read.Material.Reveal()).IsEqualTo("small");
    }

    [Test]
    public async Task LateLoginRejectsPublicationButRetainsActualAppliedReceipt()
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var wire = new FailureEvidenceTests.Wire(_ =>
        {
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new OnDisposeContent(
                    """{"accessToken":"issued","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer"}""",
                    () => clock.Advance(TimeSpan.FromSeconds(3)))
            };
        });
        using var authentication = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new InfisicalNetworkOptions
            {
                Transport = InfisicalTransportOptions.HostControlled(wire),
                OperationTimeout = TimeSpan.FromSeconds(2)
            }, clock);
        using var secret = SecretMaterial.FromText("bootstrap");
        var receipt = authentication.CreateReceipt();
        var result = await authentication.LoginAsync("client", secret, receipt);
        await Assert.That(result.IsSuccess).IsFalse();
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    public async Task RejectionSurvivesOptionalClockFailureUnlessFatalOrCanceled(bool fatal, bool cancelCaller)
    {
        using var caller = new CancellationTokenSource();
        var clock = new OneShotClock();
        bool clockFailed = false;
        Exception failure = fatal ? new OutOfMemoryException("Synthetic clock failure.") :
            new InvalidOperationException("Synthetic clock failure.");
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.Forbidden)
        {
            Content = new OnDisposeContent("""{"statusCode":403,"error":"ForbiddenError","message":"fixture"}""",
                () => clock.Next = () =>
                {
                    clockFailed = true;
                    if (cancelCaller) caller.Cancel();
                    throw failure;
                })
        });
        await using var connection = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) }, clock);
        var target = FailureEvidenceTests.Reference(connection);
        var receipt = connection.CreateReceipt(target);
        using var value = SecretMaterial.FromText("fixture");
        var client = new InfisicalSecretClient(connection);

        if (fatal)
        {
            var escaped = await Assert.That(async () => await client.CreateAsync(target, value, receipt, caller.Token))
                .Throws<OutOfMemoryException>();
            await Assert.That(escaped).IsSameReferenceAs(failure);
        }
        else if (cancelCaller)
        {
            var canceled = await Assert.That(async () => await client.CreateAsync(target, value, receipt, caller.Token))
                .Throws<OperationCanceledException>();
            await Assert.That(canceled!.CancellationToken).IsEqualTo(caller.Token);
        }
        else
        {
            var result = await client.CreateAsync(target, value, receipt, caller.Token);
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.PermissionDenied);
        }
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(clockFailed).IsTrue();
    }

    private sealed class OneShotClock : TimeProvider
    {
        internal Action? Next;

        public override long GetTimestamp()
        {
            Interlocked.Exchange(location1: ref Next, null)?.Invoke();
            return base.GetTimestamp();
        }
    }

    private sealed class LateTokens(TaskCompletionSource entered, TaskCompletionSource release) : IInfisicalTokenSource
    {
        internal InfisicalAccessToken? Issued { get; private set; }
        public async ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            entered.SetResult();
            await release.Task;
            Issued = new(SecretMaterial.FromText("late-token"));
            return SecretOutcome<InfisicalAccessToken>.Success(Issued);
        }
    }

    private sealed class StalledBody : Stream
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _never = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Disposed { get; private set; }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Entered.TrySetResult();
            await _never.Task.WaitAsync(cancellationToken);
            return 0;
        }
        protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
    }

    private sealed class OnDisposeContent(string body, Action onDispose) : StringContent(body)
    {
        private bool _disposed;
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!_disposed) { _disposed = true; onDispose(); }
        }
    }
}
